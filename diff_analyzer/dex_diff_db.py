#!/usr/bin/env python3
"""Full package -> class -> method DEX similarity database builder & reader.

Builds <candidate>/dex_diff.db (SQLite) directly from baseline & candidate
dex_index.db files using changed-only pruning (Scheme A):
  - packages: all packages & APEX/framework modules (unchanged/changed/added/removed)
  - classes:  only changed / renamed / added / removed classes
              (classes absent from this table are unchanged with similarity = 1.0)
  - methods:  only changed / added / removed methods of changed classes
              (methods absent from this table are unchanged with similarity = 1.0)

diff.py reads all DEX & resource similarities from dex_diff.db as its single
source of truth when assembling diff.json.
"""

import math
import os
import sqlite3
from datetime import datetime
from pathlib import Path

try:
    from . import resource_similarity
except ImportError:
    import resource_similarity

SCHEMA_VERSION = 2
_BATCH_SIZE = 500
_INSERT_BATCH = 4000

round_similarity = resource_similarity.round_similarity


def _popcount(value):
    return value.bit_count() if hasattr(value, 'bit_count') else bin(value).count('1')


# Precompute 256 -> 8 signed bits (+1/-1) for fast 128-bit SimHash aggregation
_BYTE_TO_SIGNS = tuple(
    tuple(1 if (b & (1 << (7 - i))) else -1 for i in range(8))
    for b in range(256)
)

_LSH_MAX_BUCKET = 256
_LSH_DIRECT_PRODUCT = 30000


def _simhash_bytes_to_int(sh):
    if sh is None or len(sh) != 16:
        return None
    return int.from_bytes(sh, 'big')


def _simhash_cosine(sh_a_int, sh_b_int):
    dist = _popcount(sh_a_int ^ sh_b_int)
    return max(0.0, math.cos(math.pi * dist / 128.0))


def method_similarity_raw(ha, sa, hb, sb):
    """Continuous intra-method similarity in [0.0, 1.0].

    Returns 1.0 on exact body hash match; otherwise estimates cosine similarity
    from 128-bit SimHash (capped at 0.999 when ha != hb). Falls back to 0.0
    when simhash is absent (v1 dex_index.db or abstract/native method).
    """
    if ha is not None and ha == hb:
        return 1.0
    if ha is None or hb is None:
        return 0.0
    if sa is None or sb is None or len(sa) != 16 or len(sb) != 16:
        return 0.0
    sim = _simhash_cosine(int.from_bytes(sa, 'big'), int.from_bytes(sb, 'big'))
    return 0.999 if sim >= 1.0 else sim


def _is_sdk_or_stdlib_desc(desc):
    if not desc or not desc.startswith('L') or not desc.endswith(';'):
        return False
    inner = desc[1:-1]
    return inner.startswith((
        'java/', 'javax/', 'kotlin/', 'kotlinx/', 'dalvik/',
        'org/json/', 'org/w3c/', 'org/xml/', 'android/', 'androidx/',
    ))


def _is_obfuscated_class(desc, db_flag):
    """Return True if a class is R8/ProGuard obfuscated (including root-pkg alphanumeric like La0a;)."""
    if db_flag:
        return True
    if not desc or not desc.startswith('L') or not desc.endswith(';'):
        return False
    inner = desc[1:-1]
    if '/' not in inner and len(inner) <= 6:
        return True
    return False


def _aggregate_class_simhash(methods_map, min_max_method_insn=5):
    """Aggregate method 128-bit SimHashes (weighted by insn_count) into a 128-bit int.

    Returns (simhash_int_or_None, total_insn_weight). Returns None for tiny stub
    classes whose every method has fewer than min_max_method_insn instructions
    (low-entropy boilerplate opcodes that cannot be meaningfully paired in Pass 2).
    """
    if not methods_map:
        return None, 0
    total_w = 0
    max_insn = 0
    valid = []
    for _h, insn, sh in methods_map.values():
        w = max(1, insn)
        total_w += w
        if w > max_insn:
            max_insn = w
        if sh is not None and len(sh) == 16:
            valid.append((w, sh))
    if not valid or max_insn < min_max_method_insn:
        return None, total_w
    if len(valid) == 1:
        return int.from_bytes(valid[0][1], 'big'), total_w
    acc = [0] * 128
    for w, sh in valid:
        for byte_idx, byte_val in enumerate(sh):
            base = byte_idx << 3
            s0, s1, s2, s3, s4, s5, s6, s7 = _BYTE_TO_SIGNS[byte_val]
            acc[base] += w * s0
            acc[base + 1] += w * s1
            acc[base + 2] += w * s2
            acc[base + 3] += w * s3
            acc[base + 4] += w * s4
            acc[base + 5] += w * s5
            acc[base + 6] += w * s6
            acc[base + 7] += w * s7
    out = 0
    for bit in acc:
        out = (out << 1) | (1 if bit >= 0 else 0)
    return out, total_w


def _simhash_fuzzy_pair(
    items_a,
    items_b,
    min_sim=0.78,
    min_weight=5,
    min_exact_weight=3,
    min_weight_ratio=0.45,
    weight_slack=4,
    pre_min_sim=None,
    refine_fn=None,
):
    """Unified 1-to-1 fuzzy pairing engine (128-bit SimHash + greedy max-weight matching).

    Shared by:
      1. Intra-class method rename / parameter signature change pairing
      2. R8 obfuscated class 'renamed + modified' pairing

    Args:
        items_a: dict[key -> (exact_hash, simhash_int, weight)]
        items_b: dict[key -> (exact_hash, simhash_int, weight)]
        min_sim: minimum final similarity in [0.0, 1.0] to accept a pair
        min_weight: minimum max(wa, wb) required for SimHash fuzzy pairing
        min_exact_weight: minimum max(wa, wb) required for exact_hash pre-pairing
        min_weight_ratio: minimum min(wa, wb) / max(wa, wb) unless |wa - wb| <= weight_slack
        weight_slack: absolute weight difference allowed regardless of ratio
        pre_min_sim: optional SimHash pre-filter threshold before refine_fn
        refine_fn: optional callable(key_a, key_b, sh_sim) -> float_or_None

    Returns:
        (matched_pairs, unmatched_a, unmatched_b)
        where matched_pairs is [(key_a, key_b, final_sim), ...] sorted by key_b.
    """
    if not items_a or not items_b:
        return [], set(items_a), set(items_b)

    used_a = set()
    used_b = set()
    matched = []

    # Stage 1: exact_hash 1-to-1 pre-pairing (e.g. pure method rename / proto change)
    by_exact_a = {}
    for ka, (ha, _sha, wa) in items_a.items():
        if ha is not None and wa >= min_exact_weight:
            by_exact_a.setdefault(ha, []).append(ka)
    if by_exact_a:
        by_exact_b = {}
        for kb, (hb, _shb, wb) in items_b.items():
            if hb is not None and wb >= min_exact_weight and hb in by_exact_a:
                by_exact_b.setdefault(hb, []).append(kb)
        for h in sorted(by_exact_b):
            la = sorted(by_exact_a[h])
            lb = sorted(by_exact_b[h])
            exact_cands = []
            for ka in la:
                for kb in lb:
                    if refine_fn is not None:
                        sc = refine_fn(ka, kb, 1.0)
                        if sc is None:
                            continue
                    else:
                        sc = 1.0
                    same_name = (
                        isinstance(ka, tuple) and isinstance(kb, tuple)
                        and len(ka) >= 1 and len(kb) >= 1 and ka[0] == kb[0]
                    )
                    exact_cands.append((0 if same_name else 1, -sc, ka, kb, sc))
            exact_cands.sort()
            for _prio, _neg, ka, kb, sc in exact_cands:
                if ka not in used_a and kb not in used_b:
                    used_a.add(ka)
                    used_b.add(kb)
                    matched.append((ka, kb, sc))

    # Stage 2: 128-bit SimHash candidate generation (direct or 16-band x 8-bit LSH)
    min_side_w = max(1, min(min_weight - weight_slack, int(min_weight * min_weight_ratio)))
    rem_a = [
        (ka, sha, wa)
        for ka, (_ha, sha, wa) in items_a.items()
        if ka not in used_a and sha is not None and wa >= min_side_w
    ]
    rem_b = [
        (kb, shb, wb)
        for kb, (_hb, shb, wb) in items_b.items()
        if kb not in used_b and shb is not None and wb >= min_side_w
    ]

    if rem_a and rem_b:
        thresh_pre = min_sim if pre_min_sim is None else pre_min_sim
        clamped = max(0.0, min(1.0, thresh_pre))
        max_hamming = int(math.floor(128.0 * math.acos(clamped) / math.pi))

        candidates = []
        if len(rem_a) * len(rem_b) <= _LSH_DIRECT_PRODUCT:
            for ka, sha, wa in rem_a:
                for kb, shb, wb in rem_b:
                    hi = wa if wa >= wb else wb
                    lo = wb if wa >= wb else wa
                    if hi < min_weight:
                        continue
                    if hi - lo > weight_slack and lo < hi * min_weight_ratio:
                        continue
                    dist = _popcount(sha ^ shb)
                    if dist > max_hamming:
                        continue
                    sh_sim = max(0.0, math.cos(math.pi * dist / 128.0))
                    if sh_sim < thresh_pre:
                        continue
                    score = refine_fn(ka, kb, sh_sim) if refine_fn is not None else sh_sim
                    if score is not None and score >= min_sim:
                        candidates.append((score, ka, kb))
        else:
            b_info = {kb: (shb, wb) for kb, shb, wb in rem_b}
            exact_sh_b = {}
            bands = [{} for _ in range(16)]
            for kb, shb, _wb in rem_b:
                eb = exact_sh_b.setdefault(shb, [])
                if len(eb) < 32:
                    eb.append(kb)
                for band in range(16):
                    key = (shb >> (band * 8)) & 0xFF
                    bands[band].setdefault(key, []).append(kb)

            for ka, sha, wa in rem_a:
                cand_keys = set()
                eb = exact_sh_b.get(sha)
                if eb:
                    cand_keys.update(eb)
                for band in range(16):
                    bucket = bands[band].get((sha >> (band * 8)) & 0xFF)
                    if bucket and len(bucket) <= _LSH_MAX_BUCKET:
                        cand_keys.update(bucket)
                for kb in cand_keys:
                    shb, wb = b_info[kb]
                    hi = wa if wa >= wb else wb
                    lo = wb if wa >= wb else wa
                    if hi < min_weight:
                        continue
                    if hi - lo > weight_slack and lo < hi * min_weight_ratio:
                        continue
                    dist = _popcount(sha ^ shb)
                    if dist > max_hamming:
                        continue
                    sh_sim = max(0.0, math.cos(math.pi * dist / 128.0))
                    if sh_sim < thresh_pre:
                        continue
                    score = refine_fn(ka, kb, sh_sim) if refine_fn is not None else sh_sim
                    if score is not None and score >= min_sim:
                        candidates.append((score, ka, kb))

        # Stage 3: deterministic greedy max-weight 1-to-1 assignment
        candidates.sort(key=lambda x: (-x[0], x[1], x[2]))
        for score, ka, kb in candidates:
            if ka not in used_a and kb not in used_b:
                used_a.add(ka)
                used_b.add(kb)
                matched.append((ka, kb, score))

    matched.sort(key=lambda x: x[1])
    unmatched_a = set(items_a) - used_a
    unmatched_b = set(items_b) - used_b
    return matched, unmatched_a, unmatched_b


def _diff_method_maps(ma, mb):
    """Compare two method maps {(name, proto): (exact_body_hash, insn_count, simhash)}.

    Matches identical (name, proto) first, then uses _simhash_fuzzy_pair on unmatched
    methods to pair renamed or signature-changed methods (e.g. foo(I)V -> foo(IZ)V or a() -> b()).

    Returns (cm_total, matched_mw, total_mw, changed_list, added_list, removed_list):
      - changed_list: [(name_b, proto_b, name_a, raw_msim, wa, wb, has_both_sim)]
      - added_list:   [(name_b, proto_b, wb)]
      - removed_list: [(name_a, proto_a, wa)]
    """
    common = set(ma) & set(mb)
    only_a = set(ma) - common
    only_b = set(mb) - common

    matched_mw = 0.0
    total_mw = 0
    changed_list = []
    added_list = []
    removed_list = []

    for mkey in sorted(common):
        m_name, m_proto = mkey
        ha, wa, sha = ma[mkey]
        hb, wb, shb = mb[mkey]
        w = max(wa, wb)
        total_mw += w
        if ha == hb:
            matched_mw += w
        else:
            raw_msim = method_similarity_raw(ha, sha, hb, shb)
            matched_mw += w * raw_msim
            changed_list.append((
                m_name, m_proto, m_name, raw_msim, wa, wb,
                sha is not None and shb is not None,
            ))

    n_paired = 0
    if only_a and only_b:
        items_a = {
            mk: (ma[mk][0], _simhash_bytes_to_int(ma[mk][2]), ma[mk][1])
            for mk in only_a
        }
        items_b = {
            mk: (mb[mk][0], _simhash_bytes_to_int(mb[mk][2]), mb[mk][1])
            for mk in only_b
        }

        def _method_refine(ka, kb, sh_sim):
            na, nb = ka[0], kb[0]
            if (na in ('<init>', '<clinit>') or nb in ('<init>', '<clinit>')) and na != nb:
                return None
            if na != nb and sh_sim < 0.78:
                return None
            return sh_sim

        paired, only_a, only_b = _simhash_fuzzy_pair(
            items_a, items_b,
            min_sim=0.70,
            min_weight=5,
            min_exact_weight=3,
            min_weight_ratio=0.45,
            weight_slack=4,
            pre_min_sim=0.70,
            refine_fn=_method_refine,
        )
        n_paired = len(paired)
        for ka, kb, _score in paired:
            ha, wa, sha = ma[ka]
            hb, wb, shb = mb[kb]
            w = max(wa, wb)
            total_mw += w
            raw_msim = method_similarity_raw(ha, sha, hb, shb)
            if raw_msim >= 1.0:
                raw_msim = 0.999
            matched_mw += w * raw_msim
            changed_list.append((
                kb[0], kb[1], ka[0], raw_msim, wa, wb,
                (ha == hb) or (sha is not None and shb is not None),
            ))

    for mkey in sorted(only_b):
        _hb, wb, _shb = mb[mkey]
        total_mw += wb
        added_list.append((mkey[0], mkey[1], wb))

    for mkey in sorted(only_a):
        _ha, wa, _sha = ma[mkey]
        total_mw += wa
        removed_list.append((mkey[0], mkey[1], wa))

    changed_list.sort(key=lambda x: (x[0], x[1]))
    cm_total = len(common) + n_paired + len(added_list) + len(removed_list)
    return cm_total, matched_mw, total_mw, changed_list, added_list, removed_list


def _fuzzy_pair_obfuscated_classes(
    conn_a, conn_b, classes_a, classes_b,
    obf_only_a, obf_only_b, has_idx_a, has_idx_b,
):
    """Pair R8-obfuscated 'renamed + modified' classes via the shared _simhash_fuzzy_pair engine.

    Aggregates each unmatched obfuscated class's method SimHashes (weighted by insn_count)
    into a 128-bit class SimHash, and optionally blends string Jaccard when idx_strings_class
    is available.
    """
    a_ids = [classes_a[d][0] for d in obf_only_a]
    b_ids = [classes_b[d][0] for d in obf_only_b]
    ma_map = _batch_load_methods(conn_a, a_ids, True)
    mb_map = _batch_load_methods(conn_b, b_ids, True)

    sa_map = _batch_load_strings(conn_a, a_ids, True) if has_idx_a else {}
    sb_map = _batch_load_strings(conn_b, b_ids, True) if has_idx_b else {}

    items_a = {}
    for d in obf_only_a:
        cid = classes_a[d][0]
        sh_int, insn_w = _aggregate_class_simhash(ma_map.get(cid))
        items_a[d] = (None, sh_int, insn_w)

    items_b = {}
    for d in obf_only_b:
        cid = classes_b[d][0]
        sh_int, insn_w = _aggregate_class_simhash(mb_map.get(cid))
        items_b[d] = (None, sh_int, insn_w)

    def _class_refine(da, db, sh_sim):
        va = classes_a[da]
        vb = classes_b[db]
        # Guard: if both superclasses are known SDK/stdlib types, they must match
        sup_a, sup_b = va[7], vb[7]
        if sup_a and sup_b and sup_a != sup_b:
            if _is_sdk_or_stdlib_desc(sup_a) and _is_sdk_or_stdlib_desc(sup_b):
                return None
        # Guard: method count should not diverge wildly on larger classes
        mc_a, mc_b = va[5], vb[5]
        hi_mc = mc_a if mc_a >= mc_b else mc_b
        lo_mc = mc_b if mc_a >= mc_b else mc_a
        if hi_mc >= 4 and lo_mc < hi_mc * 0.4:
            return None
        sa_set = sa_map.get(va[0])
        sb_set = sb_map.get(vb[0])
        if sa_set or sb_set:
            s_a = sa_set or set()
            s_b = sb_set or set()
            str_sim = len(s_a & s_b) / len(s_a | s_b)
            return 0.85 * sh_sim + 0.15 * str_sim
        return sh_sim

    paired, _unmatched_a, _unmatched_b = _simhash_fuzzy_pair(
        items_a, items_b,
        min_sim=0.78,
        min_weight=12,
        min_exact_weight=12,
        min_weight_ratio=0.45,
        weight_slack=8,
        pre_min_sim=0.72,
        refine_fn=_class_refine,
    )
    return paired


def _has_strings_class_index(conn):
    for row in conn.execute("PRAGMA index_list('class_strings')"):
        idx_name = row[1].replace('"', '""')
        cols = list(conn.execute(f'PRAGMA index_info("{idx_name}")'))
        if cols and cols[0][2] == 'class_id':
            return True
    return False


def _has_method_simhash(conn):
    return any(row[1] == 'simhash' for row in conn.execute("PRAGMA table_info('methods')"))


def _has_fields_table(conn):
    return bool(conn.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name='fields'"
    ).fetchone())


def _read_db_schema_version(conn):
    try:
        row = conn.execute("SELECT value FROM meta WHERE key = 'schema_version'").fetchone()
        return row[0] if row else '1'
    except sqlite3.Error:
        return '1'


def _load_container_meta(conn):
    """Return (pkg_containers, container_stats).

    pkg_containers: pkg -> list[(cid, rel_path, kind, sha256)]
    container_stats: cid -> (class_count, method_count)
    """
    pkg_containers = {}
    for cid, rel_path, pkg, kind, sha256 in conn.execute(
            'SELECT id, rel_path, package, kind, sha256 FROM containers ORDER BY id'):
        if not pkg:
            continue
        pkg_containers.setdefault(pkg, []).append((cid, rel_path, kind, sha256 or ''))

    container_stats = {}
    for cid, ccnt, mcnt in conn.execute(
            'SELECT container_id, COUNT(*), COALESCE(SUM(method_count), 0) '
            'FROM classes GROUP BY container_id'):
        container_stats[cid] = (ccnt, mcnt)
    return pkg_containers, container_stats


def _package_kind(containers_a, containers_b):
    kinds = set()
    for _cid, _rel, kind, _sha in (containers_a or ()):
        kinds.add(kind)
    for _cid, _rel, kind, _sha in (containers_b or ()):
        kinds.add(kind)
    if not kinds:
        return 'apk'
    if kinds == {'apk'}:
        return 'apk'
    if kinds == {'framework_jar'}:
        return 'framework'
    if kinds == {'apex_jar'}:
        return 'apex'
    if kinds == {'apk', 'framework_jar'}:
        return 'framework'
    return 'mixed'


def _load_package_classes(conn, containers):
    """Return (outer_classes, inners_by_outer).

    outer_classes: {outer_desc: (class_id, rel_path, exact_hash, fuzzy_hash,
                                 is_obfuscated, method_count, field_count,
                                 super_desc, interfaces)}
    inners_by_outer: {outer_desc: {full_inner_desc: same_tuple}}
    Skips $$ExternalSynthetic* classes (already folded into host methods).
    """
    raw = {}
    for cid, rel_path, _kind, _sha in containers:
        for cls_id, desc, super_desc, ifaces, exact_hash, fuzzy_hash, is_obf, mcnt, fcnt in conn.execute(
                'SELECT id, desc, super_desc, interfaces, exact_hash, fuzzy_hash, '
                'is_obfuscated, method_count, field_count '
                'FROM classes WHERE container_id = ?', (cid,)):
            if _is_external_synthetic(desc):
                continue
            if desc not in raw:
                raw[desc] = (
                    cls_id, rel_path, exact_hash, fuzzy_hash,
                    int(is_obf or 0), int(mcnt or 0), int(fcnt or 0),
                    super_desc or '', ifaces or '',
                )

    outer_classes = {}
    inners_by_outer = {}
    for desc, row in raw.items():
        outer = _outer_desc(desc)
        if outer == desc:
            outer_classes[desc] = row
        else:
            inners_by_outer.setdefault(outer, {})[desc] = row

    # Promote orphan inner classes (whose outer class does not exist in this package)
    # only if needed later; keep them in inners_by_outer for cross-side check.
    return outer_classes, inners_by_outer


def _outer_desc(desc):
    if not desc or '$' not in desc or not desc.startswith('L') or not desc.endswith(';'):
        return desc
    return desc.split('$', 1)[0] + ';'


def _inner_suffix(desc):
    if not desc or '$' not in desc or not desc.endswith(';'):
        return ''
    return desc.split('$', 1)[1][:-1]


def _is_external_synthetic(desc):
    return '$$ExternalSynthetic' in (desc or '')


def _is_anonymous_inner(desc):
    suffix = _inner_suffix(desc)
    if not suffix:
        return False
    return any(seg.isdigit() for seg in suffix.split('$'))


def _estimate_inner_weight(va_or_vb):
    """Estimate instruction-equivalent code volume of an inner class from method/field counts."""
    mcnt = va_or_vb[5] if va_or_vb else 0
    fcnt = va_or_vb[6] if va_or_vb else 0
    return max(1, mcnt * 8 + fcnt * 2)


def _diff_inner_classes(inners_a, inners_b):
    """Compare inner classes of one outer class, eliminating anonymous $1->$2 shift.

    Returns (ic_total, ic_unch_w, changed_pairs, added_list, removed_list):
      - ic_unch_w:     total estimated code-volume weight of unchanged inner classes
      - changed_pairs: [(name_b, old_name_or_None, desc_b, va, vb, is_anon)]
      - added_list:    [(name_b, desc_b, vb, is_anon)]
      - removed_list:  [(name_a, desc_a, va, is_anon)]
    """
    named_a = {_inner_suffix(d): (d, v) for d, v in inners_a.items() if not _is_anonymous_inner(d)}
    named_b = {_inner_suffix(d): (d, v) for d, v in inners_b.items() if not _is_anonymous_inner(d)}
    anon_a = {d: v for d, v in inners_a.items() if _is_anonymous_inner(d)}
    anon_b = {d: v for d, v in inners_b.items() if _is_anonymous_inner(d)}

    ic_unch = 0
    ic_unch_w = 0
    changed_pairs = []
    added_list = []
    removed_list = []

    # 1. Named inner classes: match by inner suffix (works across renamed outer classes too)
    for sfx in sorted(set(named_a) | set(named_b)):
        pa = named_a.get(sfx)
        pb = named_b.get(sfx)
        if pa is not None and pb is not None:
            _da, va = pa
            db, vb = pb
            if va[2] == vb[2]:
                ic_unch += 1
                ic_unch_w += _estimate_inner_weight(vb)
            else:
                changed_pairs.append((sfx, None, db, va, vb, 0))
        elif pb is not None:
            db, vb = pb
            added_list.append((sfx, db, vb, 0))
        else:
            da, va = pa
            removed_list.append((sfx, da, va, 0))

    # 2. Anonymous inner classes: Stage 1 exact_hash cancellation (immune to $1->$2 shift)
    if anon_a or anon_b:
        by_hash_a = {}
        for d in sorted(anon_a):
            by_hash_a.setdefault(anon_a[d][2], []).append(d)
        by_hash_b = {}
        for d in sorted(anon_b):
            by_hash_b.setdefault(anon_b[d][2], []).append(d)

        rem_a = []
        rem_b = []
        for h, la in by_hash_a.items():
            lb = by_hash_b.get(h)
            if lb:
                matched = min(len(la), len(lb))
                ic_unch += matched
                for d in lb[:matched]:
                    ic_unch_w += _estimate_inner_weight(anon_b[d])
                rem_a.extend(la[matched:])
            else:
                rem_a.extend(la)
        for h, lb in by_hash_b.items():
            la = by_hash_a.get(h)
            if la:
                matched = min(len(la), len(lb))
                rem_b.extend(lb[matched:])
            else:
                rem_b.extend(lb)

        # Stage 2: pair remaining modified anonymous classes by (super_desc, interfaces)
        if rem_a and rem_b:
            sig_a = {}
            for d in sorted(rem_a):
                va = anon_a[d]
                sig_a.setdefault((va[7], va[8]), []).append(d)
            sig_b = {}
            for d in sorted(rem_b):
                vb = anon_b[d]
                sig_b.setdefault((vb[7], vb[8]), []).append(d)

            unmatched_a = []
            unmatched_b = []
            for sig, la in sig_a.items():
                lb = sig_b.get(sig)
                if not lb:
                    unmatched_a.extend(la)
                    continue
                la_sorted = sorted(la, key=lambda x: (anon_a[x][5], _inner_suffix(x)))
                lb_sorted = sorted(lb, key=lambda x: (anon_b[x][5], _inner_suffix(x)))
                n_pair = min(len(la_sorted), len(lb_sorted))
                for i in range(n_pair):
                    da, db = la_sorted[i], lb_sorted[i]
                    na, nb = _inner_suffix(da), _inner_suffix(db)
                    changed_pairs.append((nb, na if na != nb else None, db, anon_a[da], anon_b[db], 1))
                unmatched_a.extend(la_sorted[n_pair:])
                unmatched_b.extend(lb_sorted[n_pair:])
            for sig, lb in sig_b.items():
                if sig not in sig_a:
                    unmatched_b.extend(lb)
            rem_a = unmatched_a
            rem_b = unmatched_b

        for d in sorted(rem_a):
            removed_list.append((_inner_suffix(d), d, anon_a[d], 1))
        for d in sorted(rem_b):
            added_list.append((_inner_suffix(d), d, anon_b[d], 1))

    ic_total = ic_unch + len(changed_pairs) + len(added_list) + len(removed_list)
    return ic_total, ic_unch_w, changed_pairs, added_list, removed_list


def _batch_load_methods(conn, class_ids, has_simhash):
    """Return {class_id: {(name, proto): (exact_body_hash, insn_count, simhash)}}."""
    result = {cid: {} for cid in class_ids}
    if not class_ids:
        return result
    ids = list(class_ids)
    sql_tpl = (
        'SELECT class_id, name, proto, exact_body_hash, insn_count, simhash '
        'FROM methods WHERE class_id IN ({})'
        if has_simhash else
        'SELECT class_id, name, proto, exact_body_hash, insn_count '
        'FROM methods WHERE class_id IN ({})'
    )
    for i in range(0, len(ids), _BATCH_SIZE):
        chunk = ids[i:i + _BATCH_SIZE]
        placeholders = ','.join('?' * len(chunk))
        sql = sql_tpl.format(placeholders)
        if has_simhash:
            for cid, name, proto, h, insn, sh in conn.execute(sql, chunk):
                result[cid][(name, proto)] = (h, max(1, insn or 0), sh)
        else:
            for cid, name, proto, h, insn in conn.execute(sql, chunk):
                result[cid][(name, proto)] = (h, max(1, insn or 0), None)
    return result


def _batch_load_fields(conn, class_ids, has_fields):
    """Return {class_id: {name: (type_desc, access_flags, value_hash)}}."""
    result = {cid: {} for cid in class_ids}
    if not class_ids or not has_fields:
        return result
    ids = list(class_ids)
    for i in range(0, len(ids), _BATCH_SIZE):
        chunk = ids[i:i + _BATCH_SIZE]
        placeholders = ','.join('?' * len(chunk))
        for cid, name, type_desc, access_flags, value_hash in conn.execute(
                f'SELECT class_id, name, type_desc, access_flags, value_hash '
                f'FROM fields WHERE class_id IN ({placeholders})', chunk):
            result[cid][name] = (type_desc, access_flags, value_hash)
    return result


def _batch_load_strings(conn, class_ids, has_idx):
    """Return {class_id: set(str_hash)}."""
    result = {cid: set() for cid in class_ids}
    if not class_ids:
        return result
    if has_idx:
        ids = list(class_ids)
        for i in range(0, len(ids), _BATCH_SIZE):
            chunk = ids[i:i + _BATCH_SIZE]
            placeholders = ','.join('?' * len(chunk))
            for cid, str_hash in conn.execute(
                    f'SELECT class_id, str_hash FROM class_strings '
                    f'WHERE class_id IN ({placeholders})', chunk):
                result[cid].add(str_hash)
    else:
        needed = set(class_ids)
        for cid, str_hash in conn.execute('SELECT class_id, str_hash FROM class_strings'):
            if cid in needed:
                result[cid].add(str_hash)
    return result


def _batch_load_callees(conn, class_ids, sym_map):
    """Return {class_id: set(callee_desc)}."""
    result = {cid: set() for cid in class_ids}
    if not class_ids:
        return result
    ids = list(class_ids)
    for i in range(0, len(ids), _BATCH_SIZE):
        chunk = ids[i:i + _BATCH_SIZE]
        placeholders = ','.join('?' * len(chunk))
        for cid, sym_id in conn.execute(
                f'SELECT caller_class_id, callee_sym_id FROM call_edges '
                f'WHERE caller_class_id IN ({placeholders})', chunk):
            desc = sym_map.get(sym_id)
            if desc is not None:
                result[cid].add(desc)
    return result


def _create_schema(conn):
    conn.executescript("""
        CREATE TABLE meta (
            key   TEXT PRIMARY KEY,
            value TEXT NOT NULL
        );

        CREATE TABLE packages (
            id                    INTEGER PRIMARY KEY,
            name                  TEXT NOT NULL UNIQUE,
            kind                  TEXT NOT NULL,
            status                TEXT NOT NULL,
            dex_similarity        REAL,
            resources_similarity  REAL,
            classes_total         INTEGER NOT NULL,
            classes_unchanged     INTEGER NOT NULL,
            classes_changed       INTEGER NOT NULL,
            classes_renamed       INTEGER NOT NULL,
            classes_added         INTEGER NOT NULL,
            classes_removed       INTEGER NOT NULL,
            methods_total         INTEGER NOT NULL,
            methods_changed       INTEGER NOT NULL,
            methods_added         INTEGER NOT NULL,
            methods_removed       INTEGER NOT NULL
        );

        CREATE TABLE classes (
            id                      INTEGER PRIMARY KEY,
            package_id              INTEGER NOT NULL REFERENCES packages(id),
            desc                    TEXT NOT NULL,
            old_desc                TEXT,
            container_a             TEXT,
            container_b             TEXT,
            status                  TEXT NOT NULL,
            similarity              REAL NOT NULL,
            method_sim              REAL,
            field_sim               REAL,
            inline_class_sim        REAL,
            string_sim              REAL,
            edge_sim                REAL,
            is_obfuscated           INTEGER NOT NULL,
            is_component            INTEGER NOT NULL,
            is_binder_impl          INTEGER NOT NULL,
            methods_total           INTEGER NOT NULL,
            methods_changed         INTEGER NOT NULL,
            methods_added           INTEGER NOT NULL,
            methods_removed         INTEGER NOT NULL,
            fields_total            INTEGER NOT NULL,
            fields_changed          INTEGER NOT NULL,
            fields_added            INTEGER NOT NULL,
            fields_removed          INTEGER NOT NULL,
            inline_classes_total    INTEGER NOT NULL,
            inline_classes_changed  INTEGER NOT NULL,
            inline_classes_added    INTEGER NOT NULL,
            inline_classes_removed  INTEGER NOT NULL
        );

        CREATE TABLE methods (
            id                INTEGER PRIMARY KEY,
            class_id          INTEGER NOT NULL REFERENCES classes(id),
            name              TEXT NOT NULL,
            proto             TEXT NOT NULL,
            status            TEXT NOT NULL,
            similarity        REAL,
            insn_count_a      INTEGER,
            insn_count_b      INTEGER,
            is_entrypoint     INTEGER NOT NULL
        );

        CREATE TABLE fields (
            id                INTEGER PRIMARY KEY,
            class_id          INTEGER NOT NULL REFERENCES classes(id),
            name              TEXT NOT NULL,
            type_desc         TEXT NOT NULL,
            access_flags      INTEGER NOT NULL,
            status            TEXT NOT NULL,
            is_static         INTEGER NOT NULL
        );

        CREATE TABLE inline_classes (
            id                INTEGER PRIMARY KEY,
            class_id          INTEGER NOT NULL REFERENCES classes(id),
            name              TEXT NOT NULL,
            old_name          TEXT,
            desc              TEXT NOT NULL,
            status            TEXT NOT NULL,
            similarity        REAL NOT NULL,
            is_anonymous      INTEGER NOT NULL
        );
    """)


def _create_indexes(conn):
    conn.executescript("""
        CREATE INDEX idx_packages_status ON packages(status);
        CREATE INDEX idx_packages_sim ON packages(dex_similarity);
        CREATE INDEX idx_classes_pkg_sim ON classes(package_id, similarity);
        CREATE INDEX idx_classes_desc ON classes(desc);
        CREATE INDEX idx_classes_status ON classes(status);
        CREATE INDEX idx_methods_class_sim ON methods(class_id, similarity);
        CREATE INDEX idx_methods_name ON methods(name);
        CREATE INDEX idx_fields_class ON fields(class_id);
        CREATE INDEX idx_fields_name ON fields(name);
        CREATE INDEX idx_fields_status ON fields(status);
        CREATE INDEX idx_inline_classes_class ON inline_classes(class_id);
        CREATE INDEX idx_inline_classes_desc ON inline_classes(desc);
        CREATE INDEX idx_inline_classes_status ON inline_classes(status);
    """)


def _flush_batches(conn, class_rows, method_rows, field_rows, inline_rows):
    if class_rows:
        conn.executemany(
            'INSERT INTO classes('
            'id, package_id, desc, old_desc, container_a, container_b, status, '
            'similarity, method_sim, field_sim, inline_class_sim, string_sim, edge_sim, '
            'is_obfuscated, is_component, is_binder_impl, methods_total, methods_changed, '
            'methods_added, methods_removed, fields_total, fields_changed, '
            'fields_added, fields_removed, inline_classes_total, inline_classes_changed, '
            'inline_classes_added, inline_classes_removed) '
            'VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)',
            class_rows,
        )
        class_rows.clear()
    if method_rows:
        conn.executemany(
            'INSERT INTO methods('
            'id, class_id, name, proto, status, similarity, '
            'insn_count_a, insn_count_b, is_entrypoint) '
            'VALUES(?,?,?,?,?,?,?,?,?)',
            method_rows,
        )
        method_rows.clear()
    if field_rows:
        conn.executemany(
            'INSERT INTO fields('
            'id, class_id, name, type_desc, access_flags, status, is_static) '
            'VALUES(?,?,?,?,?,?,?)',
            field_rows,
        )
        field_rows.clear()
    if inline_rows:
        conn.executemany(
            'INSERT INTO inline_classes('
            'id, class_id, name, old_name, desc, status, similarity, is_anonymous) '
            'VALUES(?,?,?,?,?,?,?,?)',
            inline_rows,
        )
        inline_rows.clear()


def build_dex_diff_db(
    baseline,
    candidate,
    output_db,
    resources_sim_map=None,
    apk_only_packages=None,
    component_pkg_descs=None,
    binder_impl_descs=None,
    component_entrypoint_names=None,
    binder_aidl_method_names=None,
    progress_cb=None,
):
    """Build <candidate>/dex_diff.db atomically from baseline & candidate dex_index.db.

    Args:
        baseline: Path to baseline dump directory
        candidate: Path to candidate dump directory
        output_db: Path to output dex_diff.db
        resources_sim_map: {pkg_name: float} precomputed two-layer resource similarities
        apk_only_packages: {pkg_name: status} for resource-only packages absent from dex_index.db
        component_pkg_descs: set of (pkg_name, dex_desc) registered in all_comp.json
        binder_impl_descs: set of dex_desc registered as Binder impls in service_aidl.txt
        component_entrypoint_names: {(pkg_name, dex_desc): set(method_names)}
        binder_aidl_method_names: {dex_desc: set(method_names)}

    Returns:
        dict summary of counts written to dex_diff.db.
    """
    baseline = Path(baseline)
    candidate = Path(candidate)
    output_db = Path(output_db)
    resources_sim_map = resources_sim_map or {}
    apk_only_packages = apk_only_packages or {}
    component_pkg_descs = component_pkg_descs or set()
    binder_impl_descs = binder_impl_descs or set()
    component_entrypoint_names = component_entrypoint_names or {}
    binder_aidl_method_names = binder_aidl_method_names or {}

    conn_a = sqlite3.connect(f'file:{baseline / "dex_index.db"}?mode=ro', uri=True)
    conn_b = sqlite3.connect(f'file:{candidate / "dex_index.db"}?mode=ro', uri=True)
    tmp_db = output_db.with_name(output_db.name + '.tmp')
    if tmp_db.exists():
        tmp_db.unlink()
    output_db.parent.mkdir(parents=True, exist_ok=True)
    out_conn = sqlite3.connect(str(tmp_db))

    try:
        out_conn.execute('PRAGMA synchronous = OFF')
        out_conn.execute('PRAGMA journal_mode = OFF')
        out_conn.execute('PRAGMA temp_store = MEMORY')
        out_conn.execute('PRAGMA cache_size = -65536')
        _create_schema(out_conn)

        has_idx_a = _has_strings_class_index(conn_a)
        has_idx_b = _has_strings_class_index(conn_b)
        has_sim_a = _has_method_simhash(conn_a)
        has_sim_b = _has_method_simhash(conn_b)
        has_fields_a = _has_fields_table(conn_a)
        has_fields_b = _has_fields_table(conn_b)
        schema_a = _read_db_schema_version(conn_a)
        schema_b = _read_db_schema_version(conn_b)

        pkgs_a, stats_a = _load_container_meta(conn_a)
        pkgs_b, stats_b = _load_container_meta(conn_b)

        sym_a = dict(conn_a.execute('SELECT id, desc FROM symbols'))
        sym_b = dict(conn_b.execute('SELECT id, desc FROM symbols'))

        all_pkgs = sorted(set(pkgs_a) | set(pkgs_b) | set(apk_only_packages))

        # Pass 1: classify packages and collect changed class pairs across all changed packages
        # so strings can be loaded cleanly even on v1 DBs without idx_strings_class.
        pkg_plans = []
        all_changed_a_ids = set()
        all_changed_b_ids = set()
        total_pkgs_num = len(all_pkgs)

        for pkg_idx, pkg in enumerate(all_pkgs, 1):
            if progress_cb is not None:
                progress_cb(pkg_idx, total_pkgs_num, f'DexDiff scan: {pkg}')
            ca_list = pkgs_a.get(pkg) or []
            cb_list = pkgs_b.get(pkg) or []
            kind = _package_kind(ca_list, cb_list)
            res_sim = resources_sim_map.get(pkg)

            if not ca_list and not cb_list:
                # Resource-only package (no DEX containers on either side)
                pkg_status = apk_only_packages.get(pkg, 'unchanged')
                if pkg_status == 'unchanged' and res_sim is not None and res_sim < 1.0:
                    pkg_status = 'changed'
                pkg_plans.append({
                    'pkg': pkg, 'kind': kind, 'status': pkg_status,
                    'dex_sim': None, 'res_sim': res_sim,
                    'c_total': 0, 'c_unch': 0, 'c_chg': 0, 'c_ren': 0,
                    'c_add': 0, 'c_rem': 0,
                    'm_total': 0, 'm_chg': 0, 'm_add': 0, 'm_rem': 0,
                    'changed_pairs': [], 'renamed_pairs': [],
                    'added_classes': [], 'removed_classes': [],
                })
                continue

            if not ca_list:
                outer_b, inners_b = _load_package_classes(conn_b, cb_list)
                for outer_d, inner_map in inners_b.items():
                    if outer_d not in outer_b:
                        outer_b.update(inner_map)
                c_add = len(outer_b)
                m_add = sum(v[5] for v in outer_b.values())
                dex_sim = 0.0 if c_add > 0 else None
                pkg_plans.append({
                    'pkg': pkg, 'kind': kind, 'status': 'added',
                    'dex_sim': dex_sim, 'res_sim': res_sim,
                    'c_total': c_add, 'c_unch': 0, 'c_chg': 0, 'c_ren': 0,
                    'c_add': c_add, 'c_rem': 0,
                    'm_total': m_add, 'm_chg': 0, 'm_add': m_add, 'm_rem': 0,
                    'changed_pairs': [], 'renamed_pairs': [],
                    'added_classes': [(d, v, len(inners_b.get(d, {}))) for d, v in sorted(outer_b.items())],
                    'removed_classes': [],
                })
                continue

            if not cb_list:
                outer_a, inners_a = _load_package_classes(conn_a, ca_list)
                for outer_d, inner_map in inners_a.items():
                    if outer_d not in outer_a:
                        outer_a.update(inner_map)
                c_rem = len(outer_a)
                m_rem = sum(v[5] for v in outer_a.values())
                dex_sim = 0.0 if c_rem > 0 else None
                pkg_plans.append({
                    'pkg': pkg, 'kind': kind, 'status': 'removed',
                    'dex_sim': dex_sim, 'res_sim': res_sim,
                    'c_total': c_rem, 'c_unch': 0, 'c_chg': 0, 'c_ren': 0,
                    'c_add': 0, 'c_rem': c_rem,
                    'm_total': m_rem, 'm_chg': 0, 'm_add': 0, 'm_rem': m_rem,
                    'changed_pairs': [], 'renamed_pairs': [],
                    'added_classes': [],
                    'removed_classes': [(d, v, len(inners_a.get(d, {}))) for d, v in sorted(outer_a.items())],
                })
                continue

            # Both sides have containers: fast-path identical container SHA-256 sets
            shas_a = sorted(sha for _cid, _rel, _k, sha in ca_list)
            shas_b = sorted(sha for _cid, _rel, _k, sha in cb_list)
            if shas_a == shas_b and all(shas_a):
                c_cnt = sum(stats_b.get(cid, (0, 0))[0] for cid, *_ in cb_list)
                m_cnt = sum(stats_b.get(cid, (0, 0))[1] for cid, *_ in cb_list)
                dex_sim = 1.0 if c_cnt > 0 else None
                pkg_status = 'changed' if (res_sim is not None and res_sim < 1.0) else 'unchanged'
                pkg_plans.append({
                    'pkg': pkg, 'kind': kind, 'status': pkg_status,
                    'dex_sim': dex_sim, 'res_sim': res_sim,
                    'c_total': c_cnt, 'c_unch': c_cnt, 'c_chg': 0, 'c_ren': 0,
                    'c_add': 0, 'c_rem': 0,
                    'm_total': m_cnt, 'm_chg': 0, 'm_add': 0, 'm_rem': 0,
                    'changed_pairs': [], 'renamed_pairs': [],
                    'added_classes': [], 'removed_classes': [],
                })
                continue

            # Container(s) changed: compare outer classes (folding inner classes under their outer class)
            classes_a, inners_a = _load_package_classes(conn_a, ca_list)
            classes_b, inners_b = _load_package_classes(conn_b, cb_list)
            all_outers = set(classes_a) | set(classes_b)
            for outer_d, inner_map in list(inners_a.items()):
                if outer_d not in all_outers:
                    classes_a.update(inner_map)
                    del inners_a[outer_d]
            for outer_d, inner_map in list(inners_b.items()):
                if outer_d not in all_outers:
                    classes_b.update(inner_map)
                    del inners_b[outer_d]

            if not classes_a and not classes_b:
                pkg_status = 'changed' if (res_sim is not None and res_sim < 1.0) else 'unchanged'
                pkg_plans.append({
                    'pkg': pkg, 'kind': kind, 'status': pkg_status,
                    'dex_sim': None, 'res_sim': res_sim,
                    'c_total': 0, 'c_unch': 0, 'c_chg': 0, 'c_ren': 0,
                    'c_add': 0, 'c_rem': 0,
                    'm_total': 0, 'm_chg': 0, 'm_add': 0, 'm_rem': 0,
                    'changed_pairs': [], 'renamed_pairs': [],
                    'added_classes': [], 'removed_classes': [],
                })
                continue

            common = set(classes_a) & set(classes_b)
            only_a = set(classes_a) - common
            only_b = set(classes_b) - common

            c_unch = 0
            m_unch = 0
            matched_w = 0
            total_w = 0
            changed_pairs = []

            for desc in sorted(common):
                va = classes_a[desc]
                vb = classes_b[desc]
                ic_total, ic_unch, ic_chg_pairs, ic_added, ic_removed = _diff_inner_classes(
                    inners_a.get(desc) or {}, inners_b.get(desc) or {}
                )
                inners_changed = bool(ic_chg_pairs or ic_added or ic_removed)
                if va[2] == vb[2] and not inners_changed:  # exact_hash match & all inners unchanged
                    w = max(1, va[5], vb[5])
                    total_w += w
                    c_unch += 1
                    m_unch += vb[5]
                    matched_w += w
                elif va[2] != vb[2] and (_is_obfuscated_class(desc, va[4]) or _is_obfuscated_class(desc, vb[4])):
                    # R8 reuses short obfuscated names (La;, Lb;, La0a;...) across builds;
                    # do not blindly pair La;(old) with La;(new) when exact_hash differs.
                    # Release both sides to Stage 1 (fuzzy_hash) & Stage 2 (SimHash fuzzy pairing).
                    only_a.add(desc)
                    only_b.add(desc)
                else:
                    w = max(1, va[5], vb[5])
                    total_w += w
                    ic_diff = (ic_total, ic_unch, ic_chg_pairs, ic_added, ic_removed)
                    changed_pairs.append((desc, None, va, vb, ic_diff))
                    all_changed_a_ids.add(va[0])
                    all_changed_b_ids.add(vb[0])
                    for _nb, _oldn, _db, iva, ivb, _isanon in ic_chg_pairs:
                        all_changed_a_ids.add(iva[0])
                        all_changed_b_ids.add(ivb[0])

            renamed_pairs = []
            if only_a and only_b:
                fa_buckets = {}
                for desc in only_a:
                    fa_buckets.setdefault(classes_a[desc][3], []).append(desc)
                fb_buckets = {}
                for desc in only_b:
                    fb_buckets.setdefault(classes_b[desc][3], []).append(desc)
                matched_a = set()
                matched_b = set()
                for fh, da_list in fa_buckets.items():
                    db_list = fb_buckets.get(fh)
                    if not db_list:
                        continue
                    # First pair any identical descriptor with identical fuzzy_hash
                    same_descs = sorted(set(da_list) & set(db_list))
                    for d in same_descs:
                        matched_a.add(d)
                        matched_b.add(d)
                        va, vb = classes_a[d], classes_b[d]
                        ic_diff = _diff_inner_classes(
                            inners_a.get(d) or {}, inners_b.get(d) or {}
                        )
                        w = max(1, va[5], vb[5])
                        total_w += w
                        if ic_diff[2] or ic_diff[3] or ic_diff[4]:
                            changed_pairs.append((d, None, va, vb, ic_diff))
                            all_changed_a_ids.add(va[0])
                            all_changed_b_ids.add(vb[0])
                            for _nb, _oldn, _db, iva, ivb, _isanon in ic_diff[2]:
                                all_changed_a_ids.add(iva[0])
                                all_changed_b_ids.add(ivb[0])
                        else:
                            c_unch += 1
                            m_unch += vb[5]
                            matched_w += w
                    rem_da = sorted(
                        (d for d in da_list if d not in matched_a),
                        key=lambda d: (classes_a[d][5], d),
                    )
                    rem_db = sorted(
                        (d for d in db_list if d not in matched_b),
                        key=lambda d: (classes_b[d][5], d),
                    )
                    n_ren = min(len(rem_da), len(rem_db))
                    for i in range(n_ren):
                        da, db = rem_da[i], rem_db[i]
                        matched_a.add(da)
                        matched_b.add(db)
                        va, vb = classes_a[da], classes_b[db]
                        w = max(1, va[5], vb[5])
                        matched_w += w
                        total_w += w
                        m_unch += vb[5]
                        renamed_pairs.append((da, db, va, vb, len(inners_b.get(db, {}))))
                only_a -= matched_a
                only_b -= matched_b
                renamed_pairs.sort(key=lambda x: x[1])

            # Stage 2: R8 obfuscated 'renamed + modified' class fuzzy pairing via shared SimHash engine
            if only_a and only_b and has_sim_a and has_sim_b:
                obf_only_a = sorted(d for d in only_a if _is_obfuscated_class(d, classes_a[d][4]))
                obf_only_b = sorted(d for d in only_b if _is_obfuscated_class(d, classes_b[d][4]))
                if obf_only_a and obf_only_b:
                    fuzzy_cls_pairs = _fuzzy_pair_obfuscated_classes(
                        conn_a, conn_b, classes_a, classes_b,
                        obf_only_a, obf_only_b, has_idx_a, has_idx_b,
                    )
                    for da, db, _score in fuzzy_cls_pairs:
                        only_a.discard(da)
                        only_b.discard(db)
                        va, vb = classes_a[da], classes_b[db]
                        ic_diff = _diff_inner_classes(
                            inners_a.get(da) or {}, inners_b.get(db) or {}
                        )
                        w = max(1, va[5], vb[5])
                        total_w += w
                        changed_pairs.append((db, None if da == db else da, va, vb, ic_diff))
                        all_changed_a_ids.add(va[0])
                        all_changed_b_ids.add(vb[0])
                        for _nb, _oldn, _db, iva, ivb, _isanon in ic_diff[2]:
                            all_changed_a_ids.add(iva[0])
                            all_changed_b_ids.add(ivb[0])
                    if fuzzy_cls_pairs:
                        changed_pairs.sort(key=lambda x: x[0])

            added_classes = [(d, classes_b[d], len(inners_b.get(d, {}))) for d in sorted(only_b)]
            removed_classes = [(d, classes_a[d], len(inners_a.get(d, {}))) for d in sorted(only_a)]
            for _d, va, _ic in removed_classes:
                total_w += max(1, va[5])
            for _d, vb, _ic in added_classes:
                total_w += max(1, vb[5])

            dex_sim = round_similarity(matched_w / total_w) if total_w > 0 else 1.0
            c_chg = len(changed_pairs)
            c_ren = len(renamed_pairs)
            c_add = len(added_classes)
            c_rem = len(removed_classes)
            c_total = c_unch + c_chg + c_ren + c_add + c_rem
            has_any_change = (c_chg > 0 or c_ren > 0 or c_add > 0 or c_rem > 0
                              or (res_sim is not None and res_sim < 1.0))

            pkg_plans.append({
                'pkg': pkg, 'kind': kind,
                'status': 'changed' if has_any_change else 'unchanged',
                'dex_sim': dex_sim, 'res_sim': res_sim,
                'matched_w': float(matched_w), 'total_w': float(total_w),
                'c_total': c_total, 'c_unch': c_unch, 'c_chg': c_chg,
                'c_ren': c_ren, 'c_add': c_add, 'c_rem': c_rem,
                'm_total': m_unch,  # updated in Pass 2 with changed/added/removed methods
                'm_chg': 0, 'm_add': 0, 'm_rem': 0,
                'changed_pairs': changed_pairs,
                'renamed_pairs': renamed_pairs,
                'added_classes': added_classes,
                'removed_classes': removed_classes,
            })

        # Pass 2: batch-load methods/strings/edges for all changed classes & write DB
        strings_a = _batch_load_strings(conn_a, all_changed_a_ids, has_idx_a)
        strings_b = _batch_load_strings(conn_b, all_changed_b_ids, has_idx_b)

        next_pkg_id = 1
        next_cls_id = 1
        next_meth_id = 1
        next_field_id = 1
        next_inline_id = 1
        class_rows = []
        method_rows = []
        field_rows = []
        inline_rows = []
        pkg_rows = []

        total_pkgs_changed = 0
        total_classes_written = 0
        total_methods_written = 0
        total_fields_written = 0
        total_inlines_written = 0
        plans_with_changes = sum(1 for p in pkg_plans if p['changed_pairs'] or p['renamed_pairs']
                                 or p['added_classes'] or p['removed_classes'])
        written_changed_pkgs = 0

        for plan in pkg_plans:
            pkg = plan['pkg']
            pkg_id = next_pkg_id
            next_pkg_id += 1

            changed_pairs = plan['changed_pairs']
            has_class_work = bool(changed_pairs or plan['renamed_pairs']
                                  or plan['added_classes'] or plan['removed_classes'])
            if has_class_work and progress_cb is not None:
                written_changed_pkgs += 1
                progress_cb(written_changed_pkgs, plans_with_changes, f'DexDiff write: {pkg}')
            if changed_pairs:
                ca_ids = []
                cb_ids = []
                for _d, _old_d, va, vb, ic_diff in changed_pairs:
                    ca_ids.append(va[0])
                    cb_ids.append(vb[0])
                    for _nb, _oldn, _db, iva, ivb, _isanon in ic_diff[2]:
                        ca_ids.append(iva[0])
                        cb_ids.append(ivb[0])
                methods_a_map = _batch_load_methods(conn_a, ca_ids, has_sim_a)
                methods_b_map = _batch_load_methods(conn_b, cb_ids, has_sim_b)
                fields_a_map = _batch_load_fields(conn_a, ca_ids, has_fields_a)
                fields_b_map = _batch_load_fields(conn_b, cb_ids, has_fields_b)
                callees_a_map = _batch_load_callees(conn_a, ca_ids, sym_a)
                callees_b_map = _batch_load_callees(conn_b, cb_ids, sym_b)
            else:
                methods_a_map = {}
                methods_b_map = {}
                fields_a_map = {}
                fields_b_map = {}
                callees_a_map = {}
                callees_b_map = {}

            pkg_m_total = plan['m_total']
            pkg_m_chg = plan['m_chg']
            pkg_m_add = plan['m_add']
            pkg_m_rem = plan['m_rem']
            pkg_matched_w = plan.get('matched_w', 0.0)
            pkg_total_w = plan.get('total_w', 0.0)

            for desc, old_desc, va, vb, ic_diff in changed_pairs:
                cls_id = next_cls_id
                next_cls_id += 1
                total_classes_written += 1

                cid_a, rel_a, _ea, _fa, _obf_a, _mc_a, _fc_a, _sa_sup, _sa_if = va
                cid_b, rel_b, _eb, _fb, obf_b, _mc_b, _fc_b, _sb_sup, _sb_if = vb
                ma = methods_a_map.get(cid_a) or {}
                mb = methods_b_map.get(cid_b) or {}
                fa = fields_a_map.get(cid_a) or {}
                fb = fields_b_map.get(cid_b) or {}
                sa_set = strings_a.get(cid_a) or set()
                sb_set = strings_b.get(cid_b) or set()
                ea_set = callees_a_map.get(cid_a) or set()
                eb_set = callees_b_map.get(cid_b) or set()

                is_comp = 1 if (pkg, desc) in component_pkg_descs else 0
                is_binder = 1 if desc in binder_impl_descs else 0
                ep_names = set()
                if is_comp:
                    ep_names |= component_entrypoint_names.get((pkg, desc), set())
                if is_binder:
                    ep_names |= binder_aidl_method_names.get(desc, set())

                cm_total, matched_mw, total_mw, m_chg_list, m_add_list, m_rem_list = (
                    _diff_method_maps(ma, mb)
                )
                cm_chg = len(m_chg_list)
                cm_add = len(m_add_list)
                cm_rem = len(m_rem_list)

                for m_name, m_proto, m_name_a, raw_msim, wa, wb, has_both_sim in m_chg_list:
                    is_ep = 1 if (m_name in ep_names or m_name_a in ep_names) else 0
                    out_msim = round_similarity(raw_msim) if has_both_sim else None
                    method_rows.append((
                        next_meth_id, cls_id, m_name, m_proto, 'changed',
                        out_msim, wa, wb, is_ep,
                    ))
                    next_meth_id += 1
                    total_methods_written += 1

                for m_name, m_proto, wb in m_add_list:
                    is_ep = 1 if m_name in ep_names else 0
                    method_rows.append((
                        next_meth_id, cls_id, m_name, m_proto, 'added',
                        0.0, None, wb, is_ep,
                    ))
                    next_meth_id += 1
                    total_methods_written += 1

                for m_name, m_proto, wa in m_rem_list:
                    is_ep = 1 if m_name in ep_names else 0
                    method_rows.append((
                        next_meth_id, cls_id, m_name, m_proto, 'removed',
                        0.0, wa, None, is_ep,
                    ))
                    next_meth_id += 1
                    total_methods_written += 1

                # Field diff (literals + object-reference initializers)
                all_fnames = sorted(set(fa) | set(fb))
                matched_f = 0
                cf_chg = 0
                cf_add = 0
                cf_rem = 0
                for fname in all_fnames:
                    fva = fa.get(fname)
                    fvb = fb.get(fname)
                    if fva is not None and fvb is not None:
                        if fva == fvb:
                            matched_f += 1
                        else:
                            cf_chg += 1
                            ftype_b, fflags_b, _fvh_b = fvb
                            field_rows.append((
                                next_field_id, cls_id, fname, ftype_b, fflags_b,
                                'changed', 1 if (fflags_b & 0x8) else 0,
                            ))
                            next_field_id += 1
                            total_fields_written += 1
                    elif fvb is not None:
                        cf_add += 1
                        ftype_b, fflags_b, _fvh_b = fvb
                        field_rows.append((
                            next_field_id, cls_id, fname, ftype_b, fflags_b,
                            'added', 1 if (fflags_b & 0x8) else 0,
                        ))
                        next_field_id += 1
                        total_fields_written += 1
                    else:
                        cf_rem += 1
                        ftype_a, fflags_a, _fvh_a = fva
                        field_rows.append((
                            next_field_id, cls_id, fname, ftype_a, fflags_a,
                            'removed', 1 if (fflags_a & 0x8) else 0,
                        ))
                        next_field_id += 1
                        total_fields_written += 1

                # Inline (inner + anonymous) classes diff folded into outer class (code-volume weighted)
                ic_total, ic_unch_w, ic_chg_pairs, ic_added, ic_removed = ic_diff
                ic_matched_w = float(ic_unch_w)
                ic_total_w = float(ic_unch_w)
                for iname, old_iname, idesc, iva, ivb, is_anon in ic_chg_pairs:
                    ic_sim, ic_vol = _compute_inline_class_similarity(
                        iva[0], ivb[0],
                        methods_a_map, methods_b_map,
                        fields_a_map, fields_b_map,
                        strings_a, strings_b,
                        callees_a_map, callees_b_map,
                    )
                    ic_matched_w += ic_vol * ic_sim
                    ic_total_w += ic_vol
                    inline_rows.append((
                        next_inline_id, cls_id, iname, old_iname, idesc,
                        'changed', ic_sim, is_anon,
                    ))
                    next_inline_id += 1
                    total_inlines_written += 1
                for iname, idesc, ivb, is_anon in ic_added:
                    ic_total_w += _estimate_inner_weight(ivb)
                    inline_rows.append((
                        next_inline_id, cls_id, iname, None, idesc,
                        'added', 0.0, is_anon,
                    ))
                    next_inline_id += 1
                    total_inlines_written += 1
                for iname, idesc, iva, is_anon in ic_removed:
                    ic_total_w += _estimate_inner_weight(iva)
                    inline_rows.append((
                        next_inline_id, cls_id, iname, None, idesc,
                        'removed', 0.0, is_anon,
                    ))
                    next_inline_id += 1
                    total_inlines_written += 1

                # Code-volume proportional weighting for core body (methods + fields + inline classes),
                # blended with secondary semantic signals (strings + call edges).
                method_sim_val = None
                field_sim_val = None
                inline_sim_val = None
                string_sim_val = None
                edge_sim_val = None

                code_matched_w = 0.0
                code_total_w = 0.0
                if total_mw > 0:
                    method_sim_raw = matched_mw / total_mw
                    method_sim_val = round_similarity(method_sim_raw)
                    code_matched_w += matched_mw
                    code_total_w += total_mw
                if all_fnames:
                    field_sim_raw = matched_f / len(all_fnames)
                    field_sim_val = round_similarity(field_sim_raw)
                    fw = len(all_fnames) * 2.0
                    code_matched_w += fw * field_sim_raw
                    code_total_w += fw
                if ic_total > 0 and ic_total_w > 0:
                    inline_sim_raw = ic_matched_w / ic_total_w
                    inline_sim_val = round_similarity(inline_sim_raw)
                    code_matched_w += ic_matched_w
                    code_total_w += ic_total_w

                dims = []
                if code_total_w > 0:
                    dims.append((0.85, code_matched_w / code_total_w))
                if sa_set or sb_set:
                    string_sim_raw = len(sa_set & sb_set) / len(sa_set | sb_set)
                    string_sim_val = round_similarity(string_sim_raw)
                    dims.append((0.075, string_sim_raw))
                if ea_set or eb_set:
                    edge_sim_raw = len(ea_set & eb_set) / len(ea_set | eb_set)
                    edge_sim_val = round_similarity(edge_sim_raw)
                    dims.append((0.075, edge_sim_raw))

                if dims:
                    total_dim_w = sum(w for w, _ in dims)
                    cls_sim = round_similarity(sum(w * v for w, v in dims) / total_dim_w)
                    if cls_sim >= 1.0:
                        cls_sim = 0.999
                else:
                    cls_sim = 0.0

                pkg_matched_w += max(1, va[5], vb[5]) * cls_sim
                cf_total = len(all_fnames)
                pkg_m_total += cm_total
                pkg_m_chg += cm_chg
                pkg_m_add += cm_add
                pkg_m_rem += cm_rem

                class_rows.append((
                    cls_id, pkg_id, desc, old_desc, rel_a, rel_b, 'changed',
                    cls_sim, method_sim_val, field_sim_val, inline_sim_val,
                    string_sim_val, edge_sim_val,
                    obf_b, is_comp, is_binder, cm_total, cm_chg, cm_add, cm_rem,
                    cf_total, cf_chg, cf_add, cf_rem,
                    ic_total, len(ic_chg_pairs), len(ic_added), len(ic_removed),
                ))
                if (len(class_rows) >= _INSERT_BATCH
                        or len(method_rows) >= _INSERT_BATCH
                        or len(field_rows) >= _INSERT_BATCH
                        or len(inline_rows) >= _INSERT_BATCH):
                    _flush_batches(out_conn, class_rows, method_rows, field_rows, inline_rows)

            for da, db, va, vb, ic_cnt in plan['renamed_pairs']:
                cls_id = next_cls_id
                next_cls_id += 1
                total_classes_written += 1
                is_comp = 1 if (pkg, db) in component_pkg_descs else 0
                is_binder = 1 if db in binder_impl_descs else 0
                class_rows.append((
                    cls_id, pkg_id, db, da, va[1], vb[1], 'renamed',
                    1.0, 1.0, 1.0 if vb[6] > 0 else None, 1.0 if ic_cnt > 0 else None, None, None,
                    vb[4], is_comp, is_binder, vb[5], 0, 0, 0,
                    vb[6], 0, 0, 0,
                    ic_cnt, 0, 0, 0,
                ))
                if len(class_rows) >= _INSERT_BATCH:
                    _flush_batches(out_conn, class_rows, method_rows, field_rows, inline_rows)

            for desc, vb, ic_cnt in plan['added_classes']:
                cls_id = next_cls_id
                next_cls_id += 1
                total_classes_written += 1
                is_comp = 1 if (pkg, desc) in component_pkg_descs else 0
                is_binder = 1 if desc in binder_impl_descs else 0
                pkg_m_total += vb[5]
                pkg_m_add += vb[5]
                class_rows.append((
                    cls_id, pkg_id, desc, None, None, vb[1], 'added',
                    0.0, None, None, None, None, None,
                    vb[4], is_comp, is_binder, vb[5], 0, vb[5], 0,
                    vb[6], 0, vb[6], 0,
                    ic_cnt, 0, ic_cnt, 0,
                ))
                if len(class_rows) >= _INSERT_BATCH:
                    _flush_batches(out_conn, class_rows, method_rows, field_rows, inline_rows)

            for desc, va, ic_cnt in plan['removed_classes']:
                cls_id = next_cls_id
                next_cls_id += 1
                total_classes_written += 1
                is_comp = 1 if (pkg, desc) in component_pkg_descs else 0
                is_binder = 1 if desc in binder_impl_descs else 0
                pkg_m_total += va[5]
                pkg_m_rem += va[5]
                class_rows.append((
                    cls_id, pkg_id, desc, None, va[1], None, 'removed',
                    0.0, None, None, None, None, None,
                    va[4], is_comp, is_binder, va[5], 0, 0, va[5],
                    va[6], 0, 0, va[6],
                    ic_cnt, 0, 0, ic_cnt,
                ))
                if len(class_rows) >= _INSERT_BATCH:
                    _flush_batches(out_conn, class_rows, method_rows, field_rows, inline_rows)

            if plan['status'] == 'changed':
                total_pkgs_changed += 1
            pkg_dex_sim = (
                round_similarity(pkg_matched_w / pkg_total_w)
                if pkg_total_w > 0 else plan['dex_sim']
            )
            pkg_rows.append((
                pkg_id, pkg, plan['kind'], plan['status'],
                pkg_dex_sim, plan['res_sim'],
                plan['c_total'], plan['c_unch'], plan['c_chg'],
                plan['c_ren'], plan['c_add'], plan['c_rem'],
                pkg_m_total, pkg_m_chg, pkg_m_add, pkg_m_rem,
            ))

        _flush_batches(out_conn, class_rows, method_rows, field_rows, inline_rows)
        out_conn.executemany(
            'INSERT INTO packages('
            'id, name, kind, status, dex_similarity, resources_similarity, '
            'classes_total, classes_unchanged, classes_changed, classes_renamed, '
            'classes_added, classes_removed, methods_total, methods_changed, '
            'methods_added, methods_removed) '
            'VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)',
            pkg_rows,
        )

        meta_rows = [
            ('schema_version', str(SCHEMA_VERSION)),
            ('storage_mode', 'changed_only'),
            ('generated_at', datetime.now().astimezone().isoformat(timespec='seconds')),
            ('baseline_dir', str(baseline)),
            ('candidate_dir', str(candidate)),
            ('baseline_dex_schema', str(schema_a)),
            ('candidate_dex_schema', str(schema_b)),
            ('package_count', str(len(pkg_rows))),
            ('changed_package_count', str(total_pkgs_changed)),
            ('class_row_count', str(total_classes_written)),
            ('method_row_count', str(total_methods_written)),
            ('field_row_count', str(total_fields_written)),
            ('inline_class_row_count', str(total_inlines_written)),
        ]
        out_conn.executemany('INSERT INTO meta(key, value) VALUES(?,?)', meta_rows)
        if progress_cb is not None:
            progress_cb(1, 2, 'DexDiff indexing...')
        _create_indexes(out_conn)
        out_conn.commit()
        if progress_cb is not None:
            progress_cb(2, 2, 'DexDiff done')
        out_conn.close()
        out_conn = None
        os.replace(tmp_db, output_db)

        return {
            'packages': len(pkg_rows),
            'changed_packages': total_pkgs_changed,
            'classes_written': total_classes_written,
            'methods_written': total_methods_written,
            'fields_written': total_fields_written,
            'inline_classes_written': total_inlines_written,
        }
    finally:
        conn_a.close()
        conn_b.close()
        if out_conn is not None:
            try:
                out_conn.close()
            except sqlite3.Error:
                pass
        if tmp_db.exists():
            try:
                tmp_db.unlink()
            except OSError:
                pass


def _compute_inline_class_similarity(cid_a, cid_b, methods_a_map, methods_b_map,
                                     fields_a_map, fields_b_map, strings_a, strings_b,
                                     callees_a_map, callees_b_map):
    """Return (rounded_similarity, code_volume_weight) for a changed inner class."""
    ma = methods_a_map.get(cid_a) or {}
    mb = methods_b_map.get(cid_b) or {}
    fa = fields_a_map.get(cid_a) or {}
    fb = fields_b_map.get(cid_b) or {}
    sa_set = strings_a.get(cid_a) or set()
    sb_set = strings_b.get(cid_b) or set()
    ea_set = callees_a_map.get(cid_a) or set()
    eb_set = callees_b_map.get(cid_b) or set()

    code_matched_w = 0.0
    code_total_w = 0.0
    if ma or mb:
        _cm_t, matched_mw, total_mw, _mc, _ma, _mr = _diff_method_maps(ma, mb)
        code_matched_w += matched_mw
        code_total_w += total_mw
    if fa or fb:
        all_f = set(fa) | set(fb)
        matched_f = sum(1 for k in all_f if fa.get(k) == fb.get(k))
        code_matched_w += matched_f * 2.0
        code_total_w += len(all_f) * 2.0

    dims = []
    if code_total_w > 0:
        dims.append((0.85, code_matched_w / code_total_w))
    if sa_set or sb_set:
        dims.append((0.075, len(sa_set & sb_set) / len(sa_set | sb_set)))
    if ea_set or eb_set:
        dims.append((0.075, len(ea_set & eb_set) / len(ea_set | eb_set)))
    if not dims:
        return 0.0, 1.0
    total_w = sum(w for w, _ in dims)
    sim = round_similarity(sum(w * v for w, v in dims) / total_w)
    return (0.999 if sim >= 1.0 else sim), max(1.0, code_total_w)


class DexDiffDbReader:
    """Read-only query helper over <candidate>/dex_diff.db for diff.json assembly."""

    def __init__(self, db_path):
        self.db_path = Path(db_path)
        self.conn = sqlite3.connect(f'file:{self.db_path}?mode=ro', uri=True)
        self.packages_by_name = {}
        self.package_id_by_name = {}
        for row in self.conn.execute(
                'SELECT id, name, kind, status, dex_similarity, resources_similarity '
                'FROM packages'):
            pid, name, kind, status, dex_sim, res_sim = row
            self.package_id_by_name[name] = pid
            self.packages_by_name[name] = {
                'id': pid, 'name': name, 'kind': kind, 'status': status,
                'dex_similarity': dex_sim, 'resources_similarity': res_sim,
            }
        self._class_cache = {}
        self._methods_cache = {}
        self._fields_cache = {}
        self._inlines_cache = {}
        self._has_fields = bool(self.conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='fields'"
        ).fetchone())
        self._has_inlines = bool(self.conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='inline_classes'"
        ).fetchone())

    def close(self):
        try:
            self.conn.close()
        except sqlite3.Error:
            pass

    def get_package_dex_similarity(self, package_name):
        info = self.packages_by_name.get(package_name)
        return info['dex_similarity'] if info else None

    def get_package_resources_similarity(self, package_name):
        info = self.packages_by_name.get(package_name)
        return info['resources_similarity'] if info else None

    def get_class_info(self, desc, package_name=None):
        """Return {'id', 'status', 'similarity', 'package_id', 'is_inline'} for a changed class or inner class."""
        cache_key = (package_name, desc)
        if cache_key in self._class_cache:
            return self._class_cache[cache_key]
        row = None
        is_inline = False
        if package_name is not None:
            pid = self.package_id_by_name.get(package_name)
            if pid is not None:
                row = self.conn.execute(
                    'SELECT id, package_id, status, similarity FROM classes '
                    'WHERE package_id = ? AND desc = ? LIMIT 1',
                    (pid, desc),
                ).fetchone()
                if row is None and self._has_inlines and '$' in desc:
                    row = self.conn.execute(
                        'SELECT ic.id, c.package_id, ic.status, ic.similarity '
                        'FROM inline_classes ic JOIN classes c ON ic.class_id = c.id '
                        'WHERE c.package_id = ? AND ic.desc = ? LIMIT 1',
                        (pid, desc),
                    ).fetchone()
                    if row is not None:
                        is_inline = True
        if row is None:
            row = self.conn.execute(
                'SELECT id, package_id, status, similarity FROM classes '
                'WHERE desc = ? ORDER BY CASE status WHEN "changed" THEN 0 ELSE 1 END, id LIMIT 1',
                (desc,),
            ).fetchone()
            if row is None and self._has_inlines and '$' in desc:
                row = self.conn.execute(
                    'SELECT ic.id, c.package_id, ic.status, ic.similarity '
                    'FROM inline_classes ic JOIN classes c ON ic.class_id = c.id '
                    'WHERE ic.desc = ? '
                    'ORDER BY CASE ic.status WHEN "changed" THEN 0 ELSE 1 END, ic.id LIMIT 1',
                    (desc,),
                ).fetchone()
                if row is not None:
                    is_inline = True
        hit = (
            {
                'id': row[0], 'package_id': row[1], 'status': row[2],
                'similarity': row[3], 'is_inline': is_inline,
            }
            if row else None
        )
        self._class_cache[cache_key] = hit
        return hit

    def get_changed_methods(self, class_row_id):
        """Return {f'{name}{proto}': similarity_or_None} for changed/added methods of a class."""
        if class_row_id in self._methods_cache:
            return self._methods_cache[class_row_id]
        mapping = {}
        for name, proto, status, sim in self.conn.execute(
                'SELECT name, proto, status, similarity FROM methods WHERE class_id = ?',
                (class_row_id,)):
            if status in ('changed', 'added'):
                mapping[f'{name}{proto}'] = sim if status == 'changed' else None
        self._methods_cache[class_row_id] = mapping
        return mapping

    def get_changed_fields(self, class_row_id):
        """Return {'added': [...], 'removed': [...], 'changed': [...]} field names for a class."""
        if class_row_id in self._fields_cache:
            return self._fields_cache[class_row_id]
        grouped = {'added': [], 'removed': [], 'changed': []}
        if self._has_fields:
            for name, status in self.conn.execute(
                    'SELECT name, status FROM fields WHERE class_id = ? ORDER BY name',
                    (class_row_id,)):
                if status in grouped:
                    grouped[status].append(name)
        self._fields_cache[class_row_id] = grouped
        return grouped

    def get_changed_inline_classes(self, class_row_id):
        """Return {'added': [...], 'removed': [...], 'changed': [...]} inner class names for an outer class."""
        if class_row_id in self._inlines_cache:
            return self._inlines_cache[class_row_id]
        grouped = {'added': [], 'removed': [], 'changed': []}
        if self._has_inlines:
            for name, status in self.conn.execute(
                    'SELECT name, status FROM inline_classes WHERE class_id = ? ORDER BY name',
                    (class_row_id,)):
                if status in grouped:
                    grouped[status].append(name)
        self._inlines_cache[class_row_id] = grouped
        return grouped
