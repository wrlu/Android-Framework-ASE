#!/usr/bin/env python3
"""Two-layer APK resource similarity analyzer (pure Python stdlib).

Layer 1 (fast, zero decompression):
  - Scans ZIP Central Directory entries across a package's APKs, excluding
    AndroidManifest.xml, root classes*.dex, META-INF/*, lib/*, and signing stamps.
  - Exact match on (path, crc, size), plus 1-to-1 (ext, size, crc) cancellation
    for AAPT2/R8 obfuscated resource paths (e.g. res/a1.xml -> res/b2.xml).

Layer 2 (semantic, on-demand decompression only when CRC differs):
  - resources.arsc: binary ResTable parser extracting logical entries keyed by
    (package, type, entry_name, config) with 0x01/0x7f resource ID normalization.
  - Binary XML (res/**/*.xml): AXML parser extracting normalized element/attribute
    tokens with resource ID normalization (falls back to text lines for plain XML).
  - Text assets (assets/**): line-set Jaccard for text formats (<= 2 MiB).

Combined package score (renormalized over non-empty dimensions):
  0.40 * arsc_similarity + 0.60 * files_similarity
"""

import hashlib
import math
import os
import struct
import zipfile
from collections import Counter

# Resource chunk types (Android ResChunk_header.type)
_RES_STRING_POOL_TYPE = 0x0001
_RES_TABLE_TYPE = 0x0002
_RES_XML_TYPE = 0x0003
_RES_XML_START_ELEMENT_TYPE = 0x0102
_RES_TABLE_PACKAGE_TYPE = 0x0200
_RES_TABLE_TYPE_TYPE = 0x0201

# ResStringPool_header.flags
_UTF8_FLAG = 1 << 8

# ResTable_type.flags
_TYPE_FLAG_SPARSE = 0x01
_TYPE_FLAG_OFFSET16 = 0x02

# ResTable_entry.flags
_ENTRY_FLAG_COMPLEX = 0x0001
_ENTRY_FLAG_COMPACT = 0x0008

# Res_value.dataType
_TYPE_REFERENCE = 0x01
_TYPE_ATTRIBUTE = 0x02
_TYPE_STRING = 0x03
_TYPE_DYNAMIC_REFERENCE = 0x07
_TYPE_DYNAMIC_ATTRIBUTE = 0x08

_REF_DATA_TYPES = frozenset((
    _TYPE_REFERENCE,
    _TYPE_ATTRIBUTE,
    _TYPE_DYNAMIC_REFERENCE,
    _TYPE_DYNAMIC_ATTRIBUTE,
))

_TEXT_ASSET_EXTS = frozenset((
    '.json', '.js', '.mjs', '.cjs', '.html', '.htm', '.css', '.xml',
    '.txt', '.yaml', '.yml', '.properties', '.conf', '.cfg', '.ini',
    '.proto', '.sql', '.csv', '.tsv', '.svg', '.md',
))

_MAX_SEMANTIC_BYTES = 2 * 1024 * 1024  # 2 MiB cap for per-file XML/text decompression
_ARSC_WEIGHT = 0.40
_FILES_WEIGHT = 0.60


def round_similarity(score):
    """Round similarity to 3 decimals without rounding values < 1.0 up to 1.0."""
    if score >= 1.0:
        return 1.0
    rounded = round(score, 3)
    return 0.999 if rounded >= 1.0 else rounded


def _is_resource_entry(name):
    if not name or name.endswith('/'):
        return False
    if name == 'AndroidManifest.xml' or name == 'stamp-cert-sha256':
        return False
    if name.startswith('META-INF/') or name.startswith('lib/'):
        return False
    if '/' not in name and name.startswith('classes') and name.endswith('.dex'):
        return False
    return True


def _normalize_res_value(data_type, data, global_strings):
    if data_type == _TYPE_STRING:
        if 0 <= data < len(global_strings):
            return ('S', global_strings[data])
        return ('S', data)
    if data_type in _REF_DATA_TYPES:
        pkg_id = (data >> 24) & 0xFF
        if pkg_id in (0x01, 0x7F):
            return ('R', data_type, pkg_id)
        return ('R', data_type, data)
    return (data_type, data)


def _read_utf8_len(buf, pos):
    first = buf[pos]
    pos += 1
    if first & 0x80:
        second = buf[pos]
        pos += 1
        return ((first & 0x7F) << 8) | second, pos
    return first, pos


def _read_utf16_len(buf, pos):
    first = struct.unpack_from('<H', buf, pos)[0]
    pos += 2
    if first & 0x8000:
        second = struct.unpack_from('<H', buf, pos)[0]
        pos += 2
        return ((first & 0x7FFF) << 16) | second, pos
    return first, pos


def _parse_string_pool(buf, start, size):
    """Parse a ResStringPool_header chunk and return list[str]."""
    if start + 28 > len(buf) or size < 28:
        return []
    _ctype, header_size, _csize, string_count, _style_count, flags, strings_start, _styles_start = (
        struct.unpack_from('<HHIIIIII', buf, start)
    )
    if string_count == 0:
        return []
    offsets_base = start + header_size
    data_base = start + strings_start
    end = min(len(buf), start + size)
    if offsets_base + string_count * 4 > end or data_base > end:
        return []

    is_utf8 = bool(flags & _UTF8_FLAG)
    offsets = struct.unpack_from(f'<{string_count}I', buf, offsets_base)
    strings = []
    for off in offsets:
        pos = data_base + off
        if pos >= end:
            strings.append('')
            continue
        try:
            if is_utf8:
                _u16_len, pos = _read_utf8_len(buf, pos)
                byte_len, pos = _read_utf8_len(buf, pos)
                raw = bytes(buf[pos:min(end, pos + byte_len)])
                strings.append(raw.decode('utf-8', errors='replace'))
            else:
                char_len, pos = _read_utf16_len(buf, pos)
                raw = bytes(buf[pos:min(end, pos + char_len * 2)])
                strings.append(raw.decode('utf-16-le', errors='replace'))
        except (IndexError, struct.error):
            strings.append('')
    return strings


def parse_arsc_entries(data):
    """Parse resources.arsc into {(pkg_name, type_name, entry_name, config_key): value_digest}.

    Returns None if data is not a valid RES_TABLE_TYPE chunk.
    """
    mv = memoryview(data)
    n = len(mv)
    if n < 12:
        return None
    ctype, header_size, csize = struct.unpack_from('<HHI', mv, 0)
    if ctype != _RES_TABLE_TYPE or header_size < 12:
        return None

    table_end = min(n, csize)
    pos = header_size
    global_strings = []
    entries = {}

    while pos + 8 <= table_end:
        ch_type, ch_hdr, ch_size = struct.unpack_from('<HHI', mv, pos)
        if ch_size < 8 or pos + ch_size > table_end:
            break
        if ch_type == _RES_STRING_POOL_TYPE and not global_strings:
            global_strings = _parse_string_pool(mv, pos, ch_size)
        elif ch_type == _RES_TABLE_PACKAGE_TYPE:
            _parse_arsc_package(mv, pos, ch_hdr, ch_size, global_strings, entries)
        pos += ch_size

    return entries


def _parse_arsc_package(mv, pkg_start, pkg_hdr, pkg_size, global_strings, out_entries):
    pkg_end = min(len(mv), pkg_start + pkg_size)
    if pkg_hdr < 284 or pkg_start + 284 > pkg_end:
        return
    # ResTable_package: header(8) + id(4) + name(256 UTF-16LE) + typeStrings(4) +
    # lastPublicType(4) + keyStrings(4) + lastPublicKey(4)
    raw_name = bytes(mv[pkg_start + 12:pkg_start + 268])
    pkg_name = raw_name.decode('utf-16-le', errors='replace').split('\x00', 1)[0]
    type_strings_off, _last_pub_type, key_strings_off, _last_pub_key = struct.unpack_from(
        '<IIII', mv, pkg_start + 268
    )
    type_id_offset = (
        struct.unpack_from('<I', mv, pkg_start + 284)[0]
        if pkg_hdr >= 288 and pkg_start + 288 <= pkg_end else 0
    )

    type_strings = []
    if type_strings_off and pkg_start + type_strings_off + 8 <= pkg_end:
        ts_pos = pkg_start + type_strings_off
        ts_type, _ts_hdr, ts_size = struct.unpack_from('<HHI', mv, ts_pos)
        if ts_type == _RES_STRING_POOL_TYPE:
            type_strings = _parse_string_pool(mv, ts_pos, ts_size)

    key_strings = []
    if key_strings_off and pkg_start + key_strings_off + 8 <= pkg_end:
        ks_pos = pkg_start + key_strings_off
        ks_type, _ks_hdr, ks_size = struct.unpack_from('<HHI', mv, ks_pos)
        if ks_type == _RES_STRING_POOL_TYPE:
            key_strings = _parse_string_pool(mv, ks_pos, ks_size)

    pos = pkg_start + pkg_hdr
    while pos + 8 <= pkg_end:
        ch_type, ch_hdr, ch_size = struct.unpack_from('<HHI', mv, pos)
        if ch_size < 8 or pos + ch_size > pkg_end:
            break
        if ch_type == _RES_TABLE_TYPE_TYPE:
            _parse_arsc_type(
                mv, pos, ch_hdr, ch_size, pkg_name,
                type_strings, key_strings, global_strings, out_entries,
                type_id_offset=type_id_offset,
            )
        pos += ch_size


def _parse_arsc_type(mv, start, hdr_size, size, pkg_name,
                     type_strings, key_strings, global_strings, out_entries,
                     type_id_offset=0):
    end = min(len(mv), start + size)
    if hdr_size < 24 or start + hdr_size > end:
        return
    type_id, flags, _reserved, entry_count, entries_start = struct.unpack_from(
        '<BBHII', mv, start + 8
    )
    if entry_count == 0 or type_id == 0:
        return
    type_idx = type_id - 1 - type_id_offset
    type_name = type_strings[type_idx] if 0 <= type_idx < len(type_strings) else f't{type_id}'

    # ResTable_config starts at start + 20; first 4 bytes are config size
    cfg_size = struct.unpack_from('<I', mv, start + 20)[0]
    cfg_end = min(start + hdr_size, start + 20 + max(4, cfg_size))
    config_key = bytes(mv[start + 24:cfg_end]).rstrip(b'\x00')

    offsets_pos = start + hdr_size
    entries_base = start + entries_start
    if entries_base > end:
        return

    is_sparse = bool(flags & _TYPE_FLAG_SPARSE)
    is_offset16 = bool(flags & _TYPE_FLAG_OFFSET16)

    if is_sparse:
        if offsets_pos + entry_count * 4 > end:
            return
        iter_offsets = (
            struct.unpack_from('<HH', mv, offsets_pos + i * 4)[1] * 4
            for i in range(entry_count)
        )
        no_entry = 0xFFFF * 4
    elif is_offset16:
        if offsets_pos + entry_count * 2 > end:
            return
        raw_offs = struct.unpack_from(f'<{entry_count}H', mv, offsets_pos)
        iter_offsets = (o * 4 for o in raw_offs)
        no_entry = 0xFFFF * 4
    else:
        if offsets_pos + entry_count * 4 > end:
            return
        iter_offsets = struct.unpack_from(f'<{entry_count}I', mv, offsets_pos)
        no_entry = 0xFFFFFFFF

    for off in iter_offsets:
        if off == no_entry:
            continue
        epos = entries_base + off
        if epos + 8 > end:
            continue
        first_u16, eflags = struct.unpack_from('<HH', mv, epos)
        if eflags & _ENTRY_FLAG_COMPACT:
            # Compact entry: key(H), flags(H), data(I); dataType is high byte of flags
            key_idx = first_u16
            data_type = (eflags >> 8) & 0xFF
            data = struct.unpack_from('<I', mv, epos + 4)[0]
            val = _normalize_res_value(data_type, data, global_strings)
        else:
            esize = first_u16
            if esize < 8 or epos + esize > end:
                continue
            key_idx = struct.unpack_from('<I', mv, epos + 4)[0]
            if eflags & _ENTRY_FLAG_COMPLEX:
                if esize >= 16:
                    _parent, count = struct.unpack_from('<II', mv, epos + 8)
                    map_pos = epos + esize
                else:
                    if epos + esize + 8 > end:
                        continue
                    _parent, count = struct.unpack_from('<II', mv, epos + esize)
                    map_pos = epos + esize + 8
                items = []
                for _ in range(min(count, 4096)):
                    if map_pos + 12 > end:
                        break
                    name_id, _vsize, _res0, dtype, dval = struct.unpack_from('<IHBBI', mv, map_pos)
                    # Normalize 0x7f/0x01 attribute IDs in bags too
                    name_pkg = (name_id >> 24) & 0xFF
                    norm_name = ('A', name_pkg) if name_pkg in (0x01, 0x7F) else name_id
                    items.append((norm_name, _normalize_res_value(dtype, dval, global_strings)))
                    map_pos += 12
                val = ('M', tuple(items))
            else:
                vpos = epos + esize
                if vpos + 8 > end:
                    continue
                _vsize, _res0, dtype, dval = struct.unpack_from('<HBBI', mv, vpos)
                val = _normalize_res_value(dtype, dval, global_strings)

        entry_name = key_strings[key_idx] if key_idx < len(key_strings) else f'k{key_idx}'
        val_hash = hashlib.sha1(repr(val).encode('utf-8', errors='replace')).digest()
        out_entries[(pkg_name, type_name, entry_name, config_key)] = val_hash


def _extract_axml_tokens(data):
    """Extract normalized (tag, attr, value) tokens from Android Binary XML.

    Returns a Counter of tokens, or None if data is not Binary XML.
    """
    mv = memoryview(data)
    n = len(mv)
    if n < 8:
        return None
    ctype, header_size, csize = struct.unpack_from('<HHI', mv, 0)
    if ctype != _RES_XML_TYPE or header_size < 8:
        return None

    xml_end = min(n, csize)
    pos = header_size
    strings = []
    tokens = Counter()

    while pos + 8 <= xml_end:
        ch_type, ch_hdr, ch_size = struct.unpack_from('<HHI', mv, pos)
        if ch_size < 8 or pos + ch_size > xml_end:
            break
        if ch_type == _RES_STRING_POOL_TYPE and not strings:
            strings = _parse_string_pool(mv, pos, ch_size)
        elif ch_type == _RES_XML_START_ELEMENT_TYPE and ch_hdr >= 16 and pos + ch_hdr + 20 <= xml_end:
            ext = pos + ch_hdr
            _ns_idx, name_idx, attr_start, attr_size, attr_count = struct.unpack_from(
                '<IIHHH', mv, ext
            )
            tag = strings[name_idx] if 0 <= name_idx < len(strings) else f't{name_idx}'
            tokens[('TAG', tag)] += 1
            if attr_size >= 20 and attr_count > 0:
                apos = ext + attr_start
                for _ in range(min(attr_count, 512)):
                    if apos + 20 > pos + ch_size:
                        break
                    _ans, aname_idx, araw_idx, _vsize, _res0, dtype, dval = struct.unpack_from(
                        '<IIIHBBI', mv, apos
                    )
                    aname = strings[aname_idx] if 0 <= aname_idx < len(strings) else f'a{aname_idx}'
                    if dtype == _TYPE_STRING and 0 <= araw_idx < len(strings):
                        aval = ('S', strings[araw_idx])
                    else:
                        aval = _normalize_res_value(dtype, dval, strings)
                    tokens[('ATTR', tag, aname, aval)] += 1
                    apos += attr_size
        pos += ch_size

    return tokens


def _counter_jaccard(ca, cb):
    if not ca and not cb:
        return 1.0
    if not ca or not cb:
        return 0.0
    inter = sum((ca & cb).values())
    union = sum((ca | cb).values())
    return inter / union if union > 0 else 1.0


def _text_line_similarity(data_a, data_b):
    lines_a = Counter(line.strip() for line in data_a.decode('utf-8', errors='replace').splitlines()
                      if line.strip())
    lines_b = Counter(line.strip() for line in data_b.decode('utf-8', errors='replace').splitlines()
                      if line.strip())
    return _counter_jaccard(lines_a, lines_b)


def _xml_entry_similarity(data_a, data_b):
    tok_a = _extract_axml_tokens(data_a)
    tok_b = _extract_axml_tokens(data_b)
    if tok_a is not None and tok_b is not None:
        return _counter_jaccard(tok_a, tok_b)
    if tok_a is None and tok_b is None:
        return _text_line_similarity(data_a, data_b)
    return 0.0


def _collect_package_zip_entries(apk_paths):
    """Return ({entry_name: (apk_path, crc, file_size)}, [(apk_path, crc, file_size), ...])."""
    entries = {}
    arsc_list = []
    for apk_path in apk_paths:
        try:
            with zipfile.ZipFile(apk_path, 'r') as zf:
                for info in zf.infolist():
                    name = info.filename
                    if not _is_resource_entry(name):
                        continue
                    if name == 'resources.arsc':
                        arsc_list.append((apk_path, info.CRC, info.file_size))
                    elif name not in entries:
                        entries[name] = (apk_path, info.CRC, info.file_size)
        except (OSError, zipfile.BadZipFile):
            continue
    return entries, arsc_list


def _read_zip_member(apk_path, member_name):
    try:
        with zipfile.ZipFile(apk_path, 'r') as zf:
            return zf.read(member_name)
    except (OSError, KeyError, zipfile.BadZipFile):
        return None


def _load_merged_arsc(arsc_list):
    merged = {}
    parsed_any = False
    for apk_path, _crc, _size in arsc_list:
        raw = _read_zip_member(apk_path, 'resources.arsc')
        if raw is None:
            continue
        parsed = parse_arsc_entries(raw)
        if parsed is None:
            continue
        parsed_any = True
        merged.update(parsed)
    return merged if parsed_any else None


def _arsc_similarity(arsc_a, arsc_b):
    if not arsc_a and not arsc_b:
        return None
    if not arsc_a or not arsc_b:
        return 0.0
    sig_a = sorted((crc, size) for _p, crc, size in arsc_a)
    sig_b = sorted((crc, size) for _p, crc, size in arsc_b)
    if sig_a == sig_b:
        return 1.0
    entries_a = _load_merged_arsc(arsc_a)
    entries_b = _load_merged_arsc(arsc_b)
    if entries_a is None or entries_b is None:
        return 0.0
    all_keys = set(entries_a) | set(entries_b)
    if not all_keys:
        return 1.0
    matched = sum(1 for k in all_keys if entries_a.get(k) == entries_b.get(k))
    return matched / len(all_keys)


def _classify_resource_kind(name):
    ext = os.path.splitext(name)[1].lower()
    if name == 'resources.arsc':
        return 'arsc'
    if ext == '.xml':
        return 'xml'
    if name.startswith('assets/'):
        return 'asset_text' if ext in _TEXT_ASSET_EXTS else 'asset_bin'
    if name.startswith('res/'):
        return 'res_bin'
    return 'other'


def _files_diff(entries_a, entries_b):
    """Compare resource file entries between baseline & candidate.

    Returns (files_sim_raw_or_None, total_files, unchanged_count, changed_records)
    where changed_records is a list of:
      (path, old_path_or_None, kind, status, similarity_or_None, size_a, size_b)
    """
    if not entries_a and not entries_b:
        return None, 0, 0, []
    if not entries_a:
        recs = [
            (name, None, _classify_resource_kind(name), 'added', 0.0, None, entries_b[name][2])
            for name in sorted(entries_b)
        ]
        return 0.0, len(recs), 0, recs
    if not entries_b:
        recs = [
            (name, None, _classify_resource_kind(name), 'removed', 0.0, entries_a[name][2], None)
            for name in sorted(entries_a)
        ]
        return 0.0, len(recs), 0, recs

    common = set(entries_a) & set(entries_b)
    only_a = set(entries_a) - common
    only_b = set(entries_b) - common

    matched_w = 0.0
    total_w = 0.0
    unchanged_cnt = 0
    records = []

    # Batch-open ZIPs only if Layer 2 semantic comparison is actually needed
    semantic_pairs = []
    for name in sorted(common):
        path_a, crc_a, size_a = entries_a[name]
        path_b, crc_b, size_b = entries_b[name]
        w = math.log1p(max(size_a, size_b, 1))
        total_w += w
        if crc_a == crc_b and size_a == size_b:
            matched_w += w
            unchanged_cnt += 1
        else:
            ext = os.path.splitext(name)[1].lower()
            kind = _classify_resource_kind(name)
            if max(size_a, size_b) <= _MAX_SEMANTIC_BYTES and (
                ext == '.xml' or (name.startswith('assets/') and ext in _TEXT_ASSET_EXTS)
            ):
                semantic_pairs.append((name, ext, kind, path_a, path_b, size_a, size_b, w))
            else:
                records.append((name, None, kind, 'changed', 0.0, size_a, size_b))

    if semantic_pairs:
        zip_cache = {}
        try:
            def read_cached(apk_path, member):
                zf = zip_cache.get(apk_path)
                if zf is None:
                    zf = zipfile.ZipFile(apk_path, 'r')
                    zip_cache[apk_path] = zf
                return zf.read(member)

            for name, ext, kind, path_a, path_b, size_a, size_b, w in semantic_pairs:
                try:
                    raw_a = read_cached(path_a, name)
                    raw_b = read_cached(path_b, name)
                except (OSError, KeyError, zipfile.BadZipFile):
                    records.append((name, None, kind, 'changed', 0.0, size_a, size_b))
                    continue
                if ext == '.xml':
                    sim = _xml_entry_similarity(raw_a, raw_b)
                else:
                    sim = _text_line_similarity(raw_a, raw_b)
                matched_w += w * sim
                out_sim = round_similarity(sim)
                if out_sim >= 1.0:
                    out_sim = 0.999
                records.append((name, None, kind, 'changed', out_sim, size_a, size_b))
        finally:
            for zf in zip_cache.values():
                try:
                    zf.close()
                except OSError:
                    pass

    # Layer 1: AAPT2/R8 resource path obfuscation 1-to-1 cancellation on (ext, size, crc)
    if only_a and only_b:
        buckets_a = {}
        for name in sorted(only_a):
            _pa, crc, size = entries_a[name]
            ext = os.path.splitext(name)[1].lower()
            buckets_a.setdefault((ext, size, crc), []).append(name)
        buckets_b = {}
        for name in sorted(only_b):
            _pb, crc, size = entries_b[name]
            ext = os.path.splitext(name)[1].lower()
            buckets_b.setdefault((ext, size, crc), []).append(name)
        matched_a = set()
        matched_b = set()
        for key, list_a in buckets_a.items():
            list_b = buckets_b.get(key)
            if not list_b:
                continue
            pair_count = min(len(list_a), len(list_b))
            size = key[1]
            w = math.log1p(max(size, 1))
            for i in range(pair_count):
                na, nb = list_a[i], list_b[i]
                matched_a.add(na)
                matched_b.add(nb)
                matched_w += w
                total_w += w
                records.append((nb, na, _classify_resource_kind(nb), 'renamed', 1.0, size, size))
        only_a -= matched_a
        only_b -= matched_b

    for name in sorted(only_a):
        sz = entries_a[name][2]
        total_w += math.log1p(max(sz, 1))
        records.append((name, None, _classify_resource_kind(name), 'removed', 0.0, sz, None))
    for name in sorted(only_b):
        sz = entries_b[name][2]
        total_w += math.log1p(max(sz, 1))
        records.append((name, None, _classify_resource_kind(name), 'added', 0.0, None, sz))

    records.sort(key=lambda r: (r[3], r[0]))
    files_sim = matched_w / total_w if total_w > 0 else 1.0
    total_files = unchanged_cnt + len(records)
    return files_sim, total_files, unchanged_cnt, records


def compute_package_resources_diff(apks_a, apks_b):
    """Compute two-layer resources similarity + per-file diff details for one package.

    Returns dict:
      {
        'similarity': float_or_None,
        'arsc_similarity': float_or_None,
        'files_similarity': float_or_None,
        'files_total': int,
        'files_unchanged': int,
        'files': [(path, old_path, kind, status, similarity, size_a, size_b), ...],
      }
    """
    entries_a, arsc_a = _collect_package_zip_entries(apks_a)
    entries_b, arsc_b = _collect_package_zip_entries(apks_b)

    dims = []
    arsc_sim_raw = _arsc_similarity(arsc_a, arsc_b)
    arsc_sim = round_similarity(arsc_sim_raw) if arsc_sim_raw is not None else None
    if arsc_sim_raw is not None:
        dims.append((_ARSC_WEIGHT, arsc_sim_raw))

    files_sim_raw, files_total, files_unchanged, file_records = _files_diff(entries_a, entries_b)
    files_sim = round_similarity(files_sim_raw) if files_sim_raw is not None else None
    if files_sim_raw is not None:
        dims.append((_FILES_WEIGHT, files_sim_raw))

    if not dims:
        sim = None
    else:
        total_w = sum(w for w, _ in dims)
        sim = round_similarity(sum(w * v for w, v in dims) / total_w)

    return {
        'similarity': sim,
        'arsc_similarity': arsc_sim,
        'files_similarity': files_sim,
        'files_total': files_total,
        'files_unchanged': files_unchanged,
        'files': file_records,
    }


def compute_package_resources_similarity(apks_a, apks_b):
    """Compute two-layer resources similarity for one package."""
    return compute_package_resources_diff(apks_a, apks_b)['similarity']


def has_package_resources(apks):
    """Fast check whether any APK in the package contains resource entries."""
    entries, arsc_list = _collect_package_zip_entries(apks)
    return bool(arsc_list) or bool(entries)
