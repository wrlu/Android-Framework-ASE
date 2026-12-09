#!/usr/bin/env python3
"""Unified system text/XML/property/flag config diff analyzer (standard unified diff).

Diffs already-collected text/config artifacts between baseline and candidate dumps
(excluding selinux/ and init/) and writes <candidate>/system_config.diff in standard
unified diff format (`--- a/...`, `+++ b/...`, `@@ ... @@`):
  - getprop.txt
  - settings_global.txt / settings_secure.txt / settings_system.txt
  - build_flags (normalized from {partition}/etc/build_flags.json)
  - aconfig_flags (decoded from {partition}/etc/aconfig_flags.pb)
  - {partition}/etc/** text/XML/JSON/conf/prop configs
    (permissions, sysconfig, default-permissions, compatconfig, aconfig, etc.)
"""

import argparse
import difflib
import json
import os
import re
import sys
from pathlib import Path

_PARTITIONS = ('system', 'system_ext', 'product', 'vendor', 'odm')
_EXCLUDED_ETC_DIRS = frozenset(('init', 'selinux', 'bpf', 'vintf_fragments'))
_EXCLUDED_ETC_NAMES = frozenset(('build_flags.json',))
_TEXT_EXTS = frozenset((
    '.xml', '.json', '.conf', '.cfg', '.ini', '.prop', '.txt', '.yaml', '.yml',
    '.properties', '.policy', '.list', '.map', '.csv', '.tsv', '.dtd', '.textproto',
))
_BINARY_EXTS = frozenset((
    '.pb', '.gz', '.zip', '.apk', '.jar', '.dex', '.so', '.bin', '.img', '.png',
    '.jpg', '.jpeg', '.webp', '.ogg', '.wav', '.mp3', '.ttf', '.otf', '.prof',
    '.bprof', '.fsv_meta', '.dat', '.db', '.sqlite', '.pem', '.der', '.crt', '.cer',
    '.p12', '.jks', '.bks', '.0', '.1',
))
_MAX_TEXT_BYTES = 2 * 1024 * 1024  # 2 MiB
_GETPROP_RE = re.compile(r'^\[([^\]]+)\]: \[(.*)\]$')


def _read_text_lines(path):
    if not path.is_file():
        return None
    try:
        return path.read_text(encoding='utf-8', errors='replace').splitlines(keepends=True)
    except OSError:
        return None


def _parse_getprop_lines(path):
    if not path.is_file():
        return None
    props = {}
    try:
        text = path.read_text(encoding='utf-8', errors='replace')
    except OSError:
        return None
    for line in text.splitlines():
        m = _GETPROP_RE.match(line.strip())
        if m:
            props[m.group(1)] = m.group(2)
    return [f'[{k}]: [{props[k]}]\n' for k in sorted(props)]


def _parse_settings_lines(path):
    if not path.is_file():
        return None
    data = {}
    try:
        text = path.read_text(encoding='utf-8', errors='replace')
    except OSError:
        return None
    for line in text.splitlines():
        if '=' not in line:
            continue
        k, v = line.split('=', 1)
        k = k.strip()
        if k:
            data[k] = v
    return [f'{k}={data[k]}\n' for k in sorted(data)]


def _extract_build_flag_val(val_obj):
    if not isinstance(val_obj, dict):
        return val_obj
    inner = val_obj.get('Val')
    if isinstance(inner, dict) and len(inner) == 1:
        return next(iter(inner.values()))
    return val_obj


def _load_build_flag_lines(dump_dir):
    flags = {}
    found_any = False
    for part in _PARTITIONS:
        p = dump_dir / part / 'etc' / 'build_flags.json'
        if not p.is_file():
            continue
        found_any = True
        try:
            data = json.loads(p.read_text(encoding='utf-8', errors='replace'))
        except (OSError, json.JSONDecodeError):
            continue
        for item in data.get('flags') or []:
            if not isinstance(item, dict):
                continue
            decl = item.get('flag_declaration') or {}
            name = decl.get('name') or item.get('name')
            if not name:
                continue
            val = _extract_build_flag_val(item.get('value'))
            flags[name] = val
    if not found_any:
        return None
    return [f'{k}={json.dumps(flags[k], ensure_ascii=False)}\n' for k in sorted(flags)]


# ---- Minimal pure-Python protobuf parser for Android aconfig_flags.pb ----

def _read_varint(buf, pos, end):
    val = 0
    shift = 0
    while pos < end:
        b = buf[pos]
        pos += 1
        val |= (b & 0x7F) << shift
        if not (b & 0x80):
            return val, pos
        shift += 7
        if shift > 63:
            break
    return val, pos


def _parse_aconfig_flag_msg(buf, start, end):
    """Parse one aconfig.parsed_flag message: package(1), name(2), state(4)."""
    pos = start
    pkg = ''
    name = ''
    state = 0
    while pos < end:
        tag, pos = _read_varint(buf, pos, end)
        field_num = tag >> 3
        wire = tag & 0x07
        if wire == 0:
            v, pos = _read_varint(buf, pos, end)
            if field_num == 4:
                state = v
        elif wire == 2:
            ln, pos = _read_varint(buf, pos, end)
            seg_end = min(end, pos + ln)
            if field_num == 1:
                pkg = buf[pos:seg_end].decode('utf-8', errors='replace')
            elif field_num == 2:
                name = buf[pos:seg_end].decode('utf-8', errors='replace')
            pos = seg_end
        elif wire == 1:
            pos += 8
        elif wire == 5:
            pos += 4
        else:
            break
    if not name:
        return None, None
    key = f'{pkg}.{name}' if pkg else name
    state_str = 'ENABLED' if state == 1 else ('DISABLED' if state == 2 else str(state))
    return key, state_str


def _load_aconfig_flag_lines(dump_dir):
    flags = {}
    found_any = False
    for part in _PARTITIONS:
        p = dump_dir / part / 'etc' / 'aconfig_flags.pb'
        if not p.is_file():
            continue
        found_any = True
        try:
            buf = p.read_bytes()
        except OSError:
            continue
        pos = 0
        end = len(buf)
        while pos < end:
            tag, pos = _read_varint(buf, pos, end)
            field_num = tag >> 3
            wire = tag & 0x07
            if wire == 2:
                ln, pos = _read_varint(buf, pos, end)
                seg_end = min(end, pos + ln)
                if field_num == 1:
                    k, v = _parse_aconfig_flag_msg(buf, pos, seg_end)
                    if k:
                        flags[k] = v
                pos = seg_end
            elif wire == 0:
                _, pos = _read_varint(buf, pos, end)
            elif wire == 1:
                pos += 8
            elif wire == 5:
                pos += 4
            else:
                break
    if not found_any:
        return None
    return [f'{k}={flags[k]}\n' for k in sorted(flags)]


# ---- /etc/ text & XML config scanner ----

def _is_text_config_file(path):
    name = path.name
    if name.startswith('.') or name in _EXCLUDED_ETC_NAMES:
        return False
    ext = path.suffix.lower()
    if ext in _BINARY_EXTS:
        return False
    try:
        st = path.stat()
    except OSError:
        return False
    if st.st_size == 0 or st.st_size > _MAX_TEXT_BYTES:
        return False
    if ext in _TEXT_EXTS:
        return True
    try:
        with path.open('rb') as f:
            sample = f.read(1024)
        return b'\x00' not in sample
    except OSError:
        return False


def _collect_etc_configs(dump_dir):
    files = {}
    for part in _PARTITIONS:
        etc_root = dump_dir / part / 'etc'
        if not etc_root.is_dir():
            continue
        for root, dirs, filenames in os.walk(etc_root, followlinks=False):
            rel_root = Path(root).relative_to(etc_root)
            if len(rel_root.parts) == 0:
                dirs[:] = sorted(d for d in dirs if d not in _EXCLUDED_ETC_DIRS)
            else:
                dirs.sort()
            for fname in sorted(filenames):
                fpath = Path(root) / fname
                if fpath.is_symlink() or not _is_text_config_file(fpath):
                    continue
                rel = fpath.relative_to(dump_dir).as_posix()
                files[rel] = fpath
    return files


def _ensure_trailing_nl(lines):
    if lines and not lines[-1].endswith('\n'):
        return lines[:-1] + [lines[-1] + '\n']
    return lines


def _format_unified_diff(rel_path, lines_a, lines_b, context=3):
    """Return standard unified diff string for one file pair, or '' if identical."""
    if lines_a is None and lines_b is None:
        return ''
    if lines_a == lines_b:
        return ''
    la = _ensure_trailing_nl(lines_a or [])
    lb = _ensure_trailing_nl(lines_b or [])
    fromfile = '/dev/null' if lines_a is None else f'a/{rel_path}'
    tofile = '/dev/null' if lines_b is None else f'b/{rel_path}'
    diff_lines = list(difflib.unified_diff(
        la, lb, fromfile=fromfile, tofile=tofile, n=context, lineterm='\n',
    ))
    if not diff_lines:
        return ''
    header = f'diff --git a/{rel_path} b/{rel_path}\n'
    return header + ''.join(diff_lines)


def build_system_config_diff(baseline, candidate, output_diff=None, context=3):
    """Compute unified diff across collected system text/XML/property/flag configs.

    Atomically writes <candidate>/system_config.diff when output_diff is provided.
    Returns summary dict: {'files_changed', 'files_added', 'files_removed', 'total_lines'}.
    """
    baseline = Path(baseline)
    candidate = Path(candidate)

    chunks = []
    files_changed = 0
    files_added = 0
    files_removed = 0

    def emit(rel_path, la, lb):
        nonlocal files_changed, files_added, files_removed
        patch = _format_unified_diff(rel_path, la, lb, context=context)
        if not patch:
            return
        chunks.append(patch)
        if la is None:
            files_added += 1
        elif lb is None:
            files_removed += 1
        else:
            files_changed += 1

    # 1. System properties & settings
    emit('getprop.txt',
         _parse_getprop_lines(baseline / 'getprop.txt'),
         _parse_getprop_lines(candidate / 'getprop.txt'))
    for ns in ('global', 'secure', 'system'):
        fname = f'settings_{ns}.txt'
        emit(fname,
             _parse_settings_lines(baseline / fname),
             _parse_settings_lines(candidate / fname))

    # 2. Build flags & aconfig flags (normalized sorted key=value)
    emit('build_flags.txt',
         _load_build_flag_lines(baseline),
         _load_build_flag_lines(candidate))
    emit('aconfig_flags.txt',
         _load_aconfig_flag_lines(baseline),
         _load_aconfig_flag_lines(candidate))

    # 3. Partition /etc/** text & XML configs (excluding selinux/ and init/)
    etc_a = _collect_etc_configs(baseline)
    etc_b = _collect_etc_configs(candidate)
    for rel in sorted(set(etc_a) | set(etc_b)):
        pa = etc_a.get(rel)
        pb = etc_b.get(rel)
        if pa is not None and pb is not None:
            try:
                if pa.read_bytes() == pb.read_bytes():
                    continue
            except OSError:
                continue
        emit(rel,
             _read_text_lines(pa) if pa is not None else None,
             _read_text_lines(pb) if pb is not None else None)

    content = ''.join(chunks)
    if output_diff is not None:
        out_path = Path(output_diff)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        tmp_path = out_path.with_name(out_path.name + '.tmp')
        tmp_path.write_text(content, encoding='utf-8')
        os.replace(tmp_path, out_path)

    return {
        'files_changed': files_changed,
        'files_added': files_added,
        'files_removed': files_removed,
        'total_lines': content.count('\n'),
    }


def main():
    parser = argparse.ArgumentParser(
        description='Diff collected system XML/text/property/flag configs in unified diff format.'
    )
    parser.add_argument('baseline', help='Baseline firmware dump directory')
    parser.add_argument('candidate', help='Candidate firmware dump directory')
    parser.add_argument(
        '-o', '--output',
        help='Output unified diff path (default: <candidate>/system_config.diff)',
    )
    parser.add_argument('-U', '--unified', type=int, default=3,
                        help='Number of context lines (default: 3)')
    args = parser.parse_args()
    out = Path(args.output) if args.output else Path(args.candidate) / 'system_config.diff'
    summary = build_system_config_diff(args.baseline, args.candidate, out, context=args.unified)
    print(
        f'system_config.diff written to {out}: '
        f'+{summary["files_added"]} / -{summary["files_removed"]} / ~{summary["files_changed"]} files '
        f'({summary["total_lines"]} lines)'
    )


if __name__ == '__main__':
    sys.exit(main() or 0)
