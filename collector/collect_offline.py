#!/usr/bin/env python3
"""Offline ROM directory-tree collector for ASE (pure Python stdlib).

Converts an unpacked Android ROM partition directory tree
(containing any subset of system/, vendor/, system_ext/, product/, odm/)
into a standard ASE <workspace> layout, and writes <workspace>/metadata.json
with `"source": "offline_rom"` so downstream consumers can cleanly distinguish
offline firmware dumps from real-device dumps.

Usage:
    python3 collector/collect_offline.py <rom_root> -o <workspace>
    python3 collector/collect_offline.py <rom_root> -o <workspace> --copy
"""

import argparse
import json
import logging
import os
import shutil
import struct
import subprocess
import sys
import tempfile
import zipfile
from datetime import datetime
from pathlib import Path

_REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _REPO_ROOT not in sys.path:
    sys.path.insert(0, _REPO_ROOT)

from common.progress import show_progress as _show_progress

logging.basicConfig(level=logging.INFO, format='%(message)s')
logger = logging.getLogger('collect_offline')

PARTITIONS = ('system', 'vendor', 'system_ext', 'product', 'odm')
BINARY_SUBDIRS = ('bin', 'lib64', 'lib', 'etc')

# Android Binary XML chunk constants (for extracting package="..." from AndroidManifest.xml)
_RES_STRING_POOL_TYPE = 0x0001
_RES_XML_TYPE = 0x0003
_RES_XML_START_ELEMENT_TYPE = 0x0102
_UTF8_FLAG = 1 << 8
_TYPE_STRING = 0x03


def show_progress(now, total, msg):
    _show_progress(now, total, msg, log_fn=logger.info)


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


def _parse_axml_string_pool(mv, pos, size):
    if size < 28:
        return []
    str_count, _style_count, flags, strings_start, _styles_start = struct.unpack_from(
        '<IIIII', mv, pos + 8
    )
    if str_count == 0 or str_count > 1_000_000:
        return []
    offsets_pos = pos + 28
    data_start = pos + strings_start
    end = pos + size
    if offsets_pos + str_count * 4 > end or data_start >= end:
        return []
    is_utf8 = bool(flags & _UTF8_FLAG)
    out = []
    for i in range(str_count):
        off = struct.unpack_from('<I', mv, offsets_pos + i * 4)[0]
        p = data_start + off
        if p >= end:
            out.append('')
            continue
        try:
            if is_utf8:
                _char_len, p = _read_utf8_len(mv, p)
                byte_len, p = _read_utf8_len(mv, p)
                out.append(bytes(mv[p:min(end, p + byte_len)]).decode('utf-8', errors='replace'))
            else:
                char_len, p = _read_utf16_len(mv, p)
                out.append(bytes(mv[p:min(end, p + char_len * 2)]).decode('utf-16-le', errors='replace'))
        except (IndexError, struct.error):
            out.append('')
    return out


def extract_apk_package_name(apk_path):
    """Extract Android package name from an APK's binary AndroidManifest.xml."""
    try:
        with zipfile.ZipFile(apk_path, 'r') as zf:
            data = zf.read('AndroidManifest.xml')
    except (OSError, KeyError, zipfile.BadZipFile):
        return None
    mv = memoryview(data)
    n = len(mv)
    if n < 8:
        return None
    ctype, hdr_size, csize = struct.unpack_from('<HHI', mv, 0)
    if ctype != _RES_XML_TYPE or hdr_size < 8:
        return None
    xml_end = min(n, csize)
    pos = hdr_size
    strings = []
    while pos + 8 <= xml_end:
        ch_type, ch_hdr, ch_size = struct.unpack_from('<HHI', mv, pos)
        if ch_size < 8 or pos + ch_size > xml_end:
            break
        if ch_type == _RES_STRING_POOL_TYPE and not strings:
            strings = _parse_axml_string_pool(mv, pos, ch_size)
        elif ch_type == _RES_XML_START_ELEMENT_TYPE and ch_hdr >= 16 and pos + ch_hdr + 20 <= xml_end:
            ext = pos + ch_hdr
            _ns, name_idx, attr_start, attr_size, attr_count = struct.unpack_from('<IIHHH', mv, ext)
            tag = strings[name_idx] if 0 <= name_idx < len(strings) else ''
            if tag == 'manifest' and attr_size >= 20:
                apos = ext + attr_start
                for _ in range(min(attr_count, 256)):
                    if apos + 20 > pos + ch_size:
                        break
                    _ans, aname_idx, araw_idx, _vsz, _res0, dtype, dval = struct.unpack_from(
                        '<IIIHBBI', mv, apos
                    )
                    aname = strings[aname_idx] if 0 <= aname_idx < len(strings) else ''
                    if aname == 'package':
                        if 0 <= araw_idx < len(strings):
                            return strings[araw_idx]
                        if dtype == _TYPE_STRING and 0 <= dval < len(strings):
                            return strings[dval]
                    apos += attr_size
            break
        pos += ch_size
    return None


def _place_file(src, dst, force_copy=False):
    """Hardlink (or copy) a regular file into workspace without creating symlinks."""
    dst.parent.mkdir(parents=True, exist_ok=True)
    if dst.exists() or dst.is_symlink():
        dst.unlink()
    if not force_copy:
        try:
            os.link(src, dst)
            return
        except OSError:
            pass
    shutil.copy2(src, dst)


def _copy_tree(src_dir, dst_dir, force_copy=False):
    """Recursively copy/hardlink regular files from src_dir to dst_dir (skipping symlinks)."""
    count = 0
    for root, dirs, files in os.walk(src_dir, followlinks=False):
        dirs.sort()
        rel = Path(root).relative_to(src_dir)
        for fname in sorted(files):
            fpath = Path(root) / fname
            if fpath.is_symlink() or not fpath.is_file():
                continue
            _place_file(fpath, dst_dir / rel / fname, force_copy=force_copy)
            count += 1
    return count


def _link_if_exists(src, dst):
    if src.exists():
        dst.parent.mkdir(parents=True, exist_ok=True)
        if dst.exists() or dst.is_symlink():
            dst.unlink()
        os.symlink(str(src.resolve()), str(dst))


def resolve_partition_roots(rom_root):
    """Detect {partition_name: Path} under rom_root (supporting system/system SAR layout)."""
    rom_root = Path(rom_root).resolve()
    found = {}
    for part in PARTITIONS:
        cand = rom_root / part
        if not cand.is_dir():
            continue
        if part == 'system':
            nested = cand / 'system'
            if nested.is_dir() and ((nested / 'framework').is_dir() or (nested / 'etc').is_dir()):
                cand = nested
        found[part] = cand
    # Fallback: vendor/odm when no standalone odm/ partition exists
    if 'odm' not in found and 'vendor' in found and (found['vendor'] / 'odm').is_dir():
        found['odm'] = found['vendor'] / 'odm'
    # Also support passing a single system partition directory directly
    if not found and ((rom_root / 'framework').is_dir() or (rom_root / 'app').is_dir()):
        found['system'] = rom_root
    return found


def _read_apex_manifest_name(apex_dir):
    """Extract canonical APEX module name from apex_manifest.json or apex_manifest.pb."""
    json_path = apex_dir / 'apex_manifest.json'
    if json_path.is_file():
        try:
            data = json.loads(json_path.read_text(encoding='utf-8', errors='replace'))
            name = (data.get('name') or '').strip()
            if name:
                return name
        except (OSError, json.JSONDecodeError, AttributeError):
            pass
    pb_path = apex_dir / 'apex_manifest.pb'
    if pb_path.is_file():
        try:
            buf = pb_path.read_bytes()
            pos = 0
            n = len(buf)
            while pos < n:
                # Decode protobuf tag varint
                tag = 0
                shift = 0
                while pos < n:
                    b = buf[pos]
                    pos += 1
                    tag |= (b & 0x7F) << shift
                    if not (b & 0x80):
                        break
                    shift += 7
                field_num = tag >> 3
                wire_type = tag & 0x07
                if wire_type == 0:  # varint
                    while pos < n and (buf[pos] & 0x80):
                        pos += 1
                    pos += 1
                elif wire_type == 2:  # length-delimited
                    length = 0
                    shift = 0
                    while pos < n:
                        b = buf[pos]
                        pos += 1
                        length |= (b & 0x7F) << shift
                        if not (b & 0x80):
                            break
                        shift += 7
                    if field_num == 1 and pos + length <= n:
                        name = buf[pos:pos + length].decode('utf-8', errors='replace').strip()
                        if name:
                            return name
                    pos += length
                elif wire_type == 1:
                    pos += 8
                elif wire_type == 5:
                    pos += 4
                else:
                    break
        except OSError:
            pass
    return None


def collect_packages(part_roots, workspace, force_copy=False):
    packages_dir = workspace / 'packages'
    packages_dir.mkdir(parents=True, exist_ok=True)
    index_rows = []

    # 1. Framework JARs / APKs -> packages/android/
    android_dir = packages_dir / 'android'
    fw_count = 0
    for part in PARTITIONS:
        p_root = part_roots.get(part)
        if not p_root:
            continue
        fw_dir = p_root / 'framework'
        if not fw_dir.is_dir():
            continue
        for fpath in sorted(fw_dir.iterdir()):
            if fpath.is_symlink() or not fpath.is_file():
                continue
            if fpath.suffix.lower() in ('.jar', '.apk'):
                dst = android_dir / fpath.name
                if not dst.exists():
                    _place_file(fpath, dst, force_copy=force_copy)
                    fw_count += 1
    if fw_count > 0:
        index_rows.append(('android', '/system/framework/framework-res.apk', ''))

    # 2. App / priv-app APKs across all partitions and unpacked APEX modules
    apk_entries = []
    for part in PARTITIONS:
        p_root = part_roots.get(part)
        if not p_root:
            continue
        for sub in ('priv-app', 'app'):
            base_dir = p_root / sub
            if not base_dir.is_dir():
                continue
            for root, dirs, files in os.walk(base_dir, followlinks=False):
                dirs.sort()
                apks = sorted(
                    Path(root) / f for f in files
                    if f.endswith('.apk') and 'auto_generated_rro' not in f
                    and not (Path(root) / f).is_symlink()
                )
                if apks:
                    apk_entries.append((part, p_root, Path(root), apks))

    apex_dir = workspace / 'apex'
    if apex_dir.is_dir():
        for apex_mod in sorted(apex_dir.iterdir()):
            if not apex_mod.is_dir() or apex_mod.is_symlink():
                continue
            for sub in ('priv-app', 'app'):
                base_dir = apex_mod / sub
                if not base_dir.is_dir():
                    continue
                for root, dirs, files in os.walk(base_dir, followlinks=False):
                    dirs.sort()
                    apks = sorted(
                        Path(root) / f for f in files
                        if f.endswith('.apk') and 'auto_generated_rro' not in f
                        and not (Path(root) / f).is_symlink()
                    )
                    if apks:
                        apk_entries.append(('apex', apex_dir, Path(root), apks))

    seen_pkgs = {'android'}
    total = len(apk_entries)
    for idx, (part, rel_base, app_dir, apks) in enumerate(apk_entries, 1):
        # Prefer base.apk or directory-named APK to read package name
        primary = apks[0]
        for cand in apks:
            if cand.name == 'base.apk' or cand.stem == app_dir.name:
                primary = cand
                break
        pkg = extract_apk_package_name(primary) or app_dir.name
        if 'auto_generated_rro' in pkg:
            continue
        pkg_dir = packages_dir / pkg
        for apk in apks:
            _place_file(apk, pkg_dir / apk.name, force_copy=force_copy)
        if pkg not in seen_pkgs:
            seen_pkgs.add(pkg)
            rel_remote = '/' + part + '/' + primary.relative_to(rel_base).as_posix()
            index_rows.append((pkg, rel_remote, ''))
        show_progress(idx, total, f'Collect offline package: {pkg}')

    index_rows.sort(key=lambda r: r[0])
    with (workspace / 'package_index.csv').open('w', encoding='utf-8') as f:
        f.write('package_name,path,uid\n')
        for pkg, path_str, uid in index_rows:
            f.write(f'{pkg},{path_str},{uid}\n')
    return len(index_rows)


def collect_overlays(part_roots, workspace, force_copy=False):
    overlay_dir = workspace / 'overlay'
    overlay_dir.mkdir(parents=True, exist_ok=True)
    rows = []
    for part in PARTITIONS:
        p_root = part_roots.get(part)
        if not p_root:
            continue
        ov_root = p_root / 'overlay'
        if not ov_root.is_dir():
            continue
        for root, dirs, files in os.walk(ov_root, followlinks=False):
            dirs.sort()
            for fname in sorted(files):
                if not fname.endswith('.apk') or 'auto_generated_rro' in fname:
                    continue
                fpath = Path(root) / fname
                if fpath.is_symlink() or not fpath.is_file():
                    continue
                _place_file(fpath, overlay_dir / fname, force_copy=force_copy)
                rel_remote = '/' + part + '/' + fpath.relative_to(p_root).as_posix()
                rows.append(rel_remote)
    with (workspace / 'overlay_index.csv').open('w', encoding='utf-8') as f:
        f.write('overlay_path\n')
        for r in sorted(rows):
            f.write(r + '\n')
    return len(rows)


def _extract_apex_payload_img(img_path, dst_dir):
    """Best-effort extract apex_payload.img (ext4/erofs) using host tools if available."""
    seven_z = shutil.which('7z') or shutil.which('7zz')
    if seven_z:
        r = subprocess.run(
            [seven_z, 'x', '-y', f'-o{dst_dir}', str(img_path)],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False,
        )
        if r.returncode == 0:
            return True
    fsck_erofs = shutil.which('fsck.erofs')
    if fsck_erofs:
        r = subprocess.run(
            [fsck_erofs, f'--extract={dst_dir}', '--overwrite', str(img_path)],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False,
        )
        if r.returncode == 0:
            return True
    return False


def _unpack_apex_archive(apex_file, dst_dir):
    """Unpack .apex or .capex into dst_dir (manifest + optional payload extraction)."""
    dst_dir.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='ase_apex_') as tmp:
        tmp_path = Path(tmp)
        outer_zip = apex_file
        try:
            with zipfile.ZipFile(apex_file, 'r') as zf:
                if 'original_apex' in zf.namelist():
                    inner = tmp_path / 'original_apex'
                    inner.write_bytes(zf.read('original_apex'))
                    outer_zip = inner
        except (OSError, zipfile.BadZipFile):
            return False
        try:
            with zipfile.ZipFile(outer_zip, 'r') as zf:
                for member in ('apex_manifest.pb', 'apex_manifest.json'):
                    if member in zf.namelist():
                        (dst_dir / member).write_bytes(zf.read(member))
                if 'apex_payload.img' in zf.namelist():
                    img = tmp_path / 'apex_payload.img'
                    img.write_bytes(zf.read('apex_payload.img'))
                    _extract_apex_payload_img(img, dst_dir)
            return True
        except (OSError, zipfile.BadZipFile):
            return False


def collect_apexes(part_roots, rom_root, workspace, force_copy=False):
    apex_root = workspace / 'apex'
    apex_root.mkdir(parents=True, exist_ok=True)
    items = []
    apex_sources = []
    top_apex = Path(rom_root).resolve() / 'apex'
    if top_apex.is_dir():
        apex_sources.append(('apex', top_apex, Path(rom_root).resolve()))
    for part in PARTITIONS:
        p_root = part_roots.get(part)
        if not p_root:
            continue
        src_apex_dir = p_root / 'apex'
        if src_apex_dir.is_dir():
            apex_sources.append((part, src_apex_dir, p_root))

    for part, src_apex_dir, rel_base in apex_sources:
        for entry in sorted(src_apex_dir.iterdir()):
            if entry.is_symlink():
                continue
            if entry.is_dir():
                name = entry.name.split('@')[0]
                items.append((name, part, rel_base, entry, 'dir'))
            elif entry.is_file() and entry.suffix.lower() in ('.apex', '.capex'):
                name = entry.stem.split('@')[0]
                items.append((name, part, rel_base, entry, 'archive'))

    seen = set()
    rows = []
    total = len(items)
    for idx, (fallback_name, part, rel_base, entry, kind) in enumerate(items, 1):
        tmp_dst = apex_root / f'.unpack_{idx}_{fallback_name}'
        if kind == 'dir':
            _copy_tree(entry, tmp_dst, force_copy=force_copy)
            name = fallback_name
        else:
            if not _unpack_apex_archive(entry, tmp_dst):
                logger.warning('Failed to unpack APEX archive, skipping: %s', entry)
                if tmp_dst.is_dir():
                    shutil.rmtree(tmp_dst, ignore_errors=True)
                continue
            # Match `pm list packages --apex-only` package name (from archive AndroidManifest.xml)
            name = extract_apk_package_name(entry) or _read_apex_manifest_name(tmp_dst) or fallback_name
        if name in seen:
            shutil.rmtree(tmp_dst, ignore_errors=True)
            continue
        seen.add(name)
        dst = apex_root / name
        if dst.exists():
            shutil.rmtree(dst, ignore_errors=True)
        tmp_dst.rename(dst)
        rel_remote = '/' + entry.relative_to(rel_base).as_posix()
        if part != 'apex':
            rel_remote = '/' + part + rel_remote
        rows.append((name, rel_remote))
        show_progress(idx, total, f'Collect offline APEX: {name}')

    rows.sort(key=lambda r: r[0])
    with (workspace / 'apex_index.csv').open('w', encoding='utf-8') as f:
        f.write('apex_name,path\n')
        for name, path_str in rows:
            f.write(f'{name},{path_str}\n')
    return len(rows)


def collect_binaries_and_configs(part_roots, workspace, force_copy=False):
    steps = [(part, sub) for part in PARTITIONS if part in part_roots for sub in BINARY_SUBDIRS]
    total = len(steps)
    for idx, (part, sub) in enumerate(steps, 1):
        src = part_roots[part] / sub
        if src.is_dir():
            _copy_tree(src, workspace / part / sub, force_copy=force_copy)
        show_progress(idx, total, f'Collect offline /{part}/{sub}')

    # Mirror collect.py convenience symlinks (init/, permissions/*_permissions, selinux/selinux)
    for part, name in (('system', 'system_init'), ('vendor', 'vendor_init'), ('odm', 'odm_init')):
        _link_if_exists(workspace / part / 'etc' / 'init', workspace / 'init' / name)
    for part, name in (('system', 'system_permissions'),
                       ('system_ext', 'system_ext_permissions'),
                       ('product', 'product_permissions'),
                       ('vendor', 'vendor_permissions')):
        _link_if_exists(workspace / part / 'etc' / 'permissions', workspace / 'permissions' / name)
    _link_if_exists(workspace / 'system' / 'etc' / 'selinux', workspace / 'selinux' / 'selinux')


def collect_static_getprop(part_roots, workspace):
    """Merge build.prop files across partitions into static getprop.txt format."""
    props = {}
    for part in PARTITIONS:
        p_root = part_roots.get(part)
        if not p_root:
            continue
        for rel in ('build.prop', 'etc/build.prop', 'default.prop'):
            p = p_root / rel
            if not p.is_file():
                continue
            try:
                for line in p.read_text(encoding='utf-8', errors='replace').splitlines():
                    s = line.strip()
                    if not s or s.startswith('#') or '=' not in s:
                        continue
                    k, v = s.split('=', 1)
                    k = k.strip()
                    if k:
                        props[k] = v.strip()
            except OSError:
                continue
    if props:
        out = workspace / 'getprop.txt'
        out.write_text(
            ''.join(f'[{k}]: [{props[k]}]\n' for k in sorted(props)),
            encoding='utf-8',
        )
    return props


def write_offline_metadata(workspace, rom_root, part_roots, props):
    meta_path = workspace / 'metadata.json'
    meta = {
        'schema_version': 1,
        'source': 'offline_rom',
        'created_at': datetime.now().astimezone().isoformat(timespec='seconds'),
        'capabilities': {
            'runtime_metadata': False,
            'binder_probe': False,
            'static_analysis': True,
            'firmware_diff': True,
        },
        'rom_root': str(Path(rom_root).resolve()),
        'partitions_found': sorted(part_roots.keys()),
        'device_fingerprint': props.get('ro.build.fingerprint')
        or props.get('ro.system.build.fingerprint') or '',
    }
    tmp_path = workspace / 'metadata.json.tmp'
    tmp_path.write_text(json.dumps(meta, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')
    os.replace(tmp_path, meta_path)
    return meta


def main(argv=None):
    parser = argparse.ArgumentParser(
        description='Collect an offline ASE workspace from an unpacked Android ROM directory tree.'
    )
    parser.add_argument('rom_root', help='Path to unpacked ROM directory containing system/vendor/product/...')
    parser.add_argument('-o', '--output', required=True, help='Output ASE workspace directory')
    parser.add_argument('--copy', action='store_true',
                        help='Copy files instead of hardlinking (default: hardlink with copy fallback)')
    args = parser.parse_args(argv)

    rom_root = Path(os.path.expanduser(args.rom_root)).resolve()
    if not rom_root.is_dir():
        parser.error(f'ROM root directory not found: {rom_root}')

    part_roots = resolve_partition_roots(rom_root)
    if not part_roots:
        parser.error(
            f'No Android partition directories (system/vendor/system_ext/product/odm) found under {rom_root}'
        )

    workspace = Path(os.path.expanduser(args.output)).resolve()
    workspace.mkdir(parents=True, exist_ok=True)
    logger.info('Offline ROM collector: partitions=%s -> %s', sorted(part_roots), workspace)

    apex_cnt = collect_apexes(part_roots, rom_root, workspace, force_copy=args.copy)
    pkg_cnt = collect_packages(part_roots, workspace, force_copy=args.copy)
    ov_cnt = collect_overlays(part_roots, workspace, force_copy=args.copy)
    collect_binaries_and_configs(part_roots, workspace, force_copy=args.copy)
    props = collect_static_getprop(part_roots, workspace)
    meta = write_offline_metadata(workspace, rom_root, part_roots, props)

    logger.info(
        'Offline collect done: packages=%d, overlays=%d, apexes=%d, props=%d, source=%s',
        pkg_cnt, ov_cnt, apex_cnt, len(props), meta['source'],
    )
    return 0


if __name__ == '__main__':
    sys.exit(main())
