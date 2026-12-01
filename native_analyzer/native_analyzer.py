#!/usr/bin/env python3
"""
Native AIDL Interface Analyzer

Scans ELF files (.so and executables) in Android firmware dump for native AIDL interfaces.
Combines:
  Step 1: Descriptor string scan (C++ .so, null-separated strings)
  Step 1b: Rust v0 mangled symbol parsing (Rust .so, concatenated strings)
  Step 2: Bn/Bp symbol detection (server/client identification, works for both C++ and Rust)
"""

import os
import re
import sys
import struct
import shutil
import logging
import argparse
import subprocess
from collections import defaultdict
from pathlib import Path

logging.basicConfig(level=logging.INFO, format='%(message)s')
logger = logging.getLogger('native_analyzer')

# AIDL descriptor pattern for null-separated strings (C++ .so)
AIDL_DESC_PATTERN = re.compile(rb'[a-z]+(?:\.[A-Za-z_0-9]+)+\.I[A-Z]\w*')

# Rust v0 mangled symbol prefix
RUST_SYMBOL_PATTERN = re.compile(rb'_R[A-Za-z0-9_]+')

# Library and binary directories to scan
SCAN_DIRS = [
    ('system/lib', '*.so'),
    ('system/lib64', '*.so'),
    ('vendor/lib', '*.so'),
    ('vendor/lib64', '*.so'),
    ('odm/lib', '*.so'),
    ('odm/lib64', '*.so'),
    ('product/lib', '*.so'),
    ('product/lib64', '*.so'),
    ('system_ext/lib', '*.so'),
    ('system_ext/lib64', '*.so'),
    ('apex', '**/*.so'),
    ('system/bin', '*'),
    ('system/bin/hw', '*'),
    ('vendor/bin', '*'),
    ('vendor/bin/hw', '*'),
    ('odm/bin', '*'),
    ('odm/bin/hw', '*'),
    ('product/bin', '*'),
    ('product/bin/hw', '*'),
    ('system_ext/bin', '*'),
    ('system_ext/bin/hw', '*'),
    ('apex', '**/bin/*'),
]

ELF_MAGIC = b'\x7fELF'


def find_elf_files(workspace):
    """Find all ELF files (.so and executables) in workspace directories."""
    elf_files = []
    seen = set()
    for rel_dir, glob_pat in SCAN_DIRS:
        path = Path(workspace) / rel_dir
        if not path.is_dir() or path.is_symlink():
            continue
        if rel_dir == 'apex':
            # In apex/, there may be symlinks (Finder aliases / 替身) pointing to other apex directories.
            # Traverse only real (non-symlink) subdirectories to avoid duplicate scanning.
            for apex_entry in sorted(path.iterdir()):
                if apex_entry.is_symlink() or not apex_entry.is_dir():
                    continue
                sub_pat = glob_pat.removeprefix('**/')
                for f in apex_entry.glob('**/' + sub_pat):
                    if f.is_symlink() or not f.is_file():
                        continue
                    resolved = f.resolve()
                    if resolved in seen:
                        continue
                    try:
                        with open(f, 'rb') as fh:
                            if fh.read(4) == ELF_MAGIC:
                                elf_files.append(resolved)
                                seen.add(resolved)
                    except (IOError, OSError):
                        pass
        else:
            for f in path.glob(glob_pat):
                if f.is_symlink() or not f.is_file():
                    continue
                resolved = f.resolve()
                if resolved in seen:
                    continue
                try:
                    with open(f, 'rb') as fh:
                        if fh.read(4) == ELF_MAGIC:
                            elf_files.append(resolved)
                            seen.add(resolved)
                except (IOError, OSError):
                    pass
    return elf_files


def extract_rust_descriptors(data):
    """Extract AIDL descriptors from Rust v0 mangled symbols.

    Rust AIDL symbols contain the full module path, e.g.:
    _RNvXs2_NtNtNtNtCsfLgIZz5Nk0P_11android_gui4aidl7android3gui16ISurfaceComposer...NtB5_17BnSurfaceComposerE

    Path components: android_gui, aidl, android, gui, ISurfaceComposer, ..., BnSurfaceComposer
    AIDL descriptor: android.gui.ISurfaceComposer
    (skip crate name + "aidl" module, join rest with dots)
    """
    descriptors = set()

    for m in RUST_SYMBOL_PATTERN.finditer(data):
        symbol = m.group()
        if b'Bn' not in symbol:
            continue

        # Extract all length-prefixed identifiers from the symbol
        components = parse_rust_length_prefixed(symbol)
        if not components:
            continue

        # Find Bn class (BnFoo where Foo starts with uppercase)
        bn_idx = None
        for idx, comp in enumerate(components):
            if comp.startswith('Bn') and len(comp) > 2 and comp[2].isupper():
                bn_idx = idx
                break

        if bn_idx is None:
            continue

        bn_class = components[bn_idx]
        iface_short = bn_class[2:]  # SurfaceComposer
        iface_name = 'I' + iface_short  # ISurfaceComposer

        # Find the interface component before Bn
        iface_idx = None
        for idx in range(bn_idx - 1, -1, -1):
            if components[idx] == iface_name:
                iface_idx = idx
                break

        if iface_idx is None:
            continue

        # Find 'aidl' module before interface
        aidl_idx = None
        for idx in range(iface_idx - 1, -1, -1):
            if components[idx] == 'aidl':
                aidl_idx = idx
                break

        if aidl_idx is None:
            continue

        # Package path: components between aidl (excl) and interface (excl)
        pkg_path = components[aidl_idx + 1:iface_idx]
        if not pkg_path:
            continue

        # Construct descriptor (may include parent interfaces for nested types)
        descriptor = '.'.join(pkg_path) + '.' + iface_name
        descriptors.add(descriptor)

    return descriptors


def parse_rust_length_prefixed(data):
    """Parse length-prefixed identifiers from Rust v0 mangled name data.

    In Rust v0 mangling, identifiers are encoded as {length}{name}
    where length is the number of bytes in the name.
    e.g., 11android_gui -> "android_gui"

    Must skip backref tokens (B{base62}_) which can contain digits that
    look like length prefixes.
    """
    components = []
    i = 0
    length_bytes = len(data)
    while i < length_bytes:
        c = data[i:i+1]

        # Skip backref: B followed by base62 chars and underscore
        if c == b'B' and i + 1 < length_bytes:
            j = i + 1
            while j < length_bytes and data[j:j+1].isalnum():
                j += 1
            if j < length_bytes and data[j:j+1] == b'_':
                i = j + 1
                continue

        if not c.isdigit():
            i += 1
            continue

        # Parse length prefix
        j = i
        while j < length_bytes and data[j:j+1].isdigit():
            j += 1
        n = int(data[i:j])
        start = j

        if n < 1 or start + n > length_bytes:
            i = j
            continue

        name = data[start:start + n]
        # Identifier must start with a letter (not underscore, not digit)
        if name[0:1].isalpha():
            # Verify it's a plausible identifier: all alphanumeric or underscore
            valid = True
            for k in range(n):
                ch = name[k:k+1]
                if not (ch.isalnum() or ch == b'_'):
                    valid = False
                    break
            if valid:
                try:
                    components.append(name.decode('ascii'))
                except UnicodeDecodeError:
                    pass
        # Always advance past the length + name to avoid re-parsing inside
        i = start + n
    return components


def extract_elf_metadata(data):
    """Extract dynamic dependencies and symbols from ELF bytes.

    Parses ELF header, PT_DYNAMIC, and section headers (SHT_DYNAMIC / SHT_DYNSYM)
    when available, with fast byte scanning as resilient fallback.
    """
    meta = {
        'needed': set(),
        'imported': set(),
        'exported': set(),
        'symbols': {},
        'is_ndk': False,
        'is_legacy': False,
        'has_ndk_server': False,
        'has_legacy_server': False,
        'has_interface_hash': False,
    }
    if len(data) < 52 or data[:4] != b'\x7fELF':
        return meta

    # Fast byte heuristics (resilient even if section headers are stripped)
    if b'libbinder_ndk.so' in data:
        meta['is_ndk'] = True
    if b'libbinder.so' in data:
        meta['is_legacy'] = True
    if any(s in data for s in [b'AIBinder_Class_define', b'AServiceManager_addService', b'AServiceManager_registerLazyService']):
        meta['has_ndk_server'] = True
    if any(s in data for s in [b'addService', b'publishBinderService', b'_ZN7android14IPCThreadState']):
        meta['has_legacy_server'] = True
    if re.search(rb'[0-9a-f]{64}', data) or (b'notfrozen' in data):
        meta['has_interface_hash'] = True

    ei_class = data[4]
    endian = '<' if data[5] == 1 else '>'
    is_64 = (ei_class == 2)

    try:
        if is_64:
            e_phoff, e_shoff, e_flags, e_ehsize, e_phentsize, e_phnum, e_shentsize, e_shnum, e_shstrndx = struct.unpack(
                endian + 'QQIHHHHHH', data[32:64]
            )
            sh_fmt = endian + 'IIQQQQIIQQ'
            sym_fmt = endian + 'IBBHQQ'
            dyn_fmt = endian + 'qQ'
            dyn_sz = 16
            sym_sz = 24
        else:
            e_phoff, e_shoff, e_flags, e_ehsize, e_phentsize, e_phnum, e_shentsize, e_shnum, e_shstrndx = struct.unpack(
                endian + 'IIIHHHHHH', data[28:52]
            )
            sh_fmt = endian + 'IIIIIIIIII'
            sym_fmt = endian + 'IIIBBH'
            dyn_fmt = endian + 'iI'
            dyn_sz = 8
            sym_sz = 16

        sections = []
        if e_shoff > 0 and e_shnum > 0 and e_shoff + e_shnum * e_shentsize <= len(data):
            for i in range(e_shnum):
                off = e_shoff + i * e_shentsize
                fields = struct.unpack(sh_fmt, data[off:off+e_shentsize])
                sections.append(fields)

        for sec in sections:
            sh_type = sec[1]
            if sh_type == 6:  # SHT_DYNAMIC
                dyn_off, dyn_size, link = sec[4], sec[5], sec[6]
                if 0 <= link < len(sections):
                    str_sec = sections[link]
                    strtab = data[str_sec[4]:str_sec[4]+str_sec[5]]
                    for j in range(0, dyn_size, dyn_sz):
                        if dyn_off + j + dyn_sz > len(data):
                            break
                        d_tag, d_val = struct.unpack(dyn_fmt, data[dyn_off+j:dyn_off+j+dyn_sz])
                        if d_tag == 0:
                            break
                        if d_tag == 1:  # DT_NEEDED
                            if d_val < len(strtab):
                                end = strtab.find(b'\x00', d_val)
                                if end != -1:
                                    lib_name = strtab[d_val:end].decode('ascii', 'ignore')
                                    meta['needed'].add(lib_name)
                                    if lib_name == 'libbinder_ndk.so':
                                        meta['is_ndk'] = True
                                    elif lib_name == 'libbinder.so':
                                        meta['is_legacy'] = True
            elif sh_type == 11:  # SHT_DYNSYM
                sym_off, sym_size, link = sec[4], sec[5], sec[6]
                if 0 <= link < len(sections):
                    str_sec = sections[link]
                    strtab = data[str_sec[4]:str_sec[4]+str_sec[5]]
                    for j in range(0, sym_size, sym_sz):
                        if sym_off + j + sym_sz > len(data):
                            break
                        fields = struct.unpack(sym_fmt, data[sym_off+j:sym_off+j+sym_sz])
                        if is_64:
                            st_name, st_info, st_other, st_shndx, st_val, st_sz = fields
                        else:
                            st_name, st_val, st_sz, st_info, st_other, st_shndx = fields
                        if st_name < len(strtab):
                            end = strtab.find(b'\x00', st_name)
                            if end != -1:
                                sym_name = strtab[st_name:end].decode('ascii', 'ignore')
                                if st_shndx == 0:
                                    meta['imported'].add(sym_name)
                                    if sym_name in ('AIBinder_Class_define', 'AServiceManager_addService', 'AServiceManager_registerLazyService'):
                                        meta['has_ndk_server'] = True
                                else:
                                    meta['exported'].add(sym_name)
                                    meta['symbols'][sym_name] = st_val
    except Exception:
        pass

    return meta


def scan_so(so_path, registered_descriptors=None):
    """Scan an ELF file for AIDL descriptors and Bn/Bp symbols.

    Returns:
        dict: descriptor -> {'server': bool, 'client': bool, 'backend': str}
    """
    with open(so_path, 'rb') as f:
        data = f.read()

    # Step 1: Extract ELF metadata (DT_NEEDED, dynamic symbols, binder backend)
    elf_meta = extract_elf_metadata(data)

    # Step 2: Find AIDL descriptors from null-separated strings (C++)
    descriptors = set()
    for m in AIDL_DESC_PATTERN.finditer(data):
        try:
            desc = m.group().decode('ascii')
            desc = desc.split('/')[0]
            descriptors.add(desc)
        except UnicodeDecodeError:
            pass

    # Step 2b: Check registered descriptors against binary data (supports UTF-8 and UTF-16LE String16)
    if registered_descriptors:
        for reg_desc in registered_descriptors:
            if (reg_desc.encode('ascii') in data) or (reg_desc.encode('utf-16le') in data):
                descriptors.add(reg_desc)

    # Step 2c: Find AIDL descriptors from Rust v0 mangled symbols
    rust_servers = extract_rust_descriptors(data)
    descriptors.update(rust_servers)

    if not descriptors:
        return {}, {}

    # Step 3: For each descriptor, check Bn/Bp presence and backend classification
    result = {}
    for desc in descriptors:
        iface_full = desc.rsplit('.', 1)[-1]
        if iface_full.startswith('I') and len(iface_full) > 1 and iface_full[1].isupper():
            short_name = iface_full[1:]
        else:
            short_name = iface_full

        bn_str = 'Bn' + short_name
        bp_str = 'Bp' + short_name
        bn_pat = '{}{}'.format(len(bn_str), bn_str).encode('ascii')
        bp_pat = '{}{}'.format(len(bp_str), bp_str).encode('ascii')

        # Direct symbol check (Itanium ABI C++ / Rust mangling)
        has_bn = (
            (bn_pat in data) or
            (b'Bn' + short_name.encode('ascii') + b'::' in data) or
            (b'Bn' + short_name.encode('ascii') + b'\x00' in data)
        )
        has_bp = (
            (bp_pat in data) or
            (b'Bp' + short_name.encode('ascii') + b'::' in data) or
            (b'Bp' + short_name.encode('ascii') + b'\x00' in data)
        )

        is_server = has_bn or (desc in rust_servers)
        is_client = has_bp

        # Stable AIDL / NDK Server heuristics (handles stripped / -fno-rtti binaries):
        if not is_server and elf_meta['has_ndk_server']:
            if registered_descriptors and desc in registered_descriptors:
                is_server = True

        # Legacy libbinder server heuristics (handles stripped binaries):
        if not is_server and elf_meta['is_legacy'] and elf_meta['has_legacy_server']:
            if registered_descriptors and desc in registered_descriptors:
                is_server = True

        # Client heuristics
        if not is_client:
            if b'AIBinder_transact' in data or b'AServiceManager_getService' in data:
                is_client = True

        # Classify backend
        if (desc in rust_servers) or (b'libbinder_rs' in data):
            backend = 'rust'
        elif elf_meta['is_ndk'] or elf_meta['has_ndk_server'] or (b'AIBinder_' in data):
            backend = 'ndk'
        elif elf_meta['is_legacy'] or elf_meta['has_legacy_server'] or (b'_ZN7android' in data):
            backend = 'libbinder'
        else:
            backend = 'unknown'

        result[desc] = {
            'server': is_server,
            'client': is_client,
            'backend': backend,
        }

    return result, elf_meta['symbols']


def parse_itanium_tokens(sym):
    """Parse length-prefixed identifiers from Itanium C++ ABI mangled name."""
    idx = sym.find('_ZN')
    if idx != -1:
        idx += 3
    else:
        return []
    tokens = []
    sym_len = len(sym)
    while idx < sym_len:
        if not sym[idx].isdigit():
            break
        j = idx
        while j < sym_len and sym[j].isdigit():
            j += 1
        n = int(sym[idx:j])
        token = sym[j:j+n]
        tokens.append(token)
        idx = j + n
    return tokens


def load_java_aidl_methods(workspace):
    """Parse method signatures from service_aidl.txt in workspace (Scheme 2).

    Returns:
        dict: descriptor -> list of method lines
    """
    aidl_file = Path(workspace) / 'service_aidl.txt'
    if not aidl_file.exists():
        return {}

    methods_by_desc = defaultdict(list)
    curr_desc = None
    with open(aidl_file, 'r', encoding='utf-8', errors='ignore') as f:
        for line in f:
            line = line.strip()
            if not line:
                curr_desc = None
                continue
            if line.startswith('#'):
                continue
            if '[' in line:
                curr_desc = line.split('[')[0].strip()
            elif curr_desc and line.startswith(curr_desc + '.'):
                methods_by_desc[curr_desc].append(line)
    return methods_by_desc


def load_java_server_descriptors(workspace):
    """Load descriptors that have non-null Java server implementations.

    Checks accessible_service_aidl.txt (or service_aidl.txt if the former is absent).
    Entries with non-null implementations (e.g. [com.android.server...]) are considered
    Java services, whereas entries with [null] are omitted.

    Returns:
        set: set of descriptors implemented by Java servers.
    """
    java_file = Path(workspace) / 'accessible_service_aidl.txt'
    if not java_file.exists():
        java_file = Path(workspace) / 'service_aidl.txt'
    if not java_file.exists():
        return set()

    java_servers = set()
    with open(java_file, 'r', encoding='utf-8', errors='ignore') as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith('#') or '[' not in line:
                continue
            m = re.match(r'^([^\s\[]+)\s+\[([^\]]*)\]', line)
            if m:
                desc = m.group(1).strip()
                impl = m.group(2).strip()
                if impl and impl not in ('null', 'None'):
                    java_servers.add(desc)
    return java_servers


_demangle_unavailable_warned = False


def demangle_symbols(symbols):
    """Demangle a list of C++ symbol names using c++filt or llvm-cxxfilt if available."""
    global _demangle_unavailable_warned
    if not symbols:
        return {}
    cfilt = shutil.which('c++filt') or shutil.which('llvm-cxxfilt')
    if cfilt:
        try:
            proc = subprocess.Popen(
                [cfilt],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True
            )
            out, _ = proc.communicate('\n'.join(symbols))
            demangled_lines = out.splitlines()
            res = {}
            for sym, dem in zip(symbols, demangled_lines):
                res[sym] = dem
            for sym in symbols:
                if sym not in res:
                    res[sym] = sym
            return res
        except Exception as e:
            logger.debug('c++filt failed: %s', e)
    if not _demangle_unavailable_warned:
        logger.warning('c++filt/llvm-cxxfilt not found; C++ method signatures will be omitted')
        _demangle_unavailable_warned = True
    return {s: s for s in symbols}


def _collect_cpp_methods_from_candidates(candidates, class_prefixes, skip_names):
    if not candidates:
        return []
    demangled_map = demangle_symbols(list(candidates.keys()))
    prefix_alt = '|'.join(re.escape(p) for p in class_prefixes)
    method_pattern = re.compile(rf'(?:{prefix_alt})::(\w+)\((.*)\)')
    collected = []
    seen = set()

    for mangled, addr in candidates.items():
        demangled = demangled_map.get(mangled, mangled)
        if any(tok in demangled for tok in ('~', 'vtable', 'typeinfo', 'thunk', 'VTT', 'construction vtable')):
            continue
        m = method_pattern.search(demangled)
        if not m:
            continue
        name, args = m.group(1), m.group(2)
        if name in skip_names or name.startswith('operator'):
            continue

        # Clean C++ standard library types for readability
        demangled_clean = demangled.replace(
            'std::__1::basic_string<char, std::__1::char_traits<char>, std::__1::allocator<char>>',
            'std::string'
        )
        demangled_clean = demangled_clean.replace('std::__1::', 'std::')
        demangled_clean = re.sub(
            r'std::vector<([^,]+),\s*std::allocator<[^>]+>\s*>',
            r'std::vector<\1>',
            demangled_clean
        )

        sig_key = f'{name}({args})'
        if sig_key not in seen:
            seen.add(sig_key)
            collected.append((addr, demangled_clean))

    collected.sort(key=lambda x: x[0])
    return [f'0x{addr:x}: {sig}' for addr, sig in collected]


def extract_cpp_methods(desc, short_name, relevant_sos, so_symbols):
    """Extract C++ method signatures with addresses from ELF dynamic symbols (Scheme 1).

    Prefers Bp{short_name} / I{short_name}Default client proxy symbols; falls back to
    Bn{short_name} server symbols when client proxy symbols are stripped.

    Returns:
        list of str: formatted method lines, e.g. '0x8e00: class::method(args)'
    """
    bp_str = 'Bp' + short_name
    default_str = 'I' + short_name + 'Default'
    bn_str = 'Bn' + short_name

    skip_names = {
        bp_str, default_str, bn_str, 'asBinder', 'createBinder',
        'fromBinder', 'getInterfaceVersion', 'getInterfaceHash',
        'getInterfaceDescriptor', 'isRemote', 'onTransact', 'dump',
        'createFromParcel', 'writeToParcel',
    }

    bp_candidates = {}
    bn_candidates = {}
    for rel_so in relevant_sos:
        symbols = so_symbols.get(rel_so, {})
        for sym, addr in symbols.items():
            if bp_str in sym or default_str in sym:
                bp_candidates.setdefault(sym, addr)
            elif bn_str in sym:
                bn_candidates.setdefault(sym, addr)

    methods = _collect_cpp_methods_from_candidates(
        bp_candidates, (bp_str, default_str), skip_names)
    if methods:
        return methods
    return _collect_cpp_methods_from_candidates(
        bn_candidates, (bn_str,), skip_names)


def locate_on_transact(desc, short_name, server_sos, so_symbols):
    """Locate onTransact function virtual address / offset for a native interface.

    Returns:
        str: Comma-separated hex addresses if found, or None.
    """
    bn_str = 'Bn' + short_name
    bn_pat = f'{len(bn_str)}{bn_str}'
    pkg_parts = set(desc.split('.')[:-1])

    addresses = []
    seen_addrs = set()

    for rel_so in sorted(server_sos):
        symbols = so_symbols.get(rel_so, {})
        matches = []
        for sym, addr in symbols.items():
            if sym.startswith('_ZThn'):  # Skip non-virtual thunks
                continue
            # Check Itanium C++: Bn{short_name} and 10onTransact
            # Or Rust: Bn{short_name} and on_transact
            if bn_pat in sym and ('10onTransact' in sym or 'on_transact' in sym):
                matches.append((addr, sym))

        if not matches:
            continue

        if len(matches) > 1:
            # Score matches based on package namespace match
            scored = []
            for addr, sym in matches:
                tokens = parse_itanium_tokens(sym)
                score = 0
                for t in tokens:
                    if t.startswith('Bn') or t in ('onTransact', 'on_transact'):
                        continue
                    if t in pkg_parts:
                        score += 10
                    else:
                        score -= 5
                scored.append((score, addr, sym))
            scored.sort(key=lambda x: x[0], reverse=True)
            best_addr = scored[0][1]
        else:
            best_addr = matches[0][0]

        hex_addr = f'0x{best_addr:x}'
        if hex_addr not in seen_addrs:
            seen_addrs.add(hex_addr)
            addresses.append(hex_addr)

    return ', '.join(addresses) if addresses else None


def parse_service_list(workspace):
    """Parse registered binder services from service_list.txt.

    service_list.txt format:
      {index}\t{name}: [{descriptor}]
    e.g., 2  SurfaceFlingerAIDL: [android.gui.ISurfaceComposer]

    Returns:
        (descriptors, name_to_desc, desc_to_names): a set of registered descriptors,
        mapping from service name to descriptor, and mapping from descriptor to list of names.
    """
    service_file = Path(workspace) / 'service_list.txt'
    if not service_file.exists():
        logger.warning('service_list.txt not found')
        return set(), {}, defaultdict(list)

    descriptors = set()
    name_to_desc = {}
    desc_to_names = defaultdict(list)
    with open(service_file) as f:
        for line in f:
            line = line.strip()
            if not line or ':' not in line or line.startswith('Found'):
                continue
            name_part, _, desc_part = line.partition(':')
            name = re.sub(r'^\d+\s+', '', name_part.strip())
            desc_part = desc_part.strip()
            if desc_part.startswith('[') and desc_part.endswith(']'):
                desc = desc_part[1:-1].strip()
                if desc:
                    descriptors.add(desc)
                    name_to_desc[name] = desc
                    desc_to_names[desc].append(name)
                elif name:
                    name_to_desc.setdefault(name, '')
    return descriptors, name_to_desc, desc_to_names


def load_accessible_services(workspace, name_to_desc):
    """Parse ASE on-device accessibility results from accessible_services.txt.

    The file is the raw output of:
      adb shell content query --uri content://net.wrlu.ase.probe/binder_service

    Each row looks like:
      Row: 2 service=activity, accessible=1

    The service name is mapped to its descriptor via service_list.txt.

    Returns:
        dict mapping descriptor -> accessible (bool), or None when
        accessible_services.txt is absent.
    """
    accessible_file = Path(workspace) / 'accessible_services.txt'
    if not accessible_file.exists():
        return None

    if not name_to_desc:
        logger.warning('accessible_services.txt found but service_list.txt is missing/empty; '
                       'cannot map service names to descriptors, skipping accessibility output')
        return None

    by_desc = {}
    with open(accessible_file) as f:
        for line in f:
            if 'service=' not in line:
                continue
            fields = dict(re.findall(r'(\w+)=([^,]*)', line))
            name = fields.get('service', '').strip()
            accessible_val = fields.get('accessible', '').strip()
            desc = name_to_desc.get(name, '')
            if desc and accessible_val in ('0', '1'):
                by_desc[desc] = (accessible_val == '1')
    logger.info('Accessible services: %d', len(by_desc))
    return by_desc


_REPO_ROOT = str(Path(__file__).resolve().parent.parent)
if _REPO_ROOT not in sys.path:
    sys.path.insert(0, _REPO_ROOT)

from common.progress import show_progress as _show_progress


def show_progress(now, total, msg):
    _show_progress(now, total, msg, log_fn=logger.info, non_tty_interval=100)


def analyze(workspace, ignore_registered):
    workspace = Path(workspace).resolve()

    elf_files = find_elf_files(workspace)
    logger.info('Found %d ELF files', len(elf_files))

    if not elf_files:
        logger.error('No ELF files found. Check workspace directory.')
        return

    # Registered filter: load service_list.txt upfront to assist in server resolution.
    # Accessibility results (accessible_services.txt) drive a separate output.
    registered, name_to_desc, desc_to_names = parse_service_list(workspace)
    accessible = None
    if not ignore_registered:
        logger.info('Registered services: %d', len(registered))
        accessible = load_accessible_services(workspace, name_to_desc)
    elif name_to_desc:
        accessible = load_accessible_services(workspace, name_to_desc)

    # Map: descriptor -> {'servers': set(so_paths), 'clients': set(so_paths), 'backends': set()}
    aidl_map = defaultdict(lambda: {'servers': set(), 'clients': set(), 'backends': set()})
    so_symbols = {}

    total = len(elf_files)
    for i, so_path in enumerate(elf_files, 1):
        rel_path = str(so_path.relative_to(workspace))
        show_progress(i, total, rel_path)

        results, symbols = scan_so(so_path, registered)
        if results:
            so_symbols[rel_path] = symbols
        for desc, info in results.items():
            if info['server']:
                aidl_map[desc]['servers'].add(rel_path)
            if info['client']:
                aidl_map[desc]['clients'].add(rel_path)
            if info.get('backend') and info['backend'] != 'unknown':
                aidl_map[desc]['backends'].add(info['backend'])

    # Only server entries
    server_ifaces = {desc: info for desc, info in aidl_map.items() if info['servers']}

    # Apply registered filter (default: only registered)
    if not ignore_registered:
        server_ifaces = {desc: info for desc, info in server_ifaces.items() if desc in registered}

    # Load Java AIDL method definitions from service_aidl.txt (Scheme 2)
    java_methods = load_java_aidl_methods(workspace)

    desc_backends = {
        desc: ', '.join(sorted(info['backends'])) if info['backends'] else 'unknown'
        for desc, info in server_ifaces.items()
    }

    # Locate onTransact and extract method signatures for each server interface
    desc_on_transact = {}
    desc_methods = {}
    for desc, info in server_ifaces.items():
        iface_full = desc.rsplit('.', 1)[-1]
        if iface_full.startswith('I') and len(iface_full) > 1 and iface_full[1].isupper():
            short_name = iface_full[1:]
        else:
            short_name = iface_full

        on_transact_addr = locate_on_transact(desc, short_name, info['servers'], so_symbols)
        if on_transact_addr:
            desc_on_transact[desc] = on_transact_addr

        relevant_sos = info['servers'] | info['clients']
        cpp_methods = extract_cpp_methods(desc, short_name, relevant_sos, so_symbols)
        if cpp_methods:
            desc_methods[desc] = cpp_methods
        elif desc in java_methods and java_methods[desc]:
            desc_methods[desc] = java_methods[desc]

    output_file = workspace / 'native_aidl.txt'
    write_native_aidl(output_file, server_ifaces, accessible, desc_to_names=desc_to_names,
                      desc_backends=desc_backends, desc_on_transact=desc_on_transact,
                      desc_methods=desc_methods)
    logger.info('Output: %s', output_file)
    logger.info('Total: %d server implementations', len(server_ifaces))

    # Accessible subset -> separate output (clean format); original file keeps markers.
    if accessible is not None:
        java_servers = load_java_server_descriptors(workspace)
        accessible_ifaces = {d: info for d, info in server_ifaces.items()
                             if accessible.get(d) is True and d not in java_servers}
        accessible_file = workspace / 'accessible_native_aidl.txt'
        write_native_aidl(accessible_file, accessible_ifaces, desc_to_names=desc_to_names,
                          desc_backends=desc_backends, desc_on_transact=desc_on_transact,
                          desc_methods=desc_methods)
        not_accessible = sum(1 for d in server_ifaces if accessible.get(d) is False)
        unknown = sum(1 for d in server_ifaces if d not in accessible)
        filtered_java = sum(1 for d in server_ifaces if accessible.get(d) is True and d in java_servers)
        logger.info('Accessible output: %s', accessible_file)
        logger.info('Accessibility verification: accessible=%d (filtered_java_servers=%d) not_accessible=%d unknown=%d',
                    len(accessible_ifaces), filtered_java, not_accessible, unknown)


def write_native_aidl(output_file, server_ifaces, accessible=None, desc_to_names=None,
                      desc_backends=None, desc_on_transact=None, desc_methods=None):
    with open(output_file, 'w') as f:
        for desc in sorted(server_ifaces.keys()):
            so_list = ', '.join(sorted(server_ifaces[desc]['servers']))
            line = '{} [{}]'.format(desc, so_list)
            if desc_to_names and desc in desc_to_names:
                svc_names = ', '.join(sorted(set(desc_to_names[desc])))
                line += ' [service={}]'.format(svc_names)
            if desc_backends and desc in desc_backends:
                line += ' [backend={}]'.format(desc_backends[desc])
            if desc_on_transact and desc in desc_on_transact and desc_on_transact[desc]:
                line += ' [onTransact={}]'.format(desc_on_transact[desc])
            if accessible is not None:
                if desc in accessible:
                    line += ' [accessible={}]'.format(1 if accessible[desc] else 0)
                else:
                    line += ' [accessible=unknown]'
            f.write(line + '\n')
            if desc_methods and desc in desc_methods:
                for method in desc_methods[desc]:
                    f.write(method + '\n')
            f.write('\n')


def main():
    parser = argparse.ArgumentParser(
        description='Native AIDL Interface Analyzer - scan ELF files for AIDL interfaces'
    )
    parser.add_argument('workspace', help='Firmware dump directory (contains system/, vendor/, etc.)')
    parser.add_argument('--ignore-registered', action='store_true',
                        help='Ignore service_list.txt check, output all server interfaces (default: only registered)')
    args = parser.parse_args()

    if not os.path.isdir(args.workspace):
        logger.error('Invalid workspace directory: %s', args.workspace)
        sys.exit(1)

    analyze(args.workspace, args.ignore_registered)


if __name__ == '__main__':
    main()
