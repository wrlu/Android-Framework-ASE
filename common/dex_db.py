#!/usr/bin/env python3
"""High-level read-only Python SDK for ASE SQLite databases:
  - DexIndexDB: queries <workspace>/dex_index.db (single-firmware DEX index)
  - DexDiffDB:  queries <candidate>/dex_diff.db  (package -> class -> method diff)

Pure Python stdlib (no third-party dependencies). Accepts either a workspace
directory or a direct .db file path, and accepts class names in either Java
dotted notation ("com.android.server.wm.ActivityTaskManagerService") or DEX
descriptor notation ("Lcom/android/server/wm/ActivityTaskManagerService;").

Example:
    from common.dex_db import DexIndexDB, DexDiffDB

    with DexDiffDB("/path/to/candidate_dump") as db:
        pkgs = db.list_packages(status="changed", limit=10)
        cls = db.get_class_with_methods("com.android.server.wifi.WifiServiceImpl")
        hot = db.list_methods(only_entrypoints=True, status="changed", max_similarity=0.8, limit=20)

    with DexIndexDB("/path/to/dump") as idx:
        hits = idx.find_classes_by_string("android.permission.DUMP", limit=20)
        callers = idx.get_callers("com.android.server.wm.ActivityTaskManagerService", limit=20)
"""

import hashlib
import json
import sqlite3
import subprocess
from pathlib import Path

_DEX_PRIMITIVES = {
    'Z': 'boolean', 'B': 'byte', 'S': 'short', 'C': 'char',
    'I': 'int', 'J': 'long', 'F': 'float', 'D': 'double', 'V': 'void',
}

_CHUNK_SIZE = 500


def _chunks(seq, size=_CHUNK_SIZE):
    items = list(seq)
    for i in range(0, len(items), size):
        yield items[i:i + size]


def _paginate_sql(limit=None, offset=0):
    off = int(offset) if offset is not None else 0
    if off < 0:
        raise ValueError('offset must be >= 0')
    if limit is not None:
        lim = int(limit)
        if lim < 0:
            raise ValueError('limit must be >= 0')
        return f' LIMIT {lim} OFFSET {off}' if off > 0 else f' LIMIT {lim}'
    if off > 0:
        return f' LIMIT -1 OFFSET {off}'
    return ''


def fetch_page(query_fn, page=1, page_size=100, **kwargs):
    """Fetch a single 1-based page from any paginated query method.

    Uses the limit+1 technique to compute `has_more` without an extra COUNT(*) query.
    Returns:
        {'items': [...], 'page': int, 'page_size': int, 'offset': int,
         'has_more': bool, 'next_offset': int | None}
    """
    page = int(page)
    page_size = int(page_size)
    if page < 1:
        raise ValueError('page must be >= 1')
    if page_size < 1:
        raise ValueError('page_size must be >= 1')
    offset = (page - 1) * page_size
    rows = query_fn(limit=page_size + 1, _offset=offset, **kwargs)
    has_more = len(rows) > page_size
    items = rows[:page_size]
    return {
        'items': items,
        'page': page,
        'page_size': page_size,
        'offset': offset,
        'has_more': has_more,
        'next_offset': offset + page_size if has_more else None,
    }


def to_dex_desc(class_name):
    """Convert a Java class name or DEX descriptor to canonical DEX descriptor 'L...;'."""
    if not class_name:
        return ''
    s = class_name.strip()
    if s.startswith('L') and s.endswith(';') and '/' in s:
        return s
    if s.startswith('L') and s.endswith(';') and '.' not in s:
        return s
    return 'L' + s.replace('.', '/') + ';'


def dex_desc_to_java(desc):
    """Convert a DEX descriptor ('Lcom/foo/Bar$Baz;') to Java name ('com.foo.Bar$Baz')."""
    if not desc:
        return ''
    s = desc.strip()
    dims = 0
    while s.startswith('['):
        dims += 1
        s = s[1:]
    if s in _DEX_PRIMITIVES:
        base = _DEX_PRIMITIVES[s]
    elif s.startswith('L') and s.endswith(';'):
        base = s[1:-1].replace('/', '.')
    else:
        base = s.replace('/', '.')
    return base + '[]' * dims


def format_method_sig(name, proto):
    """Format DEX (name, proto) into readable Java signature 'foo(int, java.lang.String):void'."""
    if not proto or '(' not in proto or ')' not in proto:
        return f'{name}{proto or ""}'
    lp = proto.index('(')
    rp = proto.rindex(')')
    params_raw = proto[lp + 1:rp]
    ret_raw = proto[rp + 1:]
    params = [dex_desc_to_java(p.strip()) for p in params_raw.split(',') if p.strip()]
    return f"{name}({', '.join(params)}):{dex_desc_to_java(ret_raw)}"


def _blob_to_hex(blob):
    if blob is None:
        return None
    if isinstance(blob, (bytes, bytearray, memoryview)):
        return bytes(blob).hex()
    return str(blob)


def _hex_to_blob(hex_str):
    if isinstance(hex_str, (bytes, bytearray)):
        return bytes(hex_str)
    return bytes.fromhex(hex_str.strip())


def _resolve_db_path(path_or_dir, default_filename):
    p = Path(path_or_dir).expanduser().resolve()
    if p.is_dir():
        p = p / default_filename
    if not p.is_file():
        raise FileNotFoundError(f'SQLite database not found: {p}')
    return p


class _BaseReadOnlyDB:
    def __init__(self, db_path):
        self.db_path = db_path
        self.conn = sqlite3.connect(f'file:{self.db_path}?mode=ro', uri=True)
        self.conn.row_factory = sqlite3.Row

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        self.close()
        return False

    def close(self):
        try:
            self.conn.close()
        except sqlite3.Error:
            pass

    def meta(self):
        """Return the meta table as a dict[str, str]."""
        return {row['key']: row['value'] for row in self.conn.execute('SELECT key, value FROM meta')}


class DexIndexDB(_BaseReadOnlyDB):
    """High-level read-only query interface over <workspace>/dex_index.db."""

    def __init__(self, path_or_workspace):
        super().__init__(_resolve_db_path(path_or_workspace, 'dex_index.db'))
        self._has_simhash = any(
            row[1] == 'simhash' for row in self.conn.execute("PRAGMA table_info('methods')")
        )
        self._has_fields = bool(self.conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='fields'"
        ).fetchone())
        self._has_method_call_edges = bool(self.conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='method_call_edges'"
        ).fetchone())
        self._has_jsb_methods = bool(self.conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='jsb_methods'"
        ).fetchone())

    def _row_to_class(self, row):
        ifaces_raw = row['interfaces'] or ''
        return {
            'id': row['id'],
            'container_id': row['container_id'],
            'container': row['rel_path'],
            'package': row['package'],
            'kind': row['kind'],
            'dex_entry': row['dex_entry'],
            'desc': row['desc'],
            'java_name': dex_desc_to_java(row['desc']),
            'super_desc': row['super_desc'],
            'super_name': dex_desc_to_java(row['super_desc']) if row['super_desc'] else None,
            'interfaces': [x for x in ifaces_raw.split(',') if x],
            'access_flags': row['access_flags'],
            'is_obfuscated': bool(row['is_obfuscated']),
            'method_count': row['method_count'],
            'field_count': row['field_count'],
            'exact_hash': _blob_to_hex(row['exact_hash']),
            'fuzzy_hash': _blob_to_hex(row['fuzzy_hash']),
            'string_hash': _blob_to_hex(row['string_hash']),
        }

    def _resolve_class_id(self, class_id_or_name, package=None):
        if isinstance(class_id_or_name, int):
            return class_id_or_name
        cls = self.get_class(class_id_or_name, package=package)
        return cls['id'] if cls else None

    # ---- Containers & Packages ----

    def list_containers(self, package=None, kind=None, limit=None, _offset=0):
        clauses = []
        params = []
        if package is not None:
            clauses.append('package = ?')
            params.append(package)
        if kind is not None:
            clauses.append('kind = ?')
            params.append(kind)
        where = f'WHERE {" AND ".join(clauses)}' if clauses else ''
        sql = (
            'SELECT id, rel_path, package, kind, sha256, size, dex_count, class_count '
            f'FROM containers {where} ORDER BY id{_paginate_sql(limit, _offset)}'
        )
        return [dict(row) for row in self.conn.execute(sql, params)]

    def list_packages(self, kind=None, limit=None, _offset=0):
        if kind is not None:
            rows = self.conn.execute(
                'SELECT DISTINCT package FROM containers '
                f'WHERE package IS NOT NULL AND kind = ? ORDER BY package{_paginate_sql(limit, _offset)}',
                (kind,),
            )
        else:
            rows = self.conn.execute(
                'SELECT DISTINCT package FROM containers '
                f'WHERE package IS NOT NULL ORDER BY package{_paginate_sql(limit, _offset)}'
            )
        return [row[0] for row in rows]

    # ---- Classes ----

    _CLASS_SELECT = (
        'SELECT c.id, c.container_id, ct.rel_path, ct.package, ct.kind, '
        'c.dex_entry, c.desc, c.super_desc, c.interfaces, c.access_flags, '
        'c.is_obfuscated, c.method_count, c.field_count, '
        'c.exact_hash, c.fuzzy_hash, c.string_hash '
        'FROM classes c JOIN containers ct ON c.container_id = ct.id'
    )

    def get_class(self, class_name, package=None):
        """Return one class dict matching class_name (Java name or DEX desc), or None."""
        desc = to_dex_desc(class_name)
        if package is not None:
            row = self.conn.execute(
                f'{self._CLASS_SELECT} WHERE c.desc = ? AND ct.package = ? LIMIT 1',
                (desc, package),
            ).fetchone()
        else:
            row = self.conn.execute(
                f'{self._CLASS_SELECT} WHERE c.desc = ? ORDER BY c.id LIMIT 1',
                (desc,),
            ).fetchone()
        return self._row_to_class(row) if row else None

    def get_classes(self, class_name, limit=None, _offset=0):
        """Return all class dicts across all containers matching class_name."""
        desc = to_dex_desc(class_name)
        rows = self.conn.execute(
            f'{self._CLASS_SELECT} WHERE c.desc = ? ORDER BY c.id{_paginate_sql(limit, _offset)}', (desc,)
        )
        return [self._row_to_class(row) for row in rows]

    def get_classes_batch(self, class_names, package=None):
        """Batch lookup classes by Java name or DEX descriptor -> {input_name: class_dict_or_None}."""
        names = list(class_names)
        if not names:
            return {}
        desc_map = {n: to_dex_desc(n) for n in names}
        unique_descs = sorted(set(desc_map.values()))
        found = {}
        for chunk in _chunks(unique_descs):
            placeholders = ','.join('?' * len(chunk))
            if package is not None:
                rows = self.conn.execute(
                    f'{self._CLASS_SELECT} WHERE ct.package = ? AND c.desc IN ({placeholders}) '
                    'ORDER BY c.id',
                    [package] + chunk,
                )
            else:
                rows = self.conn.execute(
                    f'{self._CLASS_SELECT} WHERE c.desc IN ({placeholders}) ORDER BY c.id',
                    chunk,
                )
            for row in rows:
                d = row['desc']
                if d not in found:
                    found[d] = self._row_to_class(row)
        return {n: found.get(desc_map[n]) for n in names}

    def list_classes(self, package=None, container=None, prefix=None,
                     obfuscated=None, limit=None, _offset=0):
        clauses = []
        params = []
        if package is not None:
            clauses.append('ct.package = ?')
            params.append(package)
        if container is not None:
            clauses.append('ct.rel_path = ?')
            params.append(container)
        if prefix is not None:
            dex_prefix = prefix if prefix.startswith('L') else 'L' + prefix.replace('.', '/')
            clauses.append('c.desc LIKE ?')
            params.append(dex_prefix + '%')
        if obfuscated is not None:
            clauses.append('c.is_obfuscated = ?')
            params.append(1 if obfuscated else 0)
        where = f'WHERE {" AND ".join(clauses)}' if clauses else ''
        rows = self.conn.execute(
            f'{self._CLASS_SELECT} {where} ORDER BY c.id{_paginate_sql(limit, _offset)}', params
        )
        return [self._row_to_class(row) for row in rows]

    def find_classes_by_exact_hash(self, exact_hash, limit=None, _offset=0):
        blob = _hex_to_blob(exact_hash)
        rows = self.conn.execute(
            f'{self._CLASS_SELECT} WHERE c.exact_hash = ? ORDER BY c.id{_paginate_sql(limit, _offset)}', (blob,)
        )
        return [self._row_to_class(row) for row in rows]

    def find_classes_by_fuzzy_hash(self, fuzzy_hash, limit=None, _offset=0):
        blob = _hex_to_blob(fuzzy_hash)
        rows = self.conn.execute(
            f'{self._CLASS_SELECT} WHERE c.fuzzy_hash = ? ORDER BY c.id{_paginate_sql(limit, _offset)}', (blob,)
        )
        return [self._row_to_class(row) for row in rows]

    def find_subclasses(self, super_class_name, package=None, limit=None, _offset=0):
        super_desc = to_dex_desc(super_class_name)
        clauses = ['c.super_desc = ?']
        params = [super_desc]
        if package is not None:
            clauses.append('ct.package = ?')
            params.append(package)
        rows = self.conn.execute(
            f'{self._CLASS_SELECT} WHERE {" AND ".join(clauses)} ORDER BY c.id{_paginate_sql(limit, _offset)}',
            params,
        )
        return [self._row_to_class(row) for row in rows]

    # ---- Methods ----

    def _row_to_method(self, row):
        return {
            'id': row['id'],
            'class_id': row['class_id'],
            'name': row['name'],
            'proto': row['proto'],
            'signature': format_method_sig(row['name'], row['proto']),
            'access_flags': row['access_flags'],
            'insn_count': row['insn_count'],
            'exact_body_hash': _blob_to_hex(row['exact_body_hash']),
            'simhash': _blob_to_hex(row['simhash']) if self._has_simhash else None,
        }

    def get_methods(self, class_id_or_name, package=None, name=None, limit=None, _offset=0):
        cid = self._resolve_class_id(class_id_or_name, package=package)
        if cid is None:
            return []
        cols = (
            'id, class_id, name, proto, access_flags, insn_count, exact_body_hash, simhash'
            if self._has_simhash else
            'id, class_id, name, proto, access_flags, insn_count, exact_body_hash'
        )
        if name is not None:
            rows = self.conn.execute(
                f'SELECT {cols} FROM methods WHERE class_id = ? AND name = ? '
                f'ORDER BY id{_paginate_sql(limit, _offset)}',
                (cid, name),
            )
        else:
            rows = self.conn.execute(
                f'SELECT {cols} FROM methods WHERE class_id = ? ORDER BY id{_paginate_sql(limit, _offset)}',
                (cid,),
            )
        return [self._row_to_method(row) for row in rows]

    def get_methods_batch(self, class_ids, name=None, limit_per_class=None):
        """Batch fetch methods for many class_ids -> {class_id: [method_dict, ...]}."""
        ids = list(dict.fromkeys(int(cid) for cid in class_ids))
        result = {cid: [] for cid in ids}
        if not ids:
            return result
        cols = (
            'id, class_id, name, proto, access_flags, insn_count, exact_body_hash, simhash'
            if self._has_simhash else
            'id, class_id, name, proto, access_flags, insn_count, exact_body_hash'
        )
        for chunk in _chunks(ids):
            placeholders = ','.join('?' * len(chunk))
            if name is not None:
                rows = self.conn.execute(
                    f'SELECT {cols} FROM methods WHERE class_id IN ({placeholders}) '
                    'AND name = ? ORDER BY class_id, id',
                    chunk + [name],
                )
            else:
                rows = self.conn.execute(
                    f'SELECT {cols} FROM methods WHERE class_id IN ({placeholders}) '
                    'ORDER BY class_id, id',
                    chunk,
                )
            for row in rows:
                bucket = result[row['class_id']]
                if limit_per_class is None or len(bucket) < limit_per_class:
                    bucket.append(self._row_to_method(row))
        return result

    # ---- Fields ----

    def _row_to_field(self, row):
        return {
            'id': row['id'],
            'class_id': row['class_id'],
            'name': row['name'],
            'type_desc': row['type_desc'],
            'type_name': dex_desc_to_java(row['type_desc']),
            'access_flags': row['access_flags'],
            'is_static': bool(row['access_flags'] & 0x8),
            'value_hash': _blob_to_hex(row['value_hash']),
        }

    def get_fields(self, class_id_or_name, package=None, name=None, limit=None, _offset=0):
        """Return fields for a class (requires dex_index.db schema v3+)."""
        if not self._has_fields:
            return []
        cid = self._resolve_class_id(class_id_or_name, package=package)
        if cid is None:
            return []
        if name is not None:
            rows = self.conn.execute(
                'SELECT id, class_id, name, type_desc, access_flags, value_hash '
                f'FROM fields WHERE class_id = ? AND name = ? ORDER BY id{_paginate_sql(limit, _offset)}',
                (cid, name),
            )
        else:
            rows = self.conn.execute(
                'SELECT id, class_id, name, type_desc, access_flags, value_hash '
                f'FROM fields WHERE class_id = ? ORDER BY id{_paginate_sql(limit, _offset)}',
                (cid,),
            )
        return [self._row_to_field(row) for row in rows]

    def get_fields_batch(self, class_ids, name=None, limit_per_class=None):
        """Batch fetch fields for many class_ids -> {class_id: [field_dict, ...]}."""
        ids = list(dict.fromkeys(int(cid) for cid in class_ids))
        result = {cid: [] for cid in ids}
        if not ids or not self._has_fields:
            return result
        for chunk in _chunks(ids):
            placeholders = ','.join('?' * len(chunk))
            if name is not None:
                rows = self.conn.execute(
                    'SELECT id, class_id, name, type_desc, access_flags, value_hash '
                    f'FROM fields WHERE class_id IN ({placeholders}) AND name = ? '
                    'ORDER BY class_id, id',
                    chunk + [name],
                )
            else:
                rows = self.conn.execute(
                    'SELECT id, class_id, name, type_desc, access_flags, value_hash '
                    f'FROM fields WHERE class_id IN ({placeholders}) ORDER BY class_id, id',
                    chunk,
                )
            for row in rows:
                bucket = result[row['class_id']]
                if limit_per_class is None or len(bucket) < limit_per_class:
                    bucket.append(self._row_to_field(row))
        return result

    # ---- Strings (inverted index) ----

    def find_classes_by_string(self, text, limit=None, _offset=0):
        """Find classes referencing an exact string literal (len >= 6, non-numeric)."""
        str_hash = hashlib.sha1(text.encode('utf-8')).digest()
        rows = self.conn.execute(
            f'{self._CLASS_SELECT} '
            'JOIN class_strings cs ON cs.class_id = c.id '
            f'WHERE cs.str_hash = ? ORDER BY c.id{_paginate_sql(limit, _offset)}',
            (str_hash,),
        )
        return [self._row_to_class(row) for row in rows]

    def find_classes_by_strings(self, texts, limit_per_string=None):
        """Batch inverted-index lookup for multiple strings -> {text: [class_dict, ...]}."""
        unique_texts = list(dict.fromkeys(texts))
        result = {t: [] for t in unique_texts}
        if not unique_texts:
            return result
        hash_to_texts = {}
        for t in unique_texts:
            h = hashlib.sha1(t.encode('utf-8')).digest()
            hash_to_texts.setdefault(h, []).append(t)
        for chunk in _chunks(list(hash_to_texts)):
            placeholders = ','.join('?' * len(chunk))
            rows = self.conn.execute(
                'SELECT cs.str_hash, c.id, c.container_id, ct.rel_path, ct.package, ct.kind, '
                'c.dex_entry, c.desc, c.super_desc, c.interfaces, c.access_flags, '
                'c.is_obfuscated, c.method_count, c.field_count, '
                'c.exact_hash, c.fuzzy_hash, c.string_hash '
                'FROM class_strings cs '
                'JOIN classes c ON cs.class_id = c.id '
                'JOIN containers ct ON c.container_id = ct.id '
                f'WHERE cs.str_hash IN ({placeholders}) ORDER BY c.id',
                chunk,
            )
            for row in rows:
                cls_dict = self._row_to_class(row)
                for t in hash_to_texts.get(bytes(row['str_hash']), ()):
                    bucket = result[t]
                    if limit_per_string is None or len(bucket) < limit_per_string:
                        bucket.append(cls_dict)
        return result

    def get_class_string_hashes(self, class_id_or_name, package=None, limit=None, _offset=0):
        cid = self._resolve_class_id(class_id_or_name, package=package)
        if cid is None:
            return []
        rows = self.conn.execute(
            f'SELECT str_hash FROM class_strings WHERE class_id = ? '
            f'ORDER BY str_hash{_paginate_sql(limit, _offset)}', (cid,)
        )
        return [_blob_to_hex(row[0]) for row in rows]

    # ---- Call Graph ----

    def get_callees(self, class_id_or_name, package=None, limit=None, _offset=0):
        """Return sorted list of callee class descriptors called by this class."""
        cid = self._resolve_class_id(class_id_or_name, package=package)
        if cid is None:
            return []
        rows = self.conn.execute(
            'SELECT s.desc FROM call_edges e '
            'JOIN symbols s ON e.callee_sym_id = s.id '
            f'WHERE e.caller_class_id = ? ORDER BY s.desc{_paginate_sql(limit, _offset)}',
            (cid,),
        )
        return [row[0] for row in rows]

    def get_callers(self, class_name, package=None, limit=None, _offset=0):
        """Return class dicts that call class_name."""
        desc = to_dex_desc(class_name)
        sym = self.conn.execute('SELECT id FROM symbols WHERE desc = ?', (desc,)).fetchone()
        if sym is None:
            return []
        clauses = ['e.callee_sym_id = ?']
        params = [sym[0]]
        if package is not None:
            clauses.append('ct.package = ?')
            params.append(package)
        rows = self.conn.execute(
            f'{self._CLASS_SELECT} '
            'JOIN call_edges e ON e.caller_class_id = c.id '
            f'WHERE {" AND ".join(clauses)} ORDER BY c.id{_paginate_sql(limit, _offset)}',
            params,
        )
        return [self._row_to_class(row) for row in rows]

    def get_method_call_edges(self, class_id_or_name, package=None, caller_key=None,
                              limit=None, _offset=0):
        """Return intra-class / enclosing / superclass method call edges for a class."""
        if not self._has_method_call_edges:
            return []
        cid = self._resolve_class_id(class_id_or_name, package=package)
        if cid is None:
            return []
        if caller_key is not None:
            rows = self.conn.execute(
                'SELECT caller_key, callee_class, callee_key '
                'FROM method_call_edges WHERE class_id = ? AND caller_key = ? '
                f'ORDER BY caller_key, callee_class, callee_key{_paginate_sql(limit, _offset)}',
                (cid, caller_key),
            )
        else:
            rows = self.conn.execute(
                'SELECT caller_key, callee_class, callee_key '
                'FROM method_call_edges WHERE class_id = ? '
                f'ORDER BY caller_key, callee_class, callee_key{_paginate_sql(limit, _offset)}',
                (cid,),
            )
        return [
            {
                'caller_key': row['caller_key'],
                'callee_class': row['callee_class'],
                'callee_key': row['callee_key'],
            }
            for row in rows
        ]

    def list_jsb_methods(self, package=None, class_name=None, limit=None, _offset=0):
        """List methods annotated with @android.webkit.JavascriptInterface."""
        if not self._has_jsb_methods:
            return []
        clauses = []
        params = []
        if package is not None:
            clauses.append('ct.package = ?')
            params.append(package)
        if class_name is not None:
            clauses.append('c.desc = ?')
            params.append(to_dex_desc(class_name))
        where = f'WHERE {" AND ".join(clauses)}' if clauses else ''
        rows = self.conn.execute(
            'SELECT ct.package, ct.rel_path, c.desc, j.name, j.proto '
            'FROM jsb_methods j '
            'JOIN classes c ON j.class_id = c.id '
            'JOIN containers ct ON c.container_id = ct.id '
            f'{where} ORDER BY ct.package, c.desc, j.name, j.proto{_paginate_sql(limit, _offset)}',
            params,
        )
        return [
            {
                'package': row['package'],
                'container': row['rel_path'],
                'class_desc': row['desc'],
                'class_name': dex_desc_to_java(row['desc']),
                'name': row['name'],
                'proto': row['proto'],
                'signature': format_method_sig(row['name'], row['proto']),
            }
            for row in rows
        ]


class DexDiffDB(_BaseReadOnlyDB):
    """High-level read-only query interface over <candidate>/dex_diff.db.

    Note on changed_only storage:
      Classes/methods absent from the classes/methods tables are unchanged
      (similarity = 1.0). Use get_class_similarity() or include_unchanged=True
      when you want an explicit 1.0 fallback.
    """

    def __init__(self, path_or_workspace):
        super().__init__(_resolve_db_path(path_or_workspace, 'dex_diff.db'))
        self._has_fields = bool(self.conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='fields'"
        ).fetchone())
        self._has_inlines = bool(self.conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='inline_classes'"
        ).fetchone())

    def _row_to_class(self, row):
        keys = set(row.keys())
        return {
            'id': row['id'],
            'package_id': row['package_id'],
            'package': row['package_name'],
            'desc': row['desc'],
            'java_name': dex_desc_to_java(row['desc']),
            'old_desc': row['old_desc'],
            'old_java_name': dex_desc_to_java(row['old_desc']) if row['old_desc'] else None,
            'container_a': row['container_a'],
            'container_b': row['container_b'],
            'status': row['status'],
            'similarity': row['similarity'],
            'method_sim': row['method_sim'],
            'field_sim': row['field_sim'] if 'field_sim' in keys else None,
            'inline_class_sim': row['inline_class_sim'] if 'inline_class_sim' in keys else None,
            'string_sim': row['string_sim'],
            'edge_sim': row['edge_sim'],
            'is_obfuscated': bool(row['is_obfuscated']),
            'is_component': bool(row['is_component']),
            'is_binder_impl': bool(row['is_binder_impl']),
            'methods_total': row['methods_total'],
            'methods_changed': row['methods_changed'],
            'methods_added': row['methods_added'],
            'methods_removed': row['methods_removed'],
            'fields_total': row['fields_total'] if 'fields_total' in keys else 0,
            'fields_changed': row['fields_changed'] if 'fields_changed' in keys else 0,
            'fields_added': row['fields_added'] if 'fields_added' in keys else 0,
            'fields_removed': row['fields_removed'] if 'fields_removed' in keys else 0,
            'inline_classes_total': row['inline_classes_total'] if 'inline_classes_total' in keys else 0,
            'inline_classes_changed': row['inline_classes_changed'] if 'inline_classes_changed' in keys else 0,
            'inline_classes_added': row['inline_classes_added'] if 'inline_classes_added' in keys else 0,
            'inline_classes_removed': row['inline_classes_removed'] if 'inline_classes_removed' in keys else 0,
        }

    def _row_to_method(self, row):
        return {
            'id': row['id'],
            'class_id': row['class_id'],
            'package': row['package_name'],
            'class_desc': row['class_desc'],
            'class_name': dex_desc_to_java(row['class_desc']),
            'name': row['name'],
            'proto': row['proto'],
            'signature': format_method_sig(row['name'], row['proto']),
            'status': row['status'],
            'similarity': row['similarity'],
            'insn_count_a': row['insn_count_a'],
            'insn_count_b': row['insn_count_b'],
            'is_entrypoint': bool(row['is_entrypoint']),
        }

    # ---- Level 1: Packages ----

    def get_package(self, name):
        row = self.conn.execute(
            'SELECT * FROM packages WHERE name = ?', (name,)
        ).fetchone()
        return dict(row) if row else None

    def get_packages_batch(self, names):
        """Batch lookup packages -> {name: package_dict_or_None}."""
        name_list = list(names)
        if not name_list:
            return {}
        found = {}
        for chunk in _chunks(list(dict.fromkeys(name_list))):
            placeholders = ','.join('?' * len(chunk))
            for row in self.conn.execute(
                    f'SELECT * FROM packages WHERE name IN ({placeholders})', chunk):
                found[row['name']] = dict(row)
        return {n: found.get(n) for n in name_list}

    def list_packages(self, status=None, kind=None, max_dex_similarity=None,
                      max_resources_similarity=None, order_by='dex_similarity',
                      descending=False, limit=None, _offset=0):
        clauses = []
        params = []
        if status is not None:
            clauses.append('status = ?')
            params.append(status)
        if kind is not None:
            clauses.append('kind = ?')
            params.append(kind)
        if max_dex_similarity is not None:
            clauses.append('dex_similarity IS NOT NULL AND dex_similarity <= ?')
            params.append(float(max_dex_similarity))
        if max_resources_similarity is not None:
            clauses.append('resources_similarity IS NOT NULL AND resources_similarity <= ?')
            params.append(float(max_resources_similarity))

        allowed_orders = {
            'dex_similarity': 'dex_similarity',
            'resources_similarity': 'resources_similarity',
            'name': 'name',
            'classes_changed': 'classes_changed',
            'methods_changed': 'methods_changed',
        }
        col = allowed_orders.get(order_by, 'dex_similarity')
        direction = 'DESC' if descending else 'ASC'
        where = f'WHERE {" AND ".join(clauses)}' if clauses else ''
        sql = (
            f'SELECT * FROM packages {where} '
            f'ORDER BY {col} IS NULL, {col} {direction}, name ASC{_paginate_sql(limit, _offset)}'
        )
        return [dict(row) for row in self.conn.execute(sql, params)]

    # ---- Level 2: Classes ----

    _CLASS_SELECT = (
        'SELECT c.*, p.name AS package_name '
        'FROM classes c JOIN packages p ON c.package_id = p.id'
    )

    def get_class(self, class_name, package=None, include_unchanged=False):
        """Return changed/renamed/added/removed class dict, or None if unchanged.

        If include_unchanged=True and the class is not in the classes table,
        returns a synthetic dict with status='unchanged' and similarity=1.0.
        """
        desc = to_dex_desc(class_name)
        if package is not None:
            row = self.conn.execute(
                f'{self._CLASS_SELECT} WHERE p.name = ? AND c.desc = ? LIMIT 1',
                (package, desc),
            ).fetchone()
        else:
            row = self.conn.execute(
                f'{self._CLASS_SELECT} WHERE c.desc = ? '
                'ORDER BY CASE c.status WHEN "changed" THEN 0 ELSE 1 END, c.id LIMIT 1',
                (desc,),
            ).fetchone()
        if row:
            return self._row_to_class(row)
        if include_unchanged:
            return {
                'id': None, 'package_id': None, 'package': package,
                'desc': desc, 'java_name': dex_desc_to_java(desc),
                'old_desc': None, 'old_java_name': None,
                'container_a': None, 'container_b': None,
                'status': 'unchanged', 'similarity': 1.0,
                'method_sim': 1.0, 'string_sim': None, 'edge_sim': None,
                'is_obfuscated': False, 'is_component': False, 'is_binder_impl': False,
                'methods_total': 0, 'methods_changed': 0,
                'methods_added': 0, 'methods_removed': 0,
            }
        return None

    def get_class_similarity(self, class_name, package=None):
        """Return class similarity in [0.0, 1.0] (1.0 when unchanged/absent)."""
        info = self.get_class(class_name, package=package)
        return info['similarity'] if info is not None else 1.0

    def get_classes_batch(self, class_names, package=None, include_unchanged=False):
        """Batch lookup classes -> {input_name: class_dict_or_None}."""
        names = list(class_names)
        if not names:
            return {}
        desc_map = {n: to_dex_desc(n) for n in names}
        unique_descs = sorted(set(desc_map.values()))
        found = {}
        for chunk in _chunks(unique_descs):
            placeholders = ','.join('?' * len(chunk))
            if package is not None:
                rows = self.conn.execute(
                    f'{self._CLASS_SELECT} WHERE p.name = ? AND c.desc IN ({placeholders}) '
                    'ORDER BY CASE c.status WHEN "changed" THEN 0 ELSE 1 END, c.id',
                    [package] + chunk,
                )
            else:
                rows = self.conn.execute(
                    f'{self._CLASS_SELECT} WHERE c.desc IN ({placeholders}) '
                    'ORDER BY CASE c.status WHEN "changed" THEN 0 ELSE 1 END, c.id',
                    chunk,
                )
            for row in rows:
                d = row['desc']
                if d not in found:
                    found[d] = self._row_to_class(row)
        out = {}
        for n in names:
            d = desc_map[n]
            hit = found.get(d)
            if hit is not None:
                out[n] = hit
            elif include_unchanged:
                out[n] = {
                    'id': None, 'package_id': None, 'package': package,
                    'desc': d, 'java_name': dex_desc_to_java(d),
                    'old_desc': None, 'old_java_name': None,
                    'container_a': None, 'container_b': None,
                    'status': 'unchanged', 'similarity': 1.0,
                    'method_sim': 1.0, 'string_sim': None, 'edge_sim': None,
                    'is_obfuscated': False, 'is_component': False, 'is_binder_impl': False,
                    'methods_total': 0, 'methods_changed': 0,
                    'methods_added': 0, 'methods_removed': 0,
                }
            else:
                out[n] = None
        return out

    def get_class_similarities_batch(self, class_names, package=None):
        """Batch lookup class similarities -> {input_name: float} (1.0 when unchanged/absent)."""
        hits = self.get_classes_batch(class_names, package=package, include_unchanged=False)
        return {n: (info['similarity'] if info is not None else 1.0) for n, info in hits.items()}

    def list_classes(self, package=None, status=None, max_similarity=None,
                     min_similarity=None, only_components=False,
                     only_binder_impls=False, obfuscated=None,
                     desc_prefix=None, order_by='similarity',
                     descending=False, limit=None, _offset=0):
        clauses = []
        params = []
        if package is not None:
            clauses.append('p.name = ?')
            params.append(package)
        if status is not None:
            clauses.append('c.status = ?')
            params.append(status)
        if max_similarity is not None:
            clauses.append('c.similarity <= ?')
            params.append(float(max_similarity))
        if min_similarity is not None:
            clauses.append('c.similarity >= ?')
            params.append(float(min_similarity))
        if only_components:
            clauses.append('c.is_component = 1')
        if only_binder_impls:
            clauses.append('c.is_binder_impl = 1')
        if obfuscated is not None:
            clauses.append('c.is_obfuscated = ?')
            params.append(1 if obfuscated else 0)
        if desc_prefix is not None:
            dex_prefix = desc_prefix if desc_prefix.startswith('L') else 'L' + desc_prefix.replace('.', '/')
            clauses.append('c.desc LIKE ?')
            params.append(dex_prefix + '%')

        allowed_orders = {
            'similarity': 'c.similarity',
            'desc': 'c.desc',
            'methods_changed': 'c.methods_changed',
        }
        col = allowed_orders.get(order_by, 'c.similarity')
        direction = 'DESC' if descending else 'ASC'
        where = f'WHERE {" AND ".join(clauses)}' if clauses else ''
        rows = self.conn.execute(
            f'{self._CLASS_SELECT} {where} '
            f'ORDER BY {col} {direction}, c.desc ASC, c.id ASC{_paginate_sql(limit, _offset)}',
            params,
        )
        return [self._row_to_class(row) for row in rows]

    # ---- Level 3: Methods ----

    _METHOD_SELECT = (
        'SELECT m.*, c.desc AS class_desc, p.name AS package_name '
        'FROM methods m '
        'JOIN classes c ON m.class_id = c.id '
        'JOIN packages p ON c.package_id = p.id'
    )

    def list_methods(self, class_id_or_name=None, package=None, status=None,
                     name=None, max_similarity=None, only_entrypoints=False,
                     order_by='similarity', descending=False, limit=None, _offset=0):
        clauses = []
        params = []
        if class_id_or_name is not None:
            if isinstance(class_id_or_name, int):
                clauses.append('m.class_id = ?')
                params.append(class_id_or_name)
            else:
                clauses.append('c.desc = ?')
                params.append(to_dex_desc(class_id_or_name))
        if package is not None:
            clauses.append('p.name = ?')
            params.append(package)
        if status is not None:
            clauses.append('m.status = ?')
            params.append(status)
        if name is not None:
            clauses.append('m.name = ?')
            params.append(name)
        if max_similarity is not None:
            clauses.append('m.similarity IS NOT NULL AND m.similarity <= ?')
            params.append(float(max_similarity))
        if only_entrypoints:
            clauses.append('m.is_entrypoint = 1')

        allowed_orders = {
            'similarity': 'm.similarity',
            'name': 'm.name',
            'insn_count': 'm.insn_count_b',
        }
        col = allowed_orders.get(order_by, 'm.similarity')
        direction = 'DESC' if descending else 'ASC'
        where = f'WHERE {" AND ".join(clauses)}' if clauses else ''
        rows = self.conn.execute(
            f'{self._METHOD_SELECT} {where} '
            f'ORDER BY {col} IS NULL, {col} {direction}, m.name ASC, m.id ASC'
            f'{_paginate_sql(limit, _offset)}',
            params,
        )
        return [self._row_to_method(row) for row in rows]

    def get_methods_batch(self, class_ids, status=None, only_entrypoints=False,
                          limit_per_class=None):
        """Batch fetch changed/added/removed methods for many class_ids -> {class_id: [method_dict, ...]}."""
        ids = list(dict.fromkeys(int(cid) for cid in class_ids))
        result = {cid: [] for cid in ids}
        if not ids:
            return result
        for chunk in _chunks(ids):
            placeholders = ','.join('?' * len(chunk))
            clauses = [f'm.class_id IN ({placeholders})']
            params = list(chunk)
            if status is not None:
                clauses.append('m.status = ?')
                params.append(status)
            if only_entrypoints:
                clauses.append('m.is_entrypoint = 1')
            rows = self.conn.execute(
                f'{self._METHOD_SELECT} WHERE {" AND ".join(clauses)} '
                'ORDER BY m.class_id, m.similarity IS NULL, m.similarity ASC, m.name ASC',
                params,
            )
            for row in rows:
                bucket = result[row['class_id']]
                if limit_per_class is None or len(bucket) < limit_per_class:
                    bucket.append(self._row_to_method(row))
        return result

    # ---- Level 3b: Fields ----

    _FIELD_SELECT = (
        'SELECT f.*, c.desc AS class_desc, p.name AS package_name '
        'FROM fields f '
        'JOIN classes c ON f.class_id = c.id '
        'JOIN packages p ON c.package_id = p.id'
    )

    def _row_to_field(self, row):
        return {
            'id': row['id'],
            'class_id': row['class_id'],
            'package': row['package_name'],
            'class_desc': row['class_desc'],
            'class_name': dex_desc_to_java(row['class_desc']),
            'name': row['name'],
            'type_desc': row['type_desc'],
            'type_name': dex_desc_to_java(row['type_desc']),
            'access_flags': row['access_flags'],
            'status': row['status'],
            'is_static': bool(row['is_static']),
        }

    def list_fields(self, class_id_or_name=None, package=None, status=None,
                    name=None, only_static=False, limit=None, _offset=0):
        """List changed/added/removed fields (requires dex_diff.db schema v2+)."""
        if not self._has_fields:
            return []
        clauses = []
        params = []
        if class_id_or_name is not None:
            if isinstance(class_id_or_name, int):
                clauses.append('f.class_id = ?')
                params.append(class_id_or_name)
            else:
                clauses.append('c.desc = ?')
                params.append(to_dex_desc(class_id_or_name))
        if package is not None:
            clauses.append('p.name = ?')
            params.append(package)
        if status is not None:
            clauses.append('f.status = ?')
            params.append(status)
        if name is not None:
            clauses.append('f.name = ?')
            params.append(name)
        if only_static:
            clauses.append('f.is_static = 1')
        where = f'WHERE {" AND ".join(clauses)}' if clauses else ''
        rows = self.conn.execute(
            f'{self._FIELD_SELECT} {where} '
            f'ORDER BY p.name, c.desc, f.name, f.id{_paginate_sql(limit, _offset)}',
            params,
        )
        return [self._row_to_field(row) for row in rows]

    def get_fields_batch(self, class_ids, status=None, only_static=False, limit_per_class=None):
        """Batch fetch changed/added/removed fields for many class_ids -> {class_id: [field_dict, ...]}."""
        ids = list(dict.fromkeys(int(cid) for cid in class_ids))
        result = {cid: [] for cid in ids}
        if not ids or not self._has_fields:
            return result
        for chunk in _chunks(ids):
            placeholders = ','.join('?' * len(chunk))
            clauses = [f'f.class_id IN ({placeholders})']
            params = list(chunk)
            if status is not None:
                clauses.append('f.status = ?')
                params.append(status)
            if only_static:
                clauses.append('f.is_static = 1')
            rows = self.conn.execute(
                f'{self._FIELD_SELECT} WHERE {" AND ".join(clauses)} '
                'ORDER BY f.class_id, f.name',
                params,
            )
            for row in rows:
                bucket = result[row['class_id']]
                if limit_per_class is None or len(bucket) < limit_per_class:
                    bucket.append(self._row_to_field(row))
        return result

    # ---- Level 3c: Inline (inner & anonymous) classes ----

    _INLINE_SELECT = (
        'SELECT ic.*, c.desc AS outer_desc, p.name AS package_name '
        'FROM inline_classes ic '
        'JOIN classes c ON ic.class_id = c.id '
        'JOIN packages p ON c.package_id = p.id'
    )

    def _row_to_inline_class(self, row):
        return {
            'id': row['id'],
            'class_id': row['class_id'],
            'package': row['package_name'],
            'outer_desc': row['outer_desc'],
            'outer_name': dex_desc_to_java(row['outer_desc']),
            'name': row['name'],
            'old_name': row['old_name'],
            'desc': row['desc'],
            'java_name': dex_desc_to_java(row['desc']),
            'status': row['status'],
            'similarity': row['similarity'],
            'is_anonymous': bool(row['is_anonymous']),
        }

    def list_inline_classes(self, class_id_or_name=None, package=None, status=None,
                            only_anonymous=False, limit=None, _offset=0):
        """List changed/added/removed inner & anonymous classes folded under outer classes."""
        if not self._has_inlines:
            return []
        clauses = []
        params = []
        if class_id_or_name is not None:
            if isinstance(class_id_or_name, int):
                clauses.append('ic.class_id = ?')
                params.append(class_id_or_name)
            else:
                clauses.append('c.desc = ?')
                params.append(to_dex_desc(class_id_or_name))
        if package is not None:
            clauses.append('p.name = ?')
            params.append(package)
        if status is not None:
            clauses.append('ic.status = ?')
            params.append(status)
        if only_anonymous:
            clauses.append('ic.is_anonymous = 1')
        where = f'WHERE {" AND ".join(clauses)}' if clauses else ''
        rows = self.conn.execute(
            f'{self._INLINE_SELECT} {where} '
            f'ORDER BY p.name, c.desc, ic.name, ic.id{_paginate_sql(limit, _offset)}',
            params,
        )
        return [self._row_to_inline_class(row) for row in rows]

    def get_inline_classes_batch(self, class_ids, status=None, limit_per_class=None):
        """Batch fetch changed/added/removed inline classes for many outer class_ids."""
        ids = list(dict.fromkeys(int(cid) for cid in class_ids))
        result = {cid: [] for cid in ids}
        if not ids or not self._has_inlines:
            return result
        for chunk in _chunks(ids):
            placeholders = ','.join('?' * len(chunk))
            clauses = [f'ic.class_id IN ({placeholders})']
            params = list(chunk)
            if status is not None:
                clauses.append('ic.status = ?')
                params.append(status)
            rows = self.conn.execute(
                f'{self._INLINE_SELECT} WHERE {" AND ".join(clauses)} '
                'ORDER BY ic.class_id, ic.name',
                params,
            )
            for row in rows:
                bucket = result[row['class_id']]
                if limit_per_class is None or len(bucket) < limit_per_class:
                    bucket.append(self._row_to_inline_class(row))
        return result

    def get_class_with_methods(self, class_name, package=None, method_limit=None,
                               field_limit=None, inline_limit=None):
        """Return class dict with embedded 'methods', 'fields', and 'inline_classes' lists."""
        cls = self.get_class(class_name, package=package)
        if cls is None:
            return None
        cls['methods'] = self.list_methods(class_id_or_name=cls['id'], limit=method_limit)
        cls['fields'] = self.list_fields(class_id_or_name=cls['id'], limit=field_limit)
        cls['inline_classes'] = self.list_inline_classes(
            class_id_or_name=cls['id'], limit=inline_limit)
        return cls

    # ---- On-demand plaintext diff (strings & field values from APK/JAR) ----

    def _resolve_analyzer_jar(self, analyzer_jar=None):
        if analyzer_jar is not None:
            p = Path(analyzer_jar).expanduser().resolve()
            if p.is_file():
                return p
            raise FileNotFoundError(f'analyzer JAR not found: {p}')
        repo_root = Path(__file__).resolve().parent.parent
        p = repo_root / 'java_analyzer' / 'build' / 'libs' / 'analyzer-1.0.0-all.jar'
        if p.is_file():
            return p
        raise FileNotFoundError(f'analyzer JAR not found: {p} (build java_analyzer first)')

    def inspect_classes_plaintext(self, class_names, package=None,
                                  baseline_dir=None, candidate_dir=None,
                                  analyzer_jar=None):
        """Extract plaintext strings_added/removed and fields added/removed/changed
        values directly from baseline & candidate APK/JARs for a batch of classes.

        Returns {input_name: inspect_dict_or_None}.
        """
        names = list(class_names)
        if not names:
            return {}
        meta_map = self.meta()
        base_root = Path(baseline_dir) if baseline_dir else Path(meta_map.get('baseline_dir', ''))
        cand_root = Path(candidate_dir) if candidate_dir else Path(meta_map.get('candidate_dir', ''))
        hits = self.get_classes_batch(names, package=package, include_unchanged=False)

        req_names = []
        payload = []
        for n in names:
            cls = hits.get(n)
            if cls is None:
                continue
            desc_b = cls['desc'] if cls['status'] != 'removed' else None
            desc_a = (
                cls['old_desc'] or cls['desc']
                if cls['status'] != 'added' else None
            )
            ca = str(base_root / cls['container_a']) if cls.get('container_a') else None
            cb = str(cand_root / cls['container_b']) if cls.get('container_b') else None
            req_names.append(n)
            payload.append({
                'container_a': ca,
                'desc_a': desc_a,
                'container_b': cb,
                'desc_b': desc_b,
            })

        out = {n: None for n in names}
        if not payload:
            return out

        jar = self._resolve_analyzer_jar(analyzer_jar)
        proc = subprocess.run(
            ['java', '-cp', str(jar),
             'net.wrlu.android.ase.dexexport.DexClassInspectMain', '--batch'],
            input=json.dumps(payload),
            text=True,
            capture_output=True,
            check=False,
        )
        if proc.returncode != 0:
            raise RuntimeError(
                f'DexClassInspectMain failed (rc={proc.returncode}): {proc.stderr.strip()}'
            )
        parsed = json.loads(proc.stdout)
        for n, item in zip(req_names, parsed):
            if isinstance(item, dict):
                item['java_name'] = dex_desc_to_java(item.get('desc') or '')
                if item.get('old_desc'):
                    item['old_java_name'] = dex_desc_to_java(item['old_desc'])
            out[n] = item
        return out

    def inspect_class_plaintext(self, class_name, package=None,
                                baseline_dir=None, candidate_dir=None,
                                analyzer_jar=None):
        """Extract plaintext strings_added/removed and field value changes for one class."""
        res = self.inspect_classes_plaintext(
            [class_name], package=package,
            baseline_dir=baseline_dir, candidate_dir=candidate_dir,
            analyzer_jar=analyzer_jar,
        )
        return res.get(class_name)


class ResourceDiffDB(_BaseReadOnlyDB):
    """High-level read-only query interface over <candidate>/resource_diff.db."""

    def __init__(self, path_or_workspace):
        super().__init__(_resolve_db_path(path_or_workspace, 'resource_diff.db'))

    def get_package(self, name):
        row = self.conn.execute(
            'SELECT * FROM packages WHERE name = ?', (name,)
        ).fetchone()
        return dict(row) if row else None

    def list_packages(self, status=None, max_similarity=None,
                      order_by='resources_similarity', descending=False,
                      limit=None, _offset=0):
        clauses = []
        params = []
        if status is not None:
            clauses.append('status = ?')
            params.append(status)
        if max_similarity is not None:
            clauses.append('resources_similarity IS NOT NULL AND resources_similarity <= ?')
            params.append(float(max_similarity))
        allowed = {
            'resources_similarity': 'resources_similarity',
            'arsc_similarity': 'arsc_similarity',
            'files_similarity': 'files_similarity',
            'name': 'name',
            'files_changed': 'files_changed',
        }
        col = allowed.get(order_by, 'resources_similarity')
        direction = 'DESC' if descending else 'ASC'
        where = f'WHERE {" AND ".join(clauses)}' if clauses else ''
        sql = (
            f'SELECT * FROM packages {where} '
            f'ORDER BY {col} IS NULL, {col} {direction}, name ASC{_paginate_sql(limit, _offset)}'
        )
        return [dict(row) for row in self.conn.execute(sql, params)]

    def list_files(self, package=None, status=None, kind=None, path_prefix=None,
                   max_similarity=None, order_by='similarity',
                   descending=False, limit=None, _offset=0):
        clauses = []
        params = []
        if package is not None:
            clauses.append('p.name = ?')
            params.append(package)
        if status is not None:
            clauses.append('f.status = ?')
            params.append(status)
        if kind is not None:
            clauses.append('f.kind = ?')
            params.append(kind)
        if path_prefix is not None:
            clauses.append('f.path LIKE ?')
            params.append(path_prefix + '%')
        if max_similarity is not None:
            clauses.append('f.similarity IS NOT NULL AND f.similarity <= ?')
            params.append(float(max_similarity))
        allowed = {
            'similarity': 'f.similarity',
            'path': 'f.path',
            'size_b': 'f.size_b',
        }
        col = allowed.get(order_by, 'f.similarity')
        direction = 'DESC' if descending else 'ASC'
        where = f'WHERE {" AND ".join(clauses)}' if clauses else ''
        sql = (
            'SELECT f.*, p.name AS package '
            'FROM resource_files f JOIN packages p ON f.package_id = p.id '
            f'{where} ORDER BY {col} IS NULL, {col} {direction}, f.path ASC, f.id ASC'
            f'{_paginate_sql(limit, _offset)}'
        )
        return [dict(row) for row in self.conn.execute(sql, params)]
