#!/usr/bin/env python3
"""Per-package & per-file APK resource diff database builder (<candidate>/resource_diff.db).

Uses changed-only pruning (same convention as dex_diff.db):
  - packages:       all APK packages (unchanged/changed/added/removed) with
                    resources_similarity, arsc_similarity, files_similarity & counts
  - resource_files: only changed / added / removed / renamed resource files
                    (XML files carry AXML/text semantic similarity; files absent from
                     this table are unchanged with similarity = 1.0)
"""

import os
import sqlite3
from datetime import datetime
from pathlib import Path

SCHEMA_VERSION = 1
_INSERT_BATCH = 4000


def _create_schema(conn):
    conn.executescript("""
        CREATE TABLE meta (
            key   TEXT PRIMARY KEY,
            value TEXT NOT NULL
        );

        CREATE TABLE packages (
            id                    INTEGER PRIMARY KEY,
            name                  TEXT NOT NULL UNIQUE,
            status                TEXT NOT NULL,
            resources_similarity  REAL,
            arsc_similarity       REAL,
            files_similarity      REAL,
            files_total           INTEGER NOT NULL,
            files_unchanged       INTEGER NOT NULL,
            files_changed         INTEGER NOT NULL,
            files_renamed         INTEGER NOT NULL,
            files_added           INTEGER NOT NULL,
            files_removed         INTEGER NOT NULL
        );

        CREATE TABLE resource_files (
            id          INTEGER PRIMARY KEY,
            package_id  INTEGER NOT NULL REFERENCES packages(id),
            path        TEXT NOT NULL,
            old_path    TEXT,
            kind        TEXT NOT NULL,
            status      TEXT NOT NULL,
            similarity  REAL,
            size_a      INTEGER,
            size_b      INTEGER
        );
    """)


def _create_indexes(conn):
    conn.executescript("""
        CREATE INDEX idx_rpkg_status ON packages(status);
        CREATE INDEX idx_rpkg_sim ON packages(resources_similarity);
        CREATE INDEX idx_rfiles_pkg_status ON resource_files(package_id, status);
        CREATE INDEX idx_rfiles_path ON resource_files(path);
        CREATE INDEX idx_rfiles_kind ON resource_files(kind);
    """)


def write_resource_diff_db(baseline, candidate, output_db, pkg_diffs):
    """Atomically write <candidate>/resource_diff.db from precomputed per-package resource diffs.

    Args:
        baseline: Path to baseline dump directory
        candidate: Path to candidate dump directory
        output_db: Path to output resource_diff.db
        pkg_diffs: dict[pkg_name -> {
            'status': str,
            'similarity': float_or_None,
            'arsc_similarity': float_or_None,
            'files_similarity': float_or_None,
            'files_total': int,
            'files_unchanged': int,
            'files': [(path, old_path, kind, status, similarity, size_a, size_b), ...],
        }]
    """
    output_db = Path(output_db)
    tmp_db = output_db.with_name(output_db.name + '.tmp')
    if tmp_db.exists():
        tmp_db.unlink()
    output_db.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(tmp_db))
    try:
        conn.execute('PRAGMA synchronous = OFF')
        conn.execute('PRAGMA journal_mode = OFF')
        conn.execute('PRAGMA temp_store = MEMORY')
        conn.execute('PRAGMA cache_size = -32768')
        _create_schema(conn)

        pkg_rows = []
        file_rows = []
        next_pkg_id = 1
        next_file_id = 1
        changed_pkgs = 0
        total_files_written = 0

        for pkg in sorted(pkg_diffs):
            info = pkg_diffs[pkg]
            pid = next_pkg_id
            next_pkg_id += 1
            recs = info.get('files') or ()
            n_chg = sum(1 for r in recs if r[3] == 'changed')
            n_ren = sum(1 for r in recs if r[3] == 'renamed')
            n_add = sum(1 for r in recs if r[3] == 'added')
            n_rem = sum(1 for r in recs if r[3] == 'removed')
            status = info.get('status') or 'unchanged'
            if status == 'unchanged' and (n_chg or n_ren or n_add or n_rem
                                          or (info.get('similarity') is not None
                                              and info['similarity'] < 1.0)):
                status = 'changed'
            if status != 'unchanged':
                changed_pkgs += 1

            pkg_rows.append((
                pid, pkg, status,
                info.get('similarity'),
                info.get('arsc_similarity'),
                info.get('files_similarity'),
                int(info.get('files_total') or 0),
                int(info.get('files_unchanged') or 0),
                n_chg, n_ren, n_add, n_rem,
            ))

            for path, old_path, kind, fstatus, fsim, size_a, size_b in recs:
                file_rows.append((
                    next_file_id, pid, path, old_path, kind, fstatus, fsim, size_a, size_b,
                ))
                next_file_id += 1
                total_files_written += 1
                if len(file_rows) >= _INSERT_BATCH:
                    conn.executemany(
                        'INSERT INTO resource_files('
                        'id, package_id, path, old_path, kind, status, similarity, size_a, size_b) '
                        'VALUES(?,?,?,?,?,?,?,?,?)',
                        file_rows,
                    )
                    file_rows.clear()

        if file_rows:
            conn.executemany(
                'INSERT INTO resource_files('
                'id, package_id, path, old_path, kind, status, similarity, size_a, size_b) '
                'VALUES(?,?,?,?,?,?,?,?,?)',
                file_rows,
            )
            file_rows.clear()

        conn.executemany(
            'INSERT INTO packages('
            'id, name, status, resources_similarity, arsc_similarity, files_similarity, '
            'files_total, files_unchanged, files_changed, files_renamed, '
            'files_added, files_removed) '
            'VALUES(?,?,?,?,?,?,?,?,?,?,?,?)',
            pkg_rows,
        )

        meta_rows = [
            ('schema_version', str(SCHEMA_VERSION)),
            ('storage_mode', 'changed_only'),
            ('generated_at', datetime.now().astimezone().isoformat(timespec='seconds')),
            ('baseline_dir', str(baseline)),
            ('candidate_dir', str(candidate)),
            ('package_count', str(len(pkg_rows))),
            ('changed_package_count', str(changed_pkgs)),
            ('resource_file_row_count', str(total_files_written)),
        ]
        conn.executemany('INSERT INTO meta(key, value) VALUES(?,?)', meta_rows)
        _create_indexes(conn)
        conn.commit()
        conn.close()
        conn = None
        os.replace(tmp_db, output_db)
        return {
            'packages': len(pkg_rows),
            'changed_packages': changed_pkgs,
            'resource_files_written': total_files_written,
        }
    finally:
        if conn is not None:
            try:
                conn.close()
            except sqlite3.Error:
                pass
        if tmp_db.exists():
            try:
                tmp_db.unlink()
            except OSError:
                pass
