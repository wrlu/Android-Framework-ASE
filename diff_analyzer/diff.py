#!/usr/bin/env python3
"""
ASE image diff — compare two ASE dump directories.

Sections:
  components  packages, APK sha256, version/signature, components, permissions
  services    Binder service registry, accessibility, AIDL interfaces
  apex        APEX modules (extracted directories)

The baseline (A) is the reference, the candidate (B) is the new image. Every
"added" entry exists in B only, every "removed" entry exists in A only.

Default output is <candidate>/diff.json. Only JSON is produced.

Usage:
    python3 diff_analyzer/diff.py <baseline> <candidate>
    python3 diff_analyzer/diff.py <baseline> <candidate> -o report.json
    python3 diff_analyzer/diff.py <baseline> <candidate> --ignore-missing
"""

import argparse
import csv
import hashlib
import json
import os
import re
import sqlite3
import sys
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime
from pathlib import Path

_REPO_ROOT = str(Path(__file__).resolve().parent.parent)
if _REPO_ROOT not in sys.path:
    sys.path.insert(0, _REPO_ROOT)
from common.progress import show_progress

try:
    from . import dex_diff_db, resource_diff_db, resource_similarity, system_config_diff
except ImportError:
    _SELF_DIR = str(Path(__file__).resolve().parent)
    if _SELF_DIR not in sys.path:
        sys.path.insert(0, _SELF_DIR)
    import dex_diff_db
    import resource_diff_db
    import resource_similarity
    import system_config_diff

SKIP_NAMES = {'.DS_Store'}

COMPONENT_TYPES = ('activity', 'service', 'provider', 'receiver')
AIDL_FILES = (
    ('java', 'service_aidl.txt'),
    ('native', 'native_aidl.txt'),
)
AIDL_FALLBACK_FILES = (
    ('java', 'accessible_service_aidl.txt'),
    ('native', 'accessible_native_aidl.txt'),
)

ARTIFACTS = {
    'comp': ('package_index.csv', 'all_comp.json', 'accessible_comp.json'),
    'service': ('service_list.txt', 'accessible_services.txt',
                'service_aidl.txt', 'native_aidl.txt'),
    'apex': ('apex', 'apex_index.csv'),
}

SECTIONS = ('comp', 'service', 'apex')


# --------------------------------------------------------------------------- #
# Generic helpers
# --------------------------------------------------------------------------- #

def sha256_file(path):
    digest = hashlib.sha256()
    with open(path, 'rb') as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b''):
            digest.update(chunk)
    return digest.hexdigest()


def load_json(path):
    if not path.is_file():
        return None
    try:
        with path.open(encoding='utf-8', errors='replace') as handle:
            return json.load(handle)
    except (OSError, json.JSONDecodeError):
        return None


def load_csv(path):
    if not path.is_file():
        return []
    try:
        with path.open(newline='', encoding='utf-8', errors='replace') as handle:
            return list(csv.DictReader(handle))
    except OSError:
        return []


def read_lines(path):
    if not path.is_file():
        return []
    try:
        return path.read_text(encoding='utf-8', errors='replace').splitlines()
    except OSError:
        return []


def load_apex_index(dump):
    modules = set()
    for row in load_csv(dump / 'apex_index.csv'):
        name = (row.get('apex_name') or '').strip()
        if name:
            modules.add(name)
    return modules


def apex_missing_modules(dump):
    """Modules listed in apex_index.csv but absent from apex/ (partial pull)."""
    modules = load_apex_index(dump)
    if not modules:
        return set()
    apex_dir = dump / 'apex'
    present = set()
    if apex_dir.is_dir():
        for entry in apex_dir.iterdir():
            if entry.name in SKIP_NAMES:
                continue
            present.add(entry.name)
            present.add(entry.name.split('@')[0])
    return modules - present


def artifact_issue(dump, section, name):
    """Return a human-readable problem for one required artifact, or None."""
    path = dump / name
    if section == 'apex' and name == 'apex':
        if not path.is_dir():
            return 'directory missing'
        if not any(entry.name not in SKIP_NAMES for entry in path.iterdir()):
            return 'directory is empty'
        missing = apex_missing_modules(dump)
        if missing:
            return (f'{len(missing)} module(s) from apex_index.csv have no '
                    f'apex/ directory')
        return None
    if not path.is_file():
        return 'file missing'
    try:
        if path.stat().st_size == 0:
            return 'file is empty'
    except OSError:
        return 'file unreadable'
    if name == 'accessible_services.txt':
        _services, available = parse_accessible_services(read_lines(path))
        if not available:
            return 'not an ASE accessibility probe result'
    return None


def section_missing(dump, section):
    issues = []
    for name in ARTIFACTS[section]:
        issue = artifact_issue(dump, section, name)
        if issue:
            issues.append({'artifact': name, 'reason': issue})
    return issues


# --------------------------------------------------------------------------- #
# Components section
# --------------------------------------------------------------------------- #

def collect_apks(dump):
    """package -> {relative apk name: path}."""
    packages_dir = dump / 'packages'
    result = {}
    if not packages_dir.is_dir():
        return result
    for package_dir in sorted(packages_dir.iterdir()):
        if not package_dir.is_dir() or package_dir.name in SKIP_NAMES:
            continue
        files = {}
        for path in sorted(package_dir.rglob('*.apk')):
            if path.is_file():
                files[str(path.relative_to(package_dir))] = path
        if files:
            result[package_dir.name] = files
    return result


def hash_apks(apks, workers, progress_cb=None, label='Hashing APKs'):
    """package -> {relative name: sha256}."""
    tasks = []
    for package, files in apks.items():
        for name, path in files.items():
            tasks.append((package, name, path))

    result = {package: {} for package in apks}
    if not tasks:
        return result

    total = len(tasks)
    done = 0
    with ThreadPoolExecutor(max_workers=max(1, workers)) as executor:
        futures = {executor.submit(sha256_file, path): (package, name)
                   for package, name, path in tasks}
        for future in as_completed(futures):
            package, name = futures[future]
            try:
                result[package][name] = future.result()
            except OSError:
                result[package][name] = None
            done += 1
            if progress_cb is not None:
                progress_cb(done, total, f'{label}: {package}')
    return result


def load_package_index(dump):
    """Set of package names from package_index.csv."""
    result = set()
    for row in load_csv(dump / 'package_index.csv'):
        name = (row.get('package_name') or '').strip()
        if name:
            result.add(name)
    return result


def load_package_uids(dump):
    """package -> uid from package_index.csv."""
    result = {}
    for row in load_csv(dump / 'package_index.csv'):
        name = (row.get('package_name') or '').strip()
        if name:
            result[name] = (row.get('uid') or '').strip()
    return result


def meaningful_uid_change(uid_a, uid_b):
    """Report a uid change only when it crosses the system/app boundary."""
    if uid_a == uid_b:
        return False
    try:
        value_a = int(uid_a)
        value_b = int(uid_b)
    except (TypeError, ValueError):
        return True
    return not (value_a >= 10000 and value_b >= 10000)


def load_component_data(dump):
    """package -> {components: [...], defined: [...], filenames: [...]}."""
    result = {}
    data = load_json(dump / 'all_comp.json')
    if not isinstance(data, list):
        return result
    for entry in data:
        if not isinstance(entry, dict):
            continue
        package = entry.get('package')
        if not package:
            continue
        bucket = result.setdefault(
            package, {'components': [], 'defined': [], 'filenames': [],
                      'uses': [], 'protected': []})
        bucket['components'].extend(
            item for item in entry.get('components') or [] if isinstance(item, dict))
        bucket['defined'].extend(
            item for item in entry.get('defined_permissions') or [] if isinstance(item, dict))
        bucket['uses'].extend(
            item for item in entry.get('uses_permissions') or [] if isinstance(item, str))
        bucket['protected'].extend(
            item for item in entry.get('protected_broadcasts') or [] if isinstance(item, str))
        filename = entry.get('filename')
        if filename:
            bucket['filenames'].append(filename)
    return result


def load_accessible_components(dump):
    """(component_type, name) -> issue type ('undefined'/'unprivileged')."""
    result = {}
    data = load_json(dump / 'accessible_comp.json')
    if not isinstance(data, dict):
        return result
    for component_type in COMPONENT_TYPES:
        for entry in data.get(component_type) or []:
            if isinstance(entry, dict) and entry.get('name'):
                name = entry['name']
                package = name.split('/', 1)[0]
                result[(component_type, canonical_component_name(package, name))] = \
                    entry.get('type')
    return result


def load_permission_definitions(dump):
    """Parse permissions/permissions.txt (`pm list permissions -f` style)."""
    path = dump / 'permissions' / 'permissions.txt'
    if not path.is_file():
        return None
    entries = {}
    current = None
    for line in read_lines(path):
        match = re.match(r'^\+\s+permission:(\S+)\s*$', line)
        if match:
            current = {'name': match.group(1), 'package': None, 'protectionLevel': None}
            entries[current['name']] = current
            continue
        if current is None:
            continue
        match = re.match(r'^\s+package:(.*)$', line)
        if match:
            value = match.group(1).strip()
            current['package'] = value if value and value != 'null' else None
            continue
        match = re.match(r'^\s+protectionLevel:(.*)$', line)
        if match:
            value = match.group(1).strip()
            current['protectionLevel'] = value if value and value != 'null' else None
    return entries


def diff_permission_definitions(dump_a, dump_b):
    defs_a = load_permission_definitions(dump_a)
    defs_b = load_permission_definitions(dump_b)
    reasons = []
    if defs_a is None:
        reasons.append({'side': 'baseline', 'artifact': 'permissions/permissions.txt',
                        'reason': 'file missing'})
    if defs_b is None:
        reasons.append({'side': 'candidate', 'artifact': 'permissions/permissions.txt',
                        'reason': 'file missing'})

    result = {
        'available': not reasons,
        'reasons': reasons,
        'definitions': {'added': [], 'removed': [], 'changed': []},
    }
    if reasons:
        return result

    added, removed, changed = [], [], []
    for name in sorted(set(defs_a) | set(defs_b)):
        item_a = defs_a.get(name)
        item_b = defs_b.get(name)
        if item_b and not item_a:
            added.append(name)
        elif item_a and not item_b:
            removed.append(name)
        elif (item_a['protectionLevel'] != item_b['protectionLevel']
              or item_a['package'] != item_b['package']):
            entry = {'name': name}
            if item_a['package'] != item_b['package']:
                entry['package'] = {'value': item_b['package'], 'old': item_a['package']}
            if item_a['protectionLevel'] != item_b['protectionLevel']:
                entry['protectionLevel'] = {
                    'value': item_b['protectionLevel'],
                    'old': item_a['protectionLevel'],
                }
            changed.append(entry)

    result['definitions'] = {'added': added, 'removed': removed, 'changed': changed}
    return result


def diff_apk_files(files_a, hashes_a, files_b, hashes_b):
    entries = []
    for name in sorted(set(files_a) | set(files_b)):
        sha_a = hashes_a.get(name)
        sha_b = hashes_b.get(name)
        entries.append({
            'name': name,
            'sha256_a': sha_a,
            'sha256_b': sha_b,
            'changed': sha_a != sha_b,
        })
    return entries


def canonical_filter(intent_filter):
    """Normalize one intent-filter for stable set comparison."""
    actions = tuple(sorted(set(intent_filter.get('actions') or [])))
    categories = tuple(sorted(set(intent_filter.get('categories') or [])))
    data = set()
    for item in intent_filter.get('data') or []:
        if isinstance(item, dict):
            data.add(tuple(sorted((key, str(value)) for key, value in item.items()
                                  if value not in (None, ''))))
    return actions, categories, tuple(sorted(data))


def filter_to_dict(canonical):
    actions, categories, data = canonical
    return {
        'actions': list(actions),
        'categories': list(categories),
        'data': [dict(item) for item in data],
    }


def component_actions(component):
    actions = set(component.get('actions') or [])
    for intent_filter in component.get('intentFilters') or []:
        actions.update(intent_filter.get('actions') or [])
    return actions


def component_categories(component):
    categories = set()
    for intent_filter in component.get('intentFilters') or []:
        categories.update(intent_filter.get('categories') or [])
    return categories


def component_data(component):
    data = set()
    for intent_filter in component.get('intentFilters') or []:
        _actions, _categories, entries = canonical_filter(intent_filter)
        data.update(entries)
    return data


def canonical_component_name(package, name):
    """Resolve AndroidManifest relative class names to a fully qualified name.

    ``.Foo`` and ``Foo`` are equivalent to ``<package>.Foo``; builds sometimes
    rewrite manifests between the two forms without changing the component.
    """
    if not name or '/' not in name:
        return name
    pkg, _, class_name = name.partition('/')
    if not class_name:
        return name
    if class_name.startswith('.'):
        class_name = pkg + class_name
    elif '.' not in class_name:
        class_name = pkg + '.' + class_name
    return f'{pkg}/{class_name}'


def canonical_path_permissions(component):
    entries = set()
    for item in component.get('path_permission') or []:
        if isinstance(item, dict):
            entries.add(tuple(sorted((key, str(value)) for key, value in item.items()
                                     if value not in (None, ''))))
    return entries


def diff_components(dump_a, dump_b, workers, progress_cb=None):
    reasons = []
    for side, dump in (('baseline', dump_a), ('candidate', dump_b)):
        for issue in section_missing(dump, 'comp'):
            reasons.append({'side': side, **issue})
    if reasons:
        return {
            'availability': {'available': False, 'reasons': reasons},
            'summary': None,
            'packages': {'added': [], 'removed': [], 'changed': []},
            'uid_changed': [],
            'components': {
                'added': [], 'removed': [], 'export_changed': [],
                'permission_changed': [], 'provider_permission_changed': [],
                'accessibility_changed': [], 'intent_filter_changed': [],
                'path_permission_changed': [],
            },
            'permissions': {
                'defined_added': [], 'defined_removed': [], 'defined_changed': [],
            },
            'uses_permissions': {'added': [], 'removed': []},
            'protected_broadcasts': {'added': [], 'removed': []},
        }

    apks_a = collect_apks(dump_a)
    apks_b = collect_apks(dump_b)
    hashes_a = hash_apks(apks_a, workers, progress_cb=progress_cb, label='Hashing baseline APKs')
    hashes_b = hash_apks(apks_b, workers, progress_cb=progress_cb, label='Hashing candidate APKs')

    index_a = load_package_index(dump_a)
    index_b = load_package_index(dump_b)
    uids_a = load_package_uids(dump_a)
    uids_b = load_package_uids(dump_b)
    comp_a = load_component_data(dump_a)
    comp_b = load_component_data(dump_b)
    acc_a = load_accessible_components(dump_a)
    acc_b = load_accessible_components(dump_b)

    packages = sorted(set(apks_a) | set(apks_b) | set(index_a) | set(index_b)
                      | set(comp_a) | set(comp_b))
    added, removed, changed = [], [], []
    uid_changed = []
    for package in packages:
        in_a = package in apks_a or package in index_a or package in comp_a
        in_b = package in apks_b or package in index_b or package in comp_b
        if in_b and not in_a:
            added.append({
                'package': package,
                'apk': diff_apk_files({}, {}, apks_b.get(package, {}), hashes_b.get(package, {})),
            })
            continue
        if in_a and not in_b:
            removed.append({
                'package': package,
                'apk': diff_apk_files(apks_a.get(package, {}), hashes_a.get(package, {}), {}, {}),
            })
            continue

        entry = {'package': package}
        dirty = False

        uid_a = uids_a.get(package)
        uid_b = uids_b.get(package)
        if meaningful_uid_change(uid_a, uid_b):
            uid_changed.append({'package': package, 'value': uid_b, 'old': uid_a})

        apk_files = diff_apk_files(apks_a.get(package, {}), hashes_a.get(package, {}),
                                   apks_b.get(package, {}), hashes_b.get(package, {}))
        apk_changed = any(item['changed'] for item in apk_files)
        if apk_changed:
            # Kept only for the runtime skip decision; stripped before output.
            entry['apk'] = {'files': apk_files, 'changed': True}
            dirty = True

        if dirty:
            changed.append(entry)

    uid_changed.sort(key=lambda item: item['package'])

    # component level
    components_added, components_removed = [], []
    export_changed, permission_changed, provider_permission_changed = [], [], []
    grant_uri_permissions_changed = []
    browsable_changed = []
    path_permission_changed = []
    accessibility_changed = []

    def is_component_browsable(component):
        return (
            component.get('exported') is True
            and component.get('enabled') is not False
            and 'android.intent.category.BROWSABLE' in component_categories(component)
        )

    def component_map(data):
        mapping = {}
        for package, bucket in data.items():
            for component in bucket['components']:
                name = canonical_component_name(package, component.get('name'))
                key = (package, component.get('type'), name)
                if key[1] and key[2]:
                    mapping[key] = component
        return mapping

    map_a = component_map(comp_a)
    map_b = component_map(comp_b)

    # android:enabled="false" components stay in all_comp but are not reachable;
    # drop them from the accessible sets even if an older cache still lists them.
    def disabled_component_keys(mapping):
        return {(key[1], key[2]) for key, component in mapping.items()
                if component.get('enabled') is False}

    disabled_a = disabled_component_keys(map_a)
    disabled_b = disabled_component_keys(map_b)
    acc_a = {key: value for key, value in acc_a.items() if key not in disabled_a}
    acc_b = {key: value for key, value in acc_b.items() if key not in disabled_b}

    for key in sorted(set(map_a) | set(map_b)):
        package, component_type, name = key
        item_a = map_a.get(key)
        item_b = map_b.get(key)
        if item_b and not item_a:
            components_added.append({
                'package': package, 'type': component_type, 'name': name,
                'exported': item_b.get('exported'),
                'permission': item_b.get('permission'),
                'browsable': is_component_browsable(item_b),
            })
            continue
        if item_a and not item_b:
            components_removed.append({
                'package': package, 'type': component_type, 'name': name,
                'exported': item_a.get('exported'),
                'permission': item_a.get('permission'),
                'browsable': is_component_browsable(item_a),
            })
            continue

        exported_a = item_a.get('exported')
        exported_b = item_b.get('exported')
        if exported_a is not None and exported_b is not None and exported_a != exported_b:
            export_changed.append({
                'package': package, 'type': component_type, 'name': name,
                'from': exported_a, 'to': exported_b,
            })

        permission_a = item_a.get('permission')
        permission_b = item_b.get('permission')
        if permission_a != permission_b:
            permission_changed.append({
                'package': package, 'type': component_type, 'name': name,
                'from': permission_a, 'to': permission_b,
            })

        if component_type == 'provider':
            read_a, read_b = item_a.get('readPermission'), item_b.get('readPermission')
            write_a, write_b = item_a.get('writePermission'), item_b.get('writePermission')
            if read_a != read_b or write_a != write_b:
                provider_permission_changed.append({
                    'package': package, 'name': name,
                    'read': {'from': read_a, 'to': read_b},
                    'write': {'from': write_a, 'to': write_b},
                })
            grant_a = item_a.get('grantUriPermissions')
            grant_b = item_b.get('grantUriPermissions')
            if grant_a is not None and grant_b is not None and grant_a != grant_b:
                grant_uri_permissions_changed.append({
                    'package': package, 'name': name,
                    'from': grant_a, 'to': grant_b,
                })

        browsable_a = is_component_browsable(item_a)
        browsable_b = is_component_browsable(item_b)
        if browsable_a != browsable_b:
            browsable_changed.append({
                'package': package, 'type': component_type, 'name': name,
                'from': browsable_a, 'to': browsable_b,
            })

        path_a = canonical_path_permissions(item_a)
        path_b = canonical_path_permissions(item_b)
        if path_a != path_b:
            path_permission_changed.append({
                'package': package, 'name': name,
                'added': [dict(item) for item in sorted(path_b - path_a)],
                'removed': [dict(item) for item in sorted(path_a - path_b)],
            })

    for key in sorted(set(acc_a) | set(acc_b)):
        component_type, name = key
        issue_a = acc_a.get(key)
        issue_b = acc_b.get(key)
        if issue_a != issue_b:
            accessibility_changed.append({
                'type': component_type, 'name': name,
                'from': issue_a, 'to': issue_b,
            })

    # intent-filter / action changes on components present on both sides
    intent_filter_changed = []
    for key in sorted(set(map_a) & set(map_b)):
        package, component_type, name = key
        item_a = map_a[key]
        item_b = map_b[key]
        filters_a = {canonical_filter(item) for item in item_a.get('intentFilters') or []}
        filters_b = {canonical_filter(item) for item in item_b.get('intentFilters') or []}
        actions_a = component_actions(item_a)
        actions_b = component_actions(item_b)
        categories_a = component_categories(item_a)
        categories_b = component_categories(item_b)
        data_a = component_data(item_a)
        data_b = component_data(item_b)

        entry = {'package': package, 'type': component_type, 'name': name}
        removed_filters = filters_a - filters_b
        added_filters = filters_b - filters_a
        if removed_filters:
            entry['filters_removed'] = [filter_to_dict(item) for item in sorted(removed_filters)]
        if added_filters:
            entry['filters_added'] = [filter_to_dict(item) for item in sorted(added_filters)]
        if actions_b - actions_a:
            entry['actions_added'] = sorted(actions_b - actions_a)
        if actions_a - actions_b:
            entry['actions_removed'] = sorted(actions_a - actions_b)
        if categories_b - categories_a:
            entry['categories_added'] = sorted(categories_b - categories_a)
        if categories_a - categories_b:
            entry['categories_removed'] = sorted(categories_a - categories_b)
        if data_b - data_a:
            entry['data_added'] = [dict(item) for item in sorted(data_b - data_a)]
        if data_a - data_b:
            entry['data_removed'] = [dict(item) for item in sorted(data_a - data_b)]
        if len(entry) > 3:
            intent_filter_changed.append(entry)

    # uses-permissions / protected-broadcasts on packages present on both sides
    uses_added, uses_removed = [], []
    protected_added, protected_removed = [], []
    for package in sorted(set(comp_a) & set(comp_b)):
        uses_a = set(comp_a[package].get('uses') or [])
        uses_b = set(comp_b[package].get('uses') or [])
        uses_added.extend({'package': package, 'permission': value}
                          for value in sorted(uses_b - uses_a))
        uses_removed.extend({'package': package, 'permission': value}
                            for value in sorted(uses_a - uses_b))

        protected_a = set(comp_a[package].get('protected') or [])
        protected_b = set(comp_b[package].get('protected') or [])
        protected_added.extend({'package': package, 'action': value}
                               for value in sorted(protected_b - protected_a))
        protected_removed.extend({'package': package, 'action': value}
                                 for value in sorted(protected_a - protected_b))

    # permission definitions
    defined_added, defined_removed, defined_changed = [], [], []

    def defined_map(data):
        mapping = {}
        for package, bucket in data.items():
            for item in bucket['defined']:
                name = item.get('name')
                if name:
                    mapping[(package, name)] = item.get('protectionLevel')
        return mapping

    defs_a = defined_map(comp_a)
    defs_b = defined_map(comp_b)
    for key in sorted(set(defs_a) | set(defs_b)):
        package, name = key
        level_a = defs_a.get(key)
        level_b = defs_b.get(key)
        if level_b is not None and level_a is None:
            defined_added.append({'package': package, 'name': name, 'protectionLevel': level_b})
        elif level_a is not None and level_b is None:
            defined_removed.append({'package': package, 'name': name, 'protectionLevel': level_a})
        elif level_a != level_b:
            defined_changed.append({
                'package': package, 'name': name,
                'from': level_a, 'to': level_b,
            })

    newly_exported = sum(1 for item in export_changed if item['to'] is True)
    newly_hidden = sum(1 for item in export_changed if item['to'] is False)
    newly_accessible = sum(1 for item in accessibility_changed if item['from'] is None)
    no_longer_accessible = sum(1 for item in accessibility_changed if item['to'] is None)

    return {
        'availability': {'available': True, 'reasons': []},
        'summary': {
            'packages': {
                'baseline': len(set(apks_a) | set(index_a) | set(comp_a)),
                'candidate': len(set(apks_b) | set(index_b) | set(comp_b)),
                'added': len(added), 'removed': len(removed), 'changed': len(changed),
            },
            'components': {
                'baseline': len(map_a), 'candidate': len(map_b),
                'added': len(components_added), 'removed': len(components_removed),
                'newly_exported': newly_exported, 'newly_hidden': newly_hidden,
                'permission_changed': len(permission_changed),
                'provider_permission_changed': len(provider_permission_changed),
                'newly_accessible': newly_accessible,
                'no_longer_accessible': no_longer_accessible,
                'intent_filter_changed': len(intent_filter_changed),
                'path_permission_changed': len(path_permission_changed),
                'uses_permissions_added': len(uses_added),
                'uses_permissions_removed': len(uses_removed),
                'protected_broadcasts_added': len(protected_added),
                'protected_broadcasts_removed': len(protected_removed),
            },
        },
        'packages': {'added': added, 'removed': removed, 'changed': changed},
        'uid_changed': uid_changed,
        'components': {
            'added': components_added,
            'removed': components_removed,
            'export_changed': export_changed,
            'permission_changed': permission_changed,
            'provider_permission_changed': provider_permission_changed,
            'grant_uri_permissions_changed': grant_uri_permissions_changed,
            'browsable_changed': browsable_changed,
            'accessibility_changed': accessibility_changed,
            'intent_filter_changed': intent_filter_changed,
            'path_permission_changed': path_permission_changed,
        },
        'permissions': {
            'defined_added': defined_added,
            'defined_removed': defined_removed,
            'defined_changed': defined_changed,
        },
        'uses_permissions': {'added': uses_added, 'removed': uses_removed},
        'protected_broadcasts': {'added': protected_added, 'removed': protected_removed},
    }


# --------------------------------------------------------------------------- #
# Services section
# --------------------------------------------------------------------------- #

def parse_service_list(lines):
    services = {}
    for line in lines:
        match = re.match(r'^(\d+)\s+(.+?):\s*\[(.*)\]\s*$', line.strip())
        if match:
            services[match.group(2).strip()] = match.group(3).strip()
    return services


def parse_accessible_services(lines):
    """Return (service -> bool, available).

    Older dumps may store a plain service list in accessible_services.txt; such a
    file is not an accessibility probe result and must not be treated as "all 0".
    """
    services = {}
    matched = 0
    for line in lines:
        match = re.search(r'service=(.*?),\s*accessible=(\d+)', line)
        if match:
            services[match.group(1).strip()] = match.group(2) == '1'
            matched += 1
    return services, matched > 0


def iter_aidl_blocks(path):
    """Yield (header, [method lines]) blocks separated by blank lines."""
    if not path.is_file():
        return
    header = None
    methods = []
    for raw in path.read_text(encoding='utf-8', errors='replace').splitlines():
        if not raw.strip():
            if header is not None:
                yield header, methods
            header, methods = None, []
        elif header is None:
            header = raw.rstrip()
        else:
            methods.append(raw.rstrip())
    if header is not None:
        yield header, methods


def parse_aidl_header(header):
    descriptor = header.strip().split()[0] if header.strip() else ''
    brackets = re.findall(r'\[([^\]]*)\]', header)
    impl = None
    shared_objects = []
    tags = {}
    for item in brackets:
        if '=' in item:
            key, value = item.split('=', 1)
            tags[key.strip()] = value.strip()
        elif '/' in item:
            shared_objects = [part.strip() for part in item.split(',') if part.strip()]
        elif item.strip():
            impl = item.strip()
    return descriptor, impl, shared_objects, tags


def load_aidl(dump):
    """Return (service -> {(kind, descriptor): block}, available)."""
    sources = [(kind, dump / name) for kind, name in AIDL_FILES]
    available = any(path.is_file() for _kind, path in sources)
    if not available:
        sources = [(kind, dump / name) for kind, name in AIDL_FALLBACK_FILES]
        available = any(path.is_file() for _kind, path in sources)

    result = {}
    for kind, path in sources:
        for header, methods in iter_aidl_blocks(path):
            descriptor, impl, shared_objects, tags = parse_aidl_header(header)
            service_tag = tags.get('service')
            if not service_tag:
                continue
            # One interface can be registered under several service names,
            # e.g. [service=android.hardware.drm.IDrmFactory/clearkey, .../widevine].
            services = [item.strip() for item in service_tag.split(',') if item.strip()]
            key = (kind, descriptor)
            # Native AIDL method lines are prefixed with a build-specific address
            # (0x...:); strip it so only the signature participates in the diff.
            normalized_methods = [
                re.sub(r'^0x[0-9a-fA-F]+:\s*', '', method.strip())
                for method in methods
            ]
            block = {
                'kind': kind,
                'descriptor': descriptor,
                'impl': impl,
                'so': shared_objects,
                'backend': [part.strip() for part in tags.get('backend', '').split(',')
                            if part.strip()],
                'on_transact': [part.strip() for part in tags.get('onTransact', '').split(',')
                                if part.strip()],
                'methods': sorted(set(normalized_methods)),
                'accessible': tags.get('accessible'),
            }
            for service in services:
                result.setdefault(service, {}).setdefault(key, block)
    return result, available and bool(result)


def diff_services(dump_a, dump_b):
    registry_a = parse_service_list(read_lines(dump_a / 'service_list.txt'))
    registry_b = parse_service_list(read_lines(dump_b / 'service_list.txt'))
    access_a, access_avail_a = parse_accessible_services(
        read_lines(dump_a / 'accessible_services.txt'))
    access_b, access_avail_b = parse_accessible_services(
        read_lines(dump_b / 'accessible_services.txt'))
    aidl_a, aidl_avail_a = load_aidl(dump_a)
    aidl_b, aidl_avail_b = load_aidl(dump_b)

    registry_available = bool(registry_a) and bool(registry_b)
    accessibility_available = access_avail_a and access_avail_b
    aidl_available = aidl_avail_a and aidl_avail_b

    names = sorted(set(registry_a) | set(registry_b) | set(aidl_a) | set(aidl_b))
    added, removed, accessibility_changed = [], [], []

    if registry_available:
        for name in names:
            registered_a = name in registry_a
            registered_b = name in registry_b
            if registered_b and not registered_a:
                added.append({
                    'name': name,
                    'descriptor': registry_b.get(name),
                    'accessible': access_b.get(name) if accessibility_available else None,
                    'aidl': sorted({descriptor for _kind, descriptor in aidl_b.get(name, {})}),
                })
            elif registered_a and not registered_b:
                removed.append({
                    'name': name,
                    'descriptor': registry_a.get(name),
                    'accessible': access_a.get(name) if accessibility_available else None,
                    'aidl': sorted({descriptor for _kind, descriptor in aidl_a.get(name, {})}),
                })

    if accessibility_available:
        for name in names:
            accessible_a = access_a.get(name)
            accessible_b = access_b.get(name)
            if accessible_a != accessible_b:
                accessibility_changed.append({
                    'name': name, 'from': accessible_a, 'to': accessible_b,
                })

    interfaces_added, interfaces_removed, interfaces_changed = [], [], []
    if aidl_available:
        for name in names:
            blocks_a = aidl_a.get(name, {})
            blocks_b = aidl_b.get(name, {})
            for key in sorted(set(blocks_a) | set(blocks_b)):
                kind, descriptor = key
                block_a = blocks_a.get(key)
                block_b = blocks_b.get(key)
                if block_b and not block_a:
                    interfaces_added.append({
                        'service': name, 'kind': kind, 'descriptor': descriptor,
                        'impl': block_b.get('impl'),
                    })
                    continue
                if block_a and not block_b:
                    interfaces_removed.append({
                        'service': name, 'kind': kind, 'descriptor': descriptor,
                        'impl': block_a.get('impl'),
                    })
                    continue

                methods_a = set(block_a.get('methods') or [])
                methods_b = set(block_b.get('methods') or [])
                changes = {}
                if block_a.get('kind') != block_b.get('kind'):
                    changes['kind_changed'] = {
                        'from': block_a.get('kind'), 'to': block_b.get('kind')}
                if block_a.get('impl') != block_b.get('impl'):
                    changes['impl'] = {'from': block_a.get('impl'), 'to': block_b.get('impl')}
                if block_a.get('so') != block_b.get('so'):
                    changes['so'] = {'from': block_a.get('so'), 'to': block_b.get('so')}
                if block_a.get('backend') != block_b.get('backend'):
                    changes['backend'] = {
                        'from': block_a.get('backend'), 'to': block_b.get('backend')}
                methods_added = sorted(methods_b - methods_a)
                methods_removed = sorted(methods_a - methods_b)
                if methods_added:
                    changes['methods_added'] = methods_added
                if methods_removed:
                    changes['methods_removed'] = methods_removed
                if changes:
                    interfaces_changed.append({
                        'service': name, 'kind': kind, 'descriptor': descriptor, **changes,
                    })

    reasons = []
    for side, dump in (('baseline', dump_a), ('candidate', dump_b)):
        for issue in section_missing(dump, 'service'):
            reasons.append({'side': side, **issue})

    return {
        'availability': {
            'registry': registry_available,
            'accessibility': accessibility_available,
            'aidl': aidl_available,
            'reasons': reasons,
        },
        'services': {
            'added': added,
            'removed': removed,
            'accessibility_changed': accessibility_changed,
        },
        'interfaces': {
            'added': interfaces_added,
            'removed': interfaces_removed,
            'changed': interfaces_changed,
        },
    }


# --------------------------------------------------------------------------- #
# APEX section
# --------------------------------------------------------------------------- #

def apex_version(manifest):
    """Read field 2 (version) from apex_manifest.pb without protobuf deps."""
    if not manifest.is_file():
        return None
    try:
        data = manifest.read_bytes()
    except OSError:
        return None

    def varint(buffer, index):
        value = shift = 0
        while index < len(buffer):
            byte = buffer[index]
            index += 1
            value |= (byte & 0x7F) << shift
            shift += 7
            if not byte & 0x80:
                return value, index
        raise ValueError('truncated varint')

    index = 0
    version = None
    try:
        while index < len(data):
            tag, index = varint(data, index)
            field, wire_type = tag >> 3, tag & 7
            if wire_type == 0:
                value, index = varint(data, index)
                if field == 2:
                    version = value
            elif wire_type == 2:
                length, index = varint(data, index)
                index += length
            elif wire_type == 5:
                index += 4
            elif wire_type == 1:
                index += 8
            else:
                break
    except (ValueError, IndexError):
        return version
    return version


def apex_tree(base):
    """Deterministic digest plus per-file records for an extracted APEX.

    Some dumps contain a duplicated nested directory named after the module
    (an adb pull artifact, e.g. <module>/<module>/lib64/...). The duplicate
    prefix is stripped so the same module compares equal across dumps.
    """
    module = base.name
    files = {}
    entries = []
    for path in sorted(base.rglob('*')):
        relative = path.relative_to(base)
        parts = relative.parts
        if any(part in SKIP_NAMES for part in parts):
            continue
        if any(part == 'lost+found' for part in parts):
            continue
        if len(parts) > 1 and parts[0] == module:
            relative = Path(*parts[1:])
        name = str(relative)
        if name in files:
            continue
        if path.is_symlink():
            target = os.readlink(path)
            files[name] = {'symlink': target}
            entries.append(f'{name}\0link:{target}')
        elif path.is_file():
            digest = sha256_file(path)
            files[name] = {'sha256': digest, 'size': path.stat().st_size}
            entries.append(f'{name}\0{digest}')
    tree = hashlib.sha256('\n'.join(entries).encode('utf-8')).hexdigest()
    return tree, files


def collect_apex(dump):
    apex_dir = dump / 'apex'
    result = {}
    if not apex_dir.is_dir():
        return result
    for path in sorted(apex_dir.iterdir()):
        if path.name in SKIP_NAMES:
            continue
        if path.is_dir():
            result[path.name] = path
    return result


def diff_apex(dump_a, dump_b):
    reasons = []
    for side, dump in (('baseline', dump_a), ('candidate', dump_b)):
        for issue in section_missing(dump, 'apex'):
            reasons.append({'side': side, **issue})
    if reasons:
        return {
            'availability': {'available': False, 'reasons': reasons},
            'apex': {'added': [], 'removed': []},
        }

    apex_a = collect_apex(dump_a)
    apex_b = collect_apex(dump_b)

    added, removed = [], []
    for name in sorted(set(apex_a) | set(apex_b)):
        if name in apex_b and name not in apex_a:
            tree, files = apex_tree(apex_b[name])
            added.append({
                'name': name,
                'version': apex_version(apex_b[name] / 'apex_manifest.pb'),
                'digest': tree,
                'files': {'added': sorted(files), 'removed': []},
            })
            continue
        if name in apex_a and name not in apex_b:
            tree, files = apex_tree(apex_a[name])
            removed.append({
                'name': name,
                'version': apex_version(apex_a[name] / 'apex_manifest.pb'),
                'digest': tree,
                'files': {'added': [], 'removed': sorted(files)},
            })
            continue

    return {
        'availability': {'available': True, 'reasons': []},
        'apex': {'added': added, 'removed': removed},
    }


# --------------------------------------------------------------------------- #
# Bytecode class diff backed by dex_index.db (SQLite)
# --------------------------------------------------------------------------- #

COMPONENT_ENTRYPOINTS = {
    'activity': frozenset({'onCreate', 'onNewIntent', 'onActivityResult', 'onStart', 'onResume'}),
    'service': frozenset({
        'onCreate', 'onStartCommand', 'onStart', 'onBind', 'onRebind',
        'onHandleIntent', 'onHandleWork', 'onStartJob', 'onStopJob',
    }),
    'receiver': frozenset({'onReceive'}),
    'provider': frozenset({
        'onCreate', 'query', 'insert', 'bulkInsert', 'update', 'delete', 'call',
        'openFile', 'openAssetFile', 'openTypedAssetFile', 'getType', 'applyBatch',
    }),
}

STDLIB_PREFIXES = (
    'java/', 'javax/', 'kotlin/', 'kotlinx/', 'dalvik/',
    'org/json/', 'org/w3c/', 'org/xml/',
)


def _is_stdlib_desc(desc):
    if not desc or not desc.startswith('L') or not desc.endswith(';'):
        return False
    inner = desc[1:-1]
    return inner.startswith(STDLIB_PREFIXES)


COMPONENT_EXCLUDED_SUPER_PREFIXES = STDLIB_PREFIXES + (
    'android/', 'androidx/', 'com/google/android/material/',
)


def _is_trackable_binder_super(desc):
    if not desc or not desc.startswith('L') or not desc.endswith(';'):
        return False
    if desc in ('Ljava/lang/Object;', 'Landroid/os/Binder;') or desc.endswith('$Stub;'):
        return False
    return not _is_stdlib_desc(desc)


def _is_trackable_component_super(desc):
    """Return True for custom app/OEM component base classes (excluding SDK/stdlib/androidx/material)."""
    if not desc or not desc.startswith('L') or not desc.endswith(';'):
        return False
    inner = desc[1:-1]
    return not inner.startswith(COMPONENT_EXCLUDED_SUPER_PREFIXES)


def _desc_to_dotted(desc):
    if not desc:
        return ''
    value = desc[1:-1] if desc.startswith('L') and desc.endswith(';') else desc
    return value.replace('/', '.').replace('$', '.')


def _desc_to_raw_name(desc):
    if not desc:
        return ''
    value = desc[1:-1] if desc.startswith('L') and desc.endswith(';') else desc
    return value.replace('/', '.')


def _enclosing_descs(desc):
    """Return enclosing DEX descriptors from innermost to outermost."""
    if not desc or not desc.startswith('L') or not desc.endswith(';') or '$' not in desc:
        return []
    internal = desc[1:-1]
    out = []
    idx = internal.rfind('$')
    while idx > 0:
        prefix = internal[:idx]
        out.append('L' + prefix + ';')
        idx = prefix.rfind('$')
    return out


class DexDbIndex:
    """Read-only SQLite wrapper over <dump>/dex_index.db for class/method diff."""

    def __init__(self, db_path):
        self.db_path = Path(db_path)
        self.conn = sqlite3.connect(f'file:{self.db_path}?mode=ro', uri=True)
        self.containers_by_id = {}
        self.container_id_by_path = {}
        self.package_container_ids = {}
        self.all_package_container_ids = {}
        self.jar_container_ids = []
        for cid, rel_path, pkg, kind in self.conn.execute(
                'SELECT id, rel_path, package, kind FROM containers ORDER BY id'):
            self.containers_by_id[cid] = (rel_path, pkg, kind)
            self.container_id_by_path[rel_path] = cid
            if pkg:
                self.all_package_container_ids.setdefault(pkg, []).append(cid)
            if kind == 'apk' and pkg:
                self.package_container_ids.setdefault(pkg, []).append(cid)
            elif kind in ('framework_jar', 'apex_jar'):
                self.jar_container_ids.append(cid)
        self._container_cache = {}
        self._jar_classes = None
        self._desc_cache = {}
        self._methods_cache = {}
        self._callees_cache = {}
        self._method_edges_cache = {}
        self._has_method_call_edges = bool(self.conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='method_call_edges'"
        ).fetchone())
        self._has_jsb_methods = bool(self.conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='jsb_methods'"
        ).fetchone())

    def close(self):
        try:
            self.conn.close()
        except sqlite3.Error:
            pass

    def _load_container(self, cid):
        cached = self._container_cache.get(cid)
        if cached is not None:
            return cached
        rel_path = self.containers_by_id[cid][0]
        mapping = {}
        for row_id, dex_entry, desc, super_desc, exact_hash in self.conn.execute(
                'SELECT id, dex_entry, desc, super_desc, exact_hash '
                'FROM classes WHERE container_id = ?', (cid,)):
            key = _desc_to_dotted(desc)
            if key not in mapping:
                mapping[key] = {
                    'id': row_id,
                    'container_id': cid,
                    'container': f'{rel_path}!{dex_entry}',
                    'desc': desc,
                    'super_desc': super_desc,
                    'exact_hash': exact_hash,
                }
        self._container_cache[cid] = mapping
        return mapping

    def _ensure_jars(self):
        if self._jar_classes is not None:
            return self._jar_classes
        mapping = {}
        for cid in self.jar_container_ids:
            rel_path = self.containers_by_id[cid][0]
            for row_id, dex_entry, desc, super_desc, exact_hash in self.conn.execute(
                    'SELECT id, dex_entry, desc, super_desc, exact_hash '
                    'FROM classes WHERE container_id = ?', (cid,)):
                key = _desc_to_dotted(desc)
                if key not in mapping:
                    mapping[key] = {
                        'id': row_id,
                        'container_id': cid,
                        'container': f'{rel_path}!{dex_entry}',
                        'desc': desc,
                        'super_desc': super_desc,
                        'exact_hash': exact_hash,
                    }
        self._jar_classes = mapping
        return mapping

    def _resolve_by_package_prefix(self, class_name, key):
        parts = class_name.replace('$', '.').split('.')
        for count in range(len(parts) - 1, 1, -1):
            pkg = '.'.join(parts[:count])
            for cid in self.package_container_ids.get(pkg, ()):
                hit = self._load_container(cid).get(key)
                if hit is not None:
                    return hit
        return None

    def resolve_component(self, target):
        class_name = target['className']
        key = class_name.replace('$', '.')
        apk_hint = target.get('apkHint') or ''
        if apk_hint:
            cid = self.container_id_by_path.get(apk_hint)
            if cid is not None:
                hit = self._load_container(cid).get(key)
                if hit is not None:
                    return hit
        pkg = target.get('package') or ''
        if pkg:
            for cid in self.package_container_ids.get(pkg, ()):
                hit = self._load_container(cid).get(key)
                if hit is not None:
                    return hit
        hit = self._ensure_jars().get(key)
        if hit is not None:
            return hit
        return self._resolve_by_package_prefix(class_name, key)

    def resolve_binder(self, class_name):
        key = class_name.replace('$', '.')
        hit = self._ensure_jars().get(key)
        if hit is not None:
            return hit
        return self._resolve_by_package_prefix(class_name, key)

    def resolve_by_desc(self, desc, hint_container_id=None):
        cache_key = (desc, hint_container_id)
        if cache_key in self._desc_cache:
            return self._desc_cache[cache_key]
        rows = self.conn.execute(
            'SELECT id, container_id, dex_entry, desc, super_desc, exact_hash '
            'FROM classes WHERE desc = ?', (desc,)).fetchall()
        chosen = None
        if rows:
            if hint_container_id is not None:
                for r in rows:
                    if r[1] == hint_container_id:
                        chosen = r
                        break
            if chosen is None:
                chosen = rows[0]
        if chosen is None:
            self._desc_cache[cache_key] = None
            return None
        cid = chosen[1]
        rel_path = self.containers_by_id.get(cid, ('', '', ''))[0]
        hit = {
            'id': chosen[0],
            'container_id': cid,
            'container': f'{rel_path}!{chosen[2]}',
            'desc': chosen[3],
            'super_desc': chosen[4],
            'exact_hash': chosen[5],
        }
        self._desc_cache[cache_key] = hit
        return hit

    def resolve_by_desc_in_package(self, desc, package, hint_container_id=None):
        """Resolve a class descriptor strictly within the given package's containers
        (plus framework JARs when the hint container is a JAR), preventing cross-APK leakage.
        """
        cache_key = ('pkg', package, desc, hint_container_id)
        if cache_key in self._desc_cache:
            return self._desc_cache[cache_key]
        allowed = set(self.all_package_container_ids.get(package, ()))
        if hint_container_id is not None:
            allowed.add(hint_container_id)
            if self.containers_by_id.get(hint_container_id, ('', '', ''))[2] in ('framework_jar', 'apex_jar'):
                allowed.update(self.jar_container_ids)
        rows = self.conn.execute(
            'SELECT id, container_id, dex_entry, desc, super_desc, exact_hash '
            'FROM classes WHERE desc = ?', (desc,)).fetchall()
        chosen = None
        if hint_container_id is not None:
            for r in rows:
                if r[1] == hint_container_id:
                    chosen = r
                    break
        if chosen is None:
            for r in rows:
                if r[1] in allowed:
                    chosen = r
                    break
        if chosen is None:
            self._desc_cache[cache_key] = None
            return None
        cid = chosen[1]
        rel_path = self.containers_by_id.get(cid, ('', '', ''))[0]
        hit = {
            'id': chosen[0],
            'container_id': cid,
            'container': f'{rel_path}!{chosen[2]}',
            'desc': chosen[3],
            'super_desc': chosen[4],
            'exact_hash': chosen[5],
        }
        self._desc_cache[cache_key] = hit
        return hit

    def get_methods(self, class_id):
        cached = self._methods_cache.get(class_id)
        if cached is not None:
            return cached
        mapping = {}
        for name, proto, exact_body_hash in self.conn.execute(
                'SELECT name, proto, exact_body_hash '
                'FROM methods WHERE class_id = ?', (class_id,)):
            mapping[f'{name}{proto}'] = exact_body_hash
        self._methods_cache[class_id] = mapping
        return mapping

    def get_callees(self, class_id):
        cached = self._callees_cache.get(class_id)
        if cached is not None:
            return cached
        callees = {
            row[0] for row in self.conn.execute(
                'SELECT s.desc FROM call_edges e '
                'JOIN symbols s ON e.callee_sym_id = s.id '
                'WHERE e.caller_class_id = ?', (class_id,))
        }
        self._callees_cache[class_id] = callees
        return callees

    def get_method_call_edges(self, class_id):
        """Return {caller_key: [(callee_class_or_None, callee_key), ...]} for a class."""
        if not self._has_method_call_edges:
            return {}
        cached = self._method_edges_cache.get(class_id)
        if cached is not None:
            return cached
        edges = {}
        for caller_key, callee_class, callee_key in self.conn.execute(
                'SELECT caller_key, callee_class, callee_key '
                'FROM method_call_edges WHERE class_id = ?', (class_id,)):
            edges.setdefault(caller_key, []).append((callee_class, callee_key))
        self._method_edges_cache[class_id] = edges
        return edges

    def get_all_jsb_methods_by_package(self):
        """Return {package: {(class_desc, method_name, proto): (exact_body_hash, simhash)}}
        for all @JavascriptInterface methods.
        """
        if not self._has_jsb_methods:
            return {}
        has_sim = any(
            row[1] == 'simhash' for row in self.conn.execute("PRAGMA table_info('methods')")
        )
        by_pkg = {}
        if has_sim:
            rows = self.conn.execute(
                'SELECT ct.package, c.desc, j.name, j.proto, m.exact_body_hash, m.simhash '
                'FROM jsb_methods j '
                'JOIN classes c ON j.class_id = c.id '
                'JOIN containers ct ON c.container_id = ct.id '
                'LEFT JOIN methods m ON m.class_id = j.class_id '
                '  AND m.name = j.name AND m.proto = j.proto'
            )
            for pkg, desc, name, proto, h, sh in rows:
                if pkg:
                    by_pkg.setdefault(pkg, {})[(desc, name, proto)] = (h, sh)
        else:
            rows = self.conn.execute(
                'SELECT ct.package, c.desc, j.name, j.proto, m.exact_body_hash '
                'FROM jsb_methods j '
                'JOIN classes c ON j.class_id = c.id '
                'JOIN containers ct ON c.container_id = ct.id '
                'LEFT JOIN methods m ON m.class_id = j.class_id '
                '  AND m.name = j.name AND m.proto = j.proto'
            )
            for pkg, desc, name, proto, h in rows:
                if pkg:
                    by_pkg.setdefault(pkg, {})[(desc, name, proto)] = (h, None)
        return by_pkg


def _propagate_changed_methods(idx_a, idx_b, cls_a, cls_b, direct_changed,
                               external_affected=None, max_depth=8):
    """Reverse-BFS intra-class & enclosing/super method call graph to find all
    methods that directly or transitively invoke a changed method.
    """
    visited = set(direct_changed)
    if not (idx_a._has_method_call_edges or idx_b._has_method_call_edges):
        return visited

    edges_a = idx_a.get_method_call_edges(cls_a['id']) if cls_a else {}
    edges_b = idx_b.get_method_call_edges(cls_b['id']) if cls_b else {}
    if not edges_a and not edges_b:
        return visited

    rev_same = {}
    ext_seeds = set()
    for edge_map in (edges_a, edges_b):
        for caller_key, targets in edge_map.items():
            for callee_class, callee_key in targets:
                if callee_class is None:
                    rev_same.setdefault(callee_key, set()).add(caller_key)
                elif external_affected:
                    ext_set = external_affected.get(callee_class)
                    if ext_set and callee_key in ext_set:
                        ext_seeds.add(caller_key)

    visited |= ext_seeds
    frontier = set(visited)
    for _depth in range(max_depth):
        if not frontier:
            break
        next_frontier = set()
        for callee_key in frontier:
            for caller_key in rev_same.get(callee_key, ()):
                if caller_key not in visited:
                    visited.add(caller_key)
                    next_frontier.add(caller_key)
        frontier = next_frontier
    return visited


def _diff_method_keys(methods_a, methods_b):
    """Return set of changed/added method keys in B compared to A."""
    changed = set()
    for key, hb in methods_b.items():
        if methods_a.get(key) != hb:
            changed.add(key)
    return changed


def _component_changed_entrypoints(component_type, idx_a, idx_b, comp_a, comp_b,
                                   enclosing_pair, super_pairs, diff_db, package_name):
    """Return {dex_method_key: similarity_or_None} for changed component entrypoints,
    including transitive propagation via intra-class / enclosing-class / custom-superclass
    method call graphs, reading method similarities from dex_diff.db.
    """
    entrypoints = COMPONENT_ENTRYPOINTS.get(component_type)
    if not entrypoints:
        return {}
    ma = idx_a.get_methods(comp_a['id'])
    mb = idx_b.get_methods(comp_b['id'])
    db_methods = {}
    cls_info = diff_db.get_class_info(comp_b['desc'], package_name) if diff_db else None
    if cls_info and not cls_info.get('is_inline'):
        db_methods = diff_db.get_changed_methods(cls_info['id'])

    direct_changed = _diff_method_keys(ma, mb)
    ext_affected = {}
    if enclosing_pair is not None:
        ea, eb = enclosing_pair
        enc_direct = _diff_method_keys(idx_a.get_methods(ea['id']), idx_b.get_methods(eb['id']))
        enc_aff = _propagate_changed_methods(idx_a, idx_b, ea, eb, enc_direct)
        if enc_aff:
            ext_affected[eb['desc']] = enc_aff

    # Walk custom superclasses outermost -> innermost so 2-hop chains propagate cleanly
    super_aff_list = []
    if super_pairs:
        for sa, sb in reversed(super_pairs):
            sma = idx_a.get_methods(sa['id'])
            smb = idx_b.get_methods(sb['id'])
            sup_direct = _diff_method_keys(sma, smb)
            sup_aff = _propagate_changed_methods(
                idx_a, idx_b, sa, sb, sup_direct, external_affected=ext_affected)
            super_aff_list.append((sa, sb, sup_direct, sup_aff))
            if sup_aff:
                ext_affected[sb['desc']] = sup_aff
        super_aff_list.reverse()

    all_affected = _propagate_changed_methods(
        idx_a, idx_b, comp_a, comp_b, direct_changed, external_affected=ext_affected or None)

    affected = {}
    for key in mb:
        name = key.split('(', 1)[0]
        if name not in entrypoints:
            continue
        if key in direct_changed:
            affected[key] = db_methods.get(key)
        elif key in all_affected:
            affected[key] = None

    # Inherited (non-overridden) framework entrypoints changed directly or transitively in custom base classes
    defined_in_child = set(mb)
    for sa, sb, sup_direct, sup_aff in super_aff_list:
        super_db_methods = {}
        if diff_db:
            s_info = diff_db.get_class_info(sb['desc'], package_name)
            if s_info and not s_info.get('is_inline'):
                super_db_methods = diff_db.get_changed_methods(s_info['id'])
        for key in sup_aff:
            if key in defined_in_child:
                continue
            defined_in_child.add(key)
            if key.split('(', 1)[0] in entrypoints:
                affected[key] = super_db_methods.get(key) if key in sup_direct else None

    if not affected and enclosing_pair is not None:
        # Thin-shell inner component referencing a changed enclosing class:
        # treat as entrypoint_changed if it defines any framework entrypoint.
        for key in mb:
            if key.split('(', 1)[0] in entrypoints:
                affected[key] = None
    return {k: affected[k] for k in sorted(affected)}


def _binder_changed_methods(idx_a, idx_b, impl_a, impl_b, enclosing_pairs, super_pairs, diff_db):
    """Return {dex_method_key: similarity_or_None} for changed Binder methods,
    including transitive propagation via intra-class / enclosing / superclass call graphs,
    reading method similarities from dex_diff.db.
    """
    ma = idx_a.get_methods(impl_a['id'])
    mb = idx_b.get_methods(impl_b['id'])
    affected = {}
    defined_in_child = set(mb)

    impl_db_methods = {}
    if diff_db:
        impl_info = diff_db.get_class_info(impl_b['desc'])
        if impl_info and not impl_info.get('is_inline'):
            impl_db_methods = diff_db.get_changed_methods(impl_info['id'])

    direct_changed = _diff_method_keys(ma, mb)
    for key in direct_changed:
        if not key.startswith(('<init>(', '<clinit>(')):
            affected[key] = impl_db_methods.get(key)

    ext_affected = {}
    enclosing_changed_names = set()
    for ea, eb in enclosing_pairs:
        ema = idx_a.get_methods(ea['id'])
        emb = idx_b.get_methods(eb['id'])
        enc_direct = _diff_method_keys(ema, emb)
        enc_aff = _propagate_changed_methods(idx_a, idx_b, ea, eb, enc_direct)
        if enc_aff:
            ext_affected[eb['desc']] = enc_aff
        for key in enc_direct:
            enclosing_changed_names.add(key.split('(', 1)[0])

    super_aff_list = []
    for sa, sb in super_pairs:
        sma = idx_a.get_methods(sa['id'])
        smb = idx_b.get_methods(sb['id'])
        sup_direct = _diff_method_keys(sma, smb)
        sup_aff = _propagate_changed_methods(idx_a, idx_b, sa, sb, sup_direct)
        super_aff_list.append((sa, sb, sup_direct, sup_aff))
        if sup_aff:
            ext_affected[sb['desc']] = sup_aff

    # Intra-class + enclosing + superclass call-graph reverse propagation into impl methods
    impl_all_affected = _propagate_changed_methods(
        idx_a, idx_b, impl_a, impl_b, direct_changed, external_affected=ext_affected)
    for key in impl_all_affected:
        if key in mb and not key.startswith(('<init>(', '<clinit>(')) and key not in affected:
            affected[key] = None

    # Enclosing-class name-match fallback (for older DBs without method_call_edges)
    if enclosing_changed_names:
        for key in mb:
            if key.startswith(('<init>(', '<clinit>(')):
                continue
            if key.split('(', 1)[0] in enclosing_changed_names and key not in affected:
                affected[key] = None

    # Superclass propagation: non-overridden AIDL methods changed directly or transitively in superclasses.
    for sa, sb, sup_direct, sup_aff in super_aff_list:
        super_db_methods = {}
        if diff_db:
            s_info = diff_db.get_class_info(sb['desc'])
            if s_info and not s_info.get('is_inline'):
                super_db_methods = diff_db.get_changed_methods(s_info['id'])
        for key in sup_aff:
            if key in defined_in_child or key.startswith(('<init>(', '<clinit>(')):
                continue
            defined_in_child.add(key)
            affected[key] = super_db_methods.get(key) if key in sup_direct else None

    return {k: affected[k] for k in sorted(affected)}


def load_component_targets(dump):
    """(package, type, canonical name) -> {component, filename}."""
    result = {}
    data = load_json(dump / 'all_comp.json')
    if not isinstance(data, list):
        return result
    for entry in data:
        if not isinstance(entry, dict):
            continue
        package = entry.get('package')
        filename = entry.get('filename')
        for component in entry.get('components') or []:
            if not isinstance(component, dict):
                continue
            name = canonical_component_name(package, component.get('name'))
            if name:
                result[(package, component.get('type'), name)] = {
                    'component': component,
                    'filename': filename,
                }
    return result


def load_service_impls(dump):
    """Java Binder implementation classes from service_aidl.txt."""
    result = set()
    for line in read_lines(dump / 'service_aidl.txt'):
        if not line.strip() or line.startswith(' '):
            continue
        for item in re.findall(r'\[([^\]]*)\]', line):
            value = item.strip()
            if '=' not in value and '/' not in value and value and value != 'null':
                result.add(value)
    return result


def diff_bytecode(baseline, candidate, components_result=None, diff_db=None, progress_cb=None):
    """Compare component classes and Binder Impl classes via dex_index.db,
    reading all package/class/method similarity scores from dex_diff.db.
    """
    result = {
        'available': False,
        'error': None,
        'components': None,
        'binder_impl': None,
    }
    if not (baseline / 'all_comp.json').is_file() or not (candidate / 'all_comp.json').is_file():
        result['error'] = 'all_comp.json missing'
        return result
    db_a = baseline / 'dex_index.db'
    db_b = candidate / 'dex_index.db'
    if not db_a.is_file() or not db_b.is_file():
        missing_side = 'baseline' if not db_a.is_file() else 'candidate'
        result['error'] = f'dex_index.db missing on {missing_side} (run --dex-export first)'
        return result

    baseline_components = load_component_targets(baseline)
    candidate_components = load_component_targets(candidate)
    allowed_packages = None
    if components_result:
        allowed_packages = set()
        for status in ('added', 'removed'):
            for item in components_result['packages'][status]:
                allowed_packages.add(item['package'])
        for item in components_result['packages']['changed']:
            if (item.get('apk') or {}).get('changed'):
                allowed_packages.add(item['package'])
    targets = {}
    for key in sorted(set(baseline_components) | set(candidate_components)):
        if allowed_packages is not None and key[0] not in allowed_packages:
            continue
        package, component_type, name = key
        in_baseline = key in baseline_components
        in_candidate = key in candidate_components
        entry = candidate_components.get(key) or baseline_components[key]
        component = entry['component']
        target = component_target_class(name, component)
        if not target:
            continue
        tkey = (package, target)
        if tkey not in targets:
            targets[tkey] = {
                'package': package,
                'type': component_type,
                'className': target,
                'apkHint': entry.get('filename') or '',
                'inBaseline': in_baseline,
                'inCandidate': in_candidate,
            }
        else:
            targets[tkey]['inBaseline'] = targets[tkey]['inBaseline'] or in_baseline
            targets[tkey]['inCandidate'] = targets[tkey]['inCandidate'] or in_candidate
            if not targets[tkey]['apkHint'] and entry.get('filename'):
                targets[tkey]['apkHint'] = entry.get('filename') or ''

    baseline_impls = load_service_impls(baseline)
    candidate_impls = load_service_impls(candidate)
    binder_impl_names = sorted(baseline_impls | candidate_impls)

    comp_section = {
        'total': 0, 'resolved': 0,
        'changed_count': 0, 'added_count': 0, 'removed_count': 0,
        'changed': [], 'added': [], 'removed': [], 'unresolved': [],
    }
    binder_section = {
        'total': 0, 'resolved': 0,
        'changed_count': 0, 'added_count': 0, 'removed_count': 0,
        'changed': [], 'added': [], 'removed': [], 'unresolved': [],
    }

    idx_a = None
    idx_b = None
    try:
        idx_a = DexDbIndex(db_a)
        idx_b = DexDbIndex(db_b)

        total_targets = len(targets)
        for t_idx, target in enumerate(targets.values(), 1):
            if progress_cb is not None:
                progress_cb(t_idx, total_targets, f'Component diff: {target["package"]}')
            comp_section['total'] += 1
            cls_name = target['className']
            in_a, in_b = target['inBaseline'], target['inCandidate']
            a = idx_a.resolve_component(target) if in_a else None
            b = idx_b.resolve_component(target) if in_b else None

            if in_a and in_b:
                if a is None or b is None:
                    comp_section['unresolved'].append({
                        'class': cls_name, 'package': target['package'], 'type': target['type'],
                        'reason': 'not found in baseline' if a is None else 'not found in candidate',
                    })
                    continue
                comp_section['resolved'] += 1
                changed_entry = None
                enclosing_pair = None
                sim_pair = None
                if a['exact_hash'] != b['exact_hash']:
                    sim_pair = (a, b)
                    changed_entry = {
                        'class': cls_name, 'package': target['package'], 'type': target['type'],
                        'body_changed': True,
                        'baseline': a['container'], 'candidate': b['container'],
                    }
                else:
                    enc_descs = _enclosing_descs(b['desc'])
                    if enc_descs:
                        callees = idx_b.get_callees(b['id']) | idx_a.get_callees(a['id'])
                        for enc_desc in enc_descs:
                            if enc_desc not in callees:
                                continue
                            ea = idx_a.resolve_by_desc(enc_desc, a['container_id'])
                            eb = idx_b.resolve_by_desc(enc_desc, b['container_id'])
                            if ea and eb and ea['exact_hash'] != eb['exact_hash']:
                                enclosing_pair = (ea, eb)
                                sim_pair = (ea, eb)
                                changed_entry = {
                                    'class': cls_name, 'package': target['package'],
                                    'type': target['type'], 'body_changed': True,
                                    'enclosing': _desc_to_raw_name(enc_desc),
                                    'baseline': ea['container'], 'candidate': eb['container'],
                                }
                                break
                # Custom app/OEM component superclass chain (up to 2 hops, excluding SDK/androidx/material)
                super_pairs = []
                first_changed_super = None
                cur_sa_desc, cur_sb_desc = a['super_desc'], b['super_desc']
                cur_ca_id, cur_cb_id = a['container_id'], b['container_id']
                for _depth in range(2):
                    if not _is_trackable_component_super(cur_sb_desc):
                        break
                    sa_desc = cur_sa_desc if _is_trackable_component_super(cur_sa_desc) else cur_sb_desc
                    sa = idx_a.resolve_by_desc_in_package(sa_desc, target['package'], cur_ca_id)
                    sb = idx_b.resolve_by_desc_in_package(cur_sb_desc, target['package'], cur_cb_id)
                    if not sa or not sb:
                        break
                    super_pairs.append((sa, sb))
                    if first_changed_super is None and sa['exact_hash'] != sb['exact_hash']:
                        first_changed_super = (sa, sb)
                    cur_sa_desc, cur_sb_desc = sa['super_desc'], sb['super_desc']
                    cur_ca_id, cur_cb_id = sa['container_id'], sb['container_id']

                if changed_entry is not None:
                    ep_methods = _component_changed_entrypoints(
                        target['type'], idx_a, idx_b, a, b, enclosing_pair, super_pairs,
                        diff_db, target['package'])
                    changed_entry['entrypoint_changed'] = bool(ep_methods)
                    if ep_methods:
                        changed_entry['changed_methods'] = ep_methods
                elif first_changed_super is not None:
                    ep_methods = _component_changed_entrypoints(
                        target['type'], idx_a, idx_b, a, b, enclosing_pair, super_pairs,
                        diff_db, target['package'])
                    if ep_methods:
                        sa, sb = first_changed_super
                        sim_pair = (sa, sb)
                        changed_entry = {
                            'class': cls_name, 'package': target['package'],
                            'type': target['type'], 'body_changed': True,
                            'super': _desc_to_raw_name(sb['desc']),
                            'baseline': sa['container'], 'candidate': sb['container'],
                            'entrypoint_changed': True,
                            'changed_methods': ep_methods,
                        }

                if changed_entry is not None:
                    if sim_pair is not None and diff_db is not None:
                        cinfo = diff_db.get_class_info(sim_pair[1]['desc'], target['package'])
                        if cinfo is not None:
                            changed_entry['similarity'] = cinfo['similarity']
                            if not cinfo.get('is_inline'):
                                fdiff = diff_db.get_changed_fields(cinfo['id'])
                                for fk in ('added', 'removed', 'changed'):
                                    if fdiff[fk]:
                                        changed_entry[f'fields_{fk}'] = fdiff[fk]
                                idiff = diff_db.get_changed_inline_classes(cinfo['id'])
                                for ik in ('added', 'removed', 'changed'):
                                    if idiff[ik]:
                                        changed_entry[f'inline_classes_{ik}'] = idiff[ik]
                    comp_section['changed'].append(changed_entry)
            elif in_b:
                if b is None:
                    comp_section['unresolved'].append({
                        'class': cls_name, 'package': target['package'], 'type': target['type'],
                        'reason': 'not found in candidate',
                    })
                    continue
                comp_section['resolved'] += 1
                comp_section['added'].append({
                    'class': cls_name, 'package': target['package'], 'type': target['type'],
                    'container': b['container'],
                })
            elif in_a:
                if a is None:
                    comp_section['unresolved'].append({
                        'class': cls_name, 'package': target['package'], 'type': target['type'],
                        'reason': 'not found in baseline',
                    })
                    continue
                comp_section['resolved'] += 1
                comp_section['removed'].append({
                    'class': cls_name, 'package': target['package'], 'type': target['type'],
                    'container': a['container'],
                })

        total_binders = len(binder_impl_names)
        for b_idx, cls_name in enumerate(binder_impl_names, 1):
            if progress_cb is not None:
                progress_cb(b_idx, total_binders, f'Binder diff: {cls_name.rsplit(".", 1)[-1]}')
            binder_section['total'] += 1
            a = idx_a.resolve_binder(cls_name)
            b = idx_b.resolve_binder(cls_name)
            if a is not None and b is not None:
                binder_section['resolved'] += 1
                changed_entry = None
                sim_pair = None
                if a['exact_hash'] != b['exact_hash']:
                    sim_pair = (a, b)
                    changed_entry = {
                        'class': cls_name, 'body_changed': True,
                        'baseline': a['container'], 'candidate': b['container'],
                    }

                enclosing_pairs = []
                for enc_desc in _enclosing_descs(b['desc']):
                    ea = idx_a.resolve_by_desc(enc_desc, a['container_id'])
                    eb = idx_b.resolve_by_desc(enc_desc, b['container_id'])
                    if ea and eb:
                        enclosing_pairs.append((ea, eb))
                        if changed_entry is None and ea['exact_hash'] != eb['exact_hash']:
                            sim_pair = (ea, eb)
                            changed_entry = {
                                'class': cls_name, 'body_changed': True,
                                'enclosing': _desc_to_raw_name(enc_desc),
                                'baseline': ea['container'], 'candidate': eb['container'],
                            }

                super_pairs = []
                cur_sa_desc, cur_sb_desc = a['super_desc'], b['super_desc']
                cur_ca_id, cur_cb_id = a['container_id'], b['container_id']
                for _depth in range(2):
                    if not _is_trackable_binder_super(cur_sb_desc):
                        break
                    sa_desc = cur_sa_desc if _is_trackable_binder_super(cur_sa_desc) else cur_sb_desc
                    sa = idx_a.resolve_by_desc(sa_desc, cur_ca_id)
                    sb = idx_b.resolve_by_desc(cur_sb_desc, cur_cb_id)
                    if not sa or not sb:
                        break
                    super_pairs.append((sa, sb))
                    if changed_entry is None and sa['exact_hash'] != sb['exact_hash']:
                        sim_pair = (sa, sb)
                        changed_entry = {
                            'class': cls_name, 'body_changed': True,
                            'super': _desc_to_raw_name(cur_sb_desc),
                            'baseline': sa['container'], 'candidate': sb['container'],
                        }
                    cur_sa_desc, cur_sb_desc = sa['super_desc'], sb['super_desc']
                    cur_ca_id, cur_cb_id = sa['container_id'], sb['container_id']

                if changed_entry is not None:
                    affected = _binder_changed_methods(
                        idx_a, idx_b, a, b, enclosing_pairs, super_pairs, diff_db)
                    if affected:
                        changed_entry['changed_methods'] = affected
                    if sim_pair is not None and diff_db is not None:
                        cinfo = diff_db.get_class_info(sim_pair[1]['desc'])
                        if cinfo is not None:
                            changed_entry['similarity'] = cinfo['similarity']
                            if not cinfo.get('is_inline'):
                                fdiff = diff_db.get_changed_fields(cinfo['id'])
                                for fk in ('added', 'removed', 'changed'):
                                    if fdiff[fk]:
                                        changed_entry[f'fields_{fk}'] = fdiff[fk]
                                idiff = diff_db.get_changed_inline_classes(cinfo['id'])
                                for ik in ('added', 'removed', 'changed'):
                                    if idiff[ik]:
                                        changed_entry[f'inline_classes_{ik}'] = idiff[ik]
                    binder_section['changed'].append(changed_entry)
            elif b is not None:
                binder_section['resolved'] += 1
                binder_section['added'].append({'class': cls_name, 'container': b['container']})
            elif a is not None:
                binder_section['resolved'] += 1
                binder_section['removed'].append({'class': cls_name, 'container': a['container']})
            else:
                binder_section['unresolved'].append({
                    'class': cls_name, 'reason': 'not found in baseline or candidate',
                })

        package_similarity = {}
        package_resources_similarity = {}
        if diff_db is not None:
            for pkg_name, info in diff_db.packages_by_name.items():
                if info['dex_similarity'] is not None:
                    package_similarity[pkg_name] = info['dex_similarity']
                if info['resources_similarity'] is not None:
                    package_resources_similarity[pkg_name] = info['resources_similarity']

        jsb_changes = {}
        if idx_a._has_jsb_methods and idx_b._has_jsb_methods:
            jsb_a = idx_a.get_all_jsb_methods_by_package()
            jsb_b = idx_b.get_all_jsb_methods_by_package()
            common_pkgs = (
                set(idx_a.all_package_container_ids)
                & set(idx_b.all_package_container_ids)
            )
            for pkg_name in sorted((set(jsb_a) | set(jsb_b)) & common_pkgs):
                ma = jsb_a.get(pkg_name) or {}
                mb = jsb_b.get(pkg_name) or {}
                sa = set(ma)
                sb = set(mb)
                added = sorted(
                    f'{_desc_to_raw_name(d)}.{dex_method_key_to_java_sig(f"{n}{p}")}'
                    for d, n, p in (sb - sa)
                )
                removed = sorted(
                    f'{_desc_to_raw_name(d)}.{dex_method_key_to_java_sig(f"{n}{p}")}'
                    for d, n, p in (sa - sb)
                )
                changed = []
                for key in sorted(sa & sb):
                    ha, sha = ma[key]
                    hb, shb = mb[key]
                    if ha is not None and hb is not None and ha != hb:
                        d, n, p = key
                        sig = f'{_desc_to_raw_name(d)}.{dex_method_key_to_java_sig(f"{n}{p}")}'
                        mobj = {'name': sig}
                        if sha is not None and shb is not None:
                            raw_sim = dex_diff_db.method_similarity_raw(ha, sha, hb, shb)
                            mobj['similarity'] = dex_diff_db.round_similarity(raw_sim)
                        changed.append(mobj)
                changed.sort(key=lambda x: x['name'])
                if added or removed or changed:
                    jsb_changes[pkg_name] = {
                        'added': added, 'removed': removed, 'changed': changed,
                    }
    except sqlite3.Error as exc:
        result['error'] = f'dex_index.db query failed: {exc}'
        return result
    finally:
        if idx_a is not None:
            idx_a.close()
        if idx_b is not None:
            idx_b.close()

    comp_section['changed_count'] = len(comp_section['changed'])
    comp_section['added_count'] = len(comp_section['added'])
    comp_section['removed_count'] = len(comp_section['removed'])
    binder_section['changed_count'] = len(binder_section['changed'])
    binder_section['added_count'] = len(binder_section['added'])
    binder_section['removed_count'] = len(binder_section['removed'])

    return {
        'available': True,
        'error': None,
        'components': comp_section,
        'binder_impl': binder_section,
        'package_similarity': package_similarity,
        'package_resources_similarity': package_resources_similarity,
        'jsb_changes': jsb_changes,
    }


def component_class_name(name):
    return name.split('/', 1)[-1].replace('$', '.')


def component_target_class(name, component=None):
    target = component.get('targetActivity') if isinstance(component, dict) else None
    if target:
        return target.replace('/', '.').replace('$', '.')
    return component_class_name(name)


def bytecode_class_maps(bytecode, section, by_package=False):
    maps = {'added': {}, 'removed': {}, 'changed': {}, 'unresolved': {}}
    section_data = (bytecode or {}).get(section) or {}
    for status in maps:
        for item in section_data.get(status) or []:
            cls_key = (item.get('class') or '').replace('$', '.')
            if not cls_key:
                continue
            key = (item.get('package') or '', cls_key) if by_package else cls_key
            maps[status][key] = item
    return maps


def class_status(lookup_key, maps):
    if not lookup_key:
        return None
    if isinstance(lookup_key, tuple):
        pkg, cls = lookup_key
        if not cls:
            return None
        key = (pkg or '', cls.replace('$', '.'))
    else:
        key = lookup_key.replace('$', '.')
    item = maps['changed'].get(key)
    if item:
        return {
            'status': 'changed',
            'body_changed': item.get('body_changed'),
            'entrypoint_changed': bool(item.get('entrypoint_changed')),
            'enclosing': item.get('enclosing'),
            'super': item.get('super'),
            'similarity': item.get('similarity'),
            'changed_methods': item.get('changed_methods') or [],
            'fields_added': item.get('fields_added') or [],
            'fields_removed': item.get('fields_removed') or [],
            'fields_changed': item.get('fields_changed') or [],
            'inline_classes_added': item.get('inline_classes_added') or [],
            'inline_classes_removed': item.get('inline_classes_removed') or [],
            'inline_classes_changed': item.get('inline_classes_changed') or [],
            'baseline': item.get('baseline'),
            'candidate': item.get('candidate'),
        }
    item = maps['added'].get(key)
    if item:
        return {'status': 'added', 'container': item.get('container')}
    item = maps['removed'].get(key)
    if item:
        return {'status': 'removed', 'container': item.get('container')}
    item = maps['unresolved'].get(key)
    if item:
        return {'status': 'unresolved', 'reason': item.get('reason')}
    return None


def merge_components(old, bytecode, baseline, candidate):
    maps = bytecode_class_maps(bytecode, 'components', by_package=True)
    baseline_targets = load_component_targets(baseline)
    candidate_targets = load_component_targets(candidate)
    result = {
        'availability': old['availability'],
        'summary': dict(old['summary']) if old.get('summary') else None,
        'added': [],
        'removed': [],
        'changed': [],
        'packages': old['packages'],
        'uid_changed': list(old.get('uid_changed') or []),
        'permissions': old['permissions'],
        'uses_permissions': old['uses_permissions'],
        'protected_broadcasts': old['protected_broadcasts'],
        'unresolved_classes': list(((bytecode or {}).get('components') or {}).get('unresolved') or []),
    }

    accessibility = {item['name']: {'from': item['from'], 'to': item['to']}
                     for item in old['components']['accessibility_changed']}
    excluded = set()
    for status in ('added', 'removed'):
        target_map = candidate_targets if status == 'added' else baseline_targets
        for item in old['components'][status]:
            entry = {key: item.get(key) for key in
                     ('package', 'type', 'name', 'exported', 'permission', 'browsable')}
            if item['name'] in accessibility:
                entry['accessibility'] = accessibility[item['name']]
            comp_key = (item.get('package'), item.get('type'), item.get('name'))
            target_entry = target_map.get(comp_key)
            className = component_target_class(
                item['name'], target_entry['component'] if target_entry else None)
            map_key = (item.get('package') or '', className)
            info = {'status': status}
            own = maps[status].get(map_key)
            if own and own.get('container'):
                info['container'] = own['container']
            changed_class = maps['changed'].get(map_key)
            if changed_class:
                info.update({
                    'body_changed': changed_class.get('body_changed'),
                    'baseline': changed_class.get('baseline'),
                    'candidate': changed_class.get('candidate'),
                })
            unresolved_class = maps['unresolved'].get(map_key)
            if unresolved_class:
                info['reason'] = unresolved_class.get('reason')
            entry['class'] = info
            result[status].append(entry)
            excluded.add(comp_key)

    changed = {}

    def changed_entry(package, component_type, name):
        key = (package, component_type, name)
        if key not in changed:
            changed[key] = {'package': package, 'type': component_type, 'name': name}
        return changed[key]

    for item in old['components']['export_changed']:
        changed_entry(item['package'], item['type'], item['name'])['exported'] = {
            'from': item['from'], 'to': item['to']}
    for item in old['components']['permission_changed']:
        changed_entry(item['package'], item['type'], item['name'])['permission'] = {
            'from': item['from'], 'to': item['to']}
    for item in old['components']['provider_permission_changed']:
        changed_entry(item['package'], 'provider', item['name'])['provider_permissions'] = {
            'read': item['read'], 'write': item['write']}
    for item in old['components'].get('grant_uri_permissions_changed') or []:
        changed_entry(item['package'], 'provider', item['name'])['grant_uri_permissions'] = {
            'from': item['from'], 'to': item['to']}
    for item in old['components'].get('browsable_changed') or []:
        changed_entry(item['package'], item['type'], item['name'])['browsable'] = {
            'from': item['from'], 'to': item['to']}
    for item in old['components']['path_permission_changed']:
        changed_entry(item['package'], 'provider', item['name'])['path_permission'] = {
            'added': item['added'], 'removed': item['removed']}
    for item in old['components']['accessibility_changed']:
        package = item['name'].split('/', 1)[0]
        changed_entry(package, item['type'], item['name'])['accessibility'] = {
            'from': item['from'], 'to': item['to']}
    for item in old['components']['intent_filter_changed']:
        payload = {key: value for key, value in item.items()
                   if key not in ('package', 'type', 'name')}
        changed_entry(item['package'], item['type'], item['name'])['intent_filters'] = payload

    common_keys = set(baseline_targets) & set(candidate_targets)
    keys_by_pkg_class = {}
    for target_map in (baseline_targets, candidate_targets):
        for key, entry in target_map.items():
            cls_name = component_target_class(key[2], entry['component'])
            if cls_name:
                keys_by_pkg_class.setdefault((key[0], cls_name), set()).add(key)
    for map_key in maps['changed']:
        for key in keys_by_pkg_class.get(map_key, ()):
            if key not in common_keys:
                continue
            changed_entry(key[0], key[1], key[2])['class'] = class_status(map_key, maps)

    result['changed'] = [changed[key] for key in sorted(changed)
                         if key not in excluded]

    packages = {}

    def raw_package_entry(name):
        if name not in packages:
            packages[name] = {'name': name}
        return packages[name]

    for status in ('added', 'removed', 'changed'):
        for item in old['packages'][status]:
            entry = raw_package_entry(item['package'])
            entry['status'] = status

    for status in ('added', 'removed', 'changed'):
        for item in result[status]:
            entry = raw_package_entry(item['package'])
            component = {key: value for key, value in item.items() if key != 'package'}
            entry.setdefault(status, []).append(component)

    grouped = {}

    def grouped_package_entry(name):
        if name not in grouped:
            grouped[name] = {'name': name}
        return grouped[name]

    def add(package, key, value):
        grouped_package_entry(package).setdefault(key, []).append(value)

    for name in sorted(packages):
        entry = packages[name]
        target = grouped_package_entry(name)
        if 'status' in entry:
            target['status'] = entry['status']
        for status in ('added', 'removed'):
            for component in entry.get(status, []):
                add(name, status, component['name'])
                accessibility = component.get('accessibility') or {}
                if status == 'added' and accessibility.get('to') is not None:
                    add(name, 'newly_accessible', component['name'])
                if status == 'removed' and accessibility.get('from') is not None:
                    add(name, 'no_longer_accessible', component['name'])
                if status == 'added' and component.get('browsable') is True:
                    add(name, 'newly_browsable', component['name'])
                if status == 'removed' and component.get('browsable') is True:
                    add(name, 'no_longer_browsable', component['name'])
        for component in entry.get('changed', []):
            class_info = component.get('class') or {}
            accessibility = component.get('accessibility') or {}
            is_newly_accessible = (accessibility.get('from') is None
                                   and accessibility.get('to') is not None)
            is_no_longer_accessible = (accessibility.get('to') is None
                                       and accessibility.get('from') is not None)
            comp_obj = {'name': component['name']}
            if class_info.get('similarity') is not None:
                comp_obj['similarity'] = class_info['similarity']
            for fkey in ('fields_added', 'fields_removed', 'fields_changed',
                         'inline_classes_added', 'inline_classes_removed',
                         'inline_classes_changed'):
                if class_info.get(fkey):
                    comp_obj[fkey] = class_info[fkey]
            if class_info.get('entrypoint_changed'):
                ep_methods = class_info.get('changed_methods')
                if isinstance(ep_methods, dict) and ep_methods:
                    methods_list = []
                    for mkey in sorted(ep_methods, key=dex_method_key_to_java_sig):
                        mobj = {'name': dex_method_key_to_java_sig(mkey)}
                        if ep_methods[mkey] is not None:
                            mobj['similarity'] = ep_methods[mkey]
                        methods_list.append(mobj)
                    comp_obj['methods_changed'] = methods_list
                add(name, 'entrypoint_changed', comp_obj)
            elif class_info or is_newly_accessible or is_no_longer_accessible:
                add(name, 'changed', comp_obj)
            exported = component.get('exported') or {}
            if exported.get('to') is True:
                add(name, 'newly_exported', component['name'])
            if exported.get('to') is False:
                add(name, 'newly_hidden', component['name'])
            if 'permission' in component:
                add(name, 'permission_changed', component['name'])
            if 'provider_permissions' in component:
                add(name, 'provider_permission_changed', component['name'])
            if 'grant_uri_permissions' in component:
                add(name, 'grant_uri_permissions_changed', component['name'])
            browsable = component.get('browsable') or {}
            if browsable.get('to') is True:
                add(name, 'newly_browsable', component['name'])
            if browsable.get('to') is False:
                add(name, 'no_longer_browsable', component['name'])
            if is_newly_accessible:
                add(name, 'newly_accessible', component['name'])
            if is_no_longer_accessible:
                add(name, 'no_longer_accessible', component['name'])
            if 'intent_filters' in component:
                add(name, 'intent_filter_changed', component['name'])
            if 'path_permission' in component:
                add(name, 'path_permission_changed', component['name'])

    for item in result['uses_permissions']['added']:
        add(item['package'], 'uses_permissions_added', item['permission'])
    for item in result['uses_permissions']['removed']:
        add(item['package'], 'uses_permissions_removed', item['permission'])
    for item in result['protected_broadcasts']['added']:
        add(item['package'], 'protected_broadcasts_added', item['action'])
    for item in result['protected_broadcasts']['removed']:
        add(item['package'], 'protected_broadcasts_removed', item['action'])
    for item in result['unresolved_classes']:
        package = item.get('package')
        if package:
            add(package, 'unresolved_classes', item.get('class'))

    for pkg_name, jdiff in ((bytecode or {}).get('jsb_changes') or {}).items():
        if grouped.get(pkg_name, {}).get('status') in ('added', 'removed'):
            continue
        for sig in jdiff.get('added') or ():
            add(pkg_name, 'jsb_added', sig)
        for sig in jdiff.get('removed') or ():
            add(pkg_name, 'jsb_removed', sig)
        for mobj in jdiff.get('changed') or ():
            add(pkg_name, 'jsb_changed', mobj)

    object_array_keys = {'entrypoint_changed', 'changed', 'jsb_changed'}
    array_keys = {
        'added', 'removed', 'entrypoint_changed', 'changed', 'newly_exported', 'newly_hidden',
        'newly_browsable', 'no_longer_browsable',
        'permission_changed', 'provider_permission_changed', 'grant_uri_permissions_changed',
        'newly_accessible', 'no_longer_accessible',
        'intent_filter_changed', 'path_permission_changed',
        'uses_permissions_added', 'uses_permissions_removed',
        'protected_broadcasts_added', 'protected_broadcasts_removed',
        'unresolved_classes', 'jsb_added', 'jsb_removed', 'jsb_changed',
    }
    pkg_sim_map = (bytecode or {}).get('package_similarity') or {}
    pkg_res_sim_map = (bytecode or {}).get('package_resources_similarity') or {}
    result_packages = []
    for name in sorted(grouped):
        entry = grouped[name]
        # An APK hash change alone is a runtime skip signal, not a finding.
        if entry.get('status') == 'changed' and set(entry) <= {'name', 'status'}:
            continue
        for key in array_keys:
            if key not in entry:
                continue
            if key in object_array_keys:
                by_name = {}
                for obj in entry[key]:
                    cname = obj['name']
                    prev = by_name.get(cname)
                    if prev is None or ('similarity' in obj and 'similarity' not in prev):
                        by_name[cname] = obj
                entry[key] = [by_name[cname] for cname in sorted(by_name)]
            else:
                entry[key] = sorted(set(entry[key]))
        result_packages.append(entry)

    added_packages = []
    removed_packages = []
    changed_packages = []
    for entry in result_packages:
        status = entry.get('status')
        if status == 'added':
            added_packages.append(entry['name'])
        elif status == 'removed':
            removed_packages.append(entry['name'])
        else:
            detail = {'package': entry['name']}
            if entry['name'] in pkg_sim_map:
                detail['similarity'] = pkg_sim_map[entry['name']]
            if entry['name'] in pkg_res_sim_map:
                detail['resources_similarity'] = pkg_res_sim_map[entry['name']]
            for key in ('uses_permissions_added', 'uses_permissions_removed',
                        'protected_broadcasts_added', 'protected_broadcasts_removed',
                        'unresolved_classes', 'jsb_added', 'jsb_removed', 'jsb_changed'):
                if key in entry:
                    detail[key] = entry[key]
            component_keys = array_keys - {
                'uses_permissions_added', 'uses_permissions_removed',
                'protected_broadcasts_added', 'protected_broadcasts_removed',
                'unresolved_classes', 'jsb_added', 'jsb_removed', 'jsb_changed'}
            detail['components'] = {
                key: value for key, value in entry.items() if key in component_keys}
            changed_packages.append(detail)

    return {
        'availability': result['availability'],
        'added': sorted(added_packages),
        'removed': sorted(removed_packages),
        'uid_changed': result['uid_changed'],
        'changed': sorted(changed_packages, key=lambda x: x['package']),
    }


def compute_all_resources_similarity(components_result, baseline, candidate, workers,
                                     progress_cb=None):
    """Compute two-layer resources_similarity & per-file resource diffs for all packages.

    Returns (resources_sim_map, apk_only_packages, pkg_resource_diffs).
    """
    apks_a = collect_apks(baseline)
    apks_b = collect_apks(candidate)
    all_apk_pkgs = sorted(set(apks_a) | set(apks_b))

    apk_changed_pkgs = set()
    pkg_status_map = {}
    if components_result:
        pkgs_sec = components_result.get('packages') or {}
        for item in pkgs_sec.get('added') or []:
            pkg_status_map[item['package']] = 'added'
        for item in pkgs_sec.get('removed') or []:
            pkg_status_map[item['package']] = 'removed'
        for item in pkgs_sec.get('changed') or []:
            pkg_status_map[item['package']] = 'changed'
            if (item.get('apk') or {}).get('changed'):
                apk_changed_pkgs.add(item['package'])

    def compute_one(pkg):
        paths_a = list((apks_a.get(pkg) or {}).values())
        paths_b = list((apks_b.get(pkg) or {}).values())
        if not paths_a and not paths_b:
            return None
        if not paths_a:
            info = resource_similarity.compute_package_resources_diff([], paths_b)
            info['status'] = 'added'
            return info
        if not paths_b:
            info = resource_similarity.compute_package_resources_diff(paths_a, [])
            info['status'] = 'removed'
            return info
        if pkg not in apk_changed_pkgs:
            has_res = resource_similarity.has_package_resources(paths_b)
            return {
                'status': 'unchanged',
                'similarity': 1.0 if has_res else None,
                'arsc_similarity': None,
                'files_similarity': 1.0 if has_res else None,
                'files_total': 0,
                'files_unchanged': 0,
                'files': [],
            }
        info = resource_similarity.compute_package_resources_diff(paths_a, paths_b)
        info['status'] = 'changed'
        return info

    sim_map = {}
    pkg_diffs = {}
    total_res = len(all_apk_pkgs)
    done_res = 0
    with ThreadPoolExecutor(max_workers=max(1, workers)) as executor:
        futures = {executor.submit(compute_one, pkg): pkg for pkg in all_apk_pkgs}
        for future in as_completed(futures):
            pkg = futures[future]
            try:
                info = future.result()
            except Exception:
                info = None
            if info is not None:
                pkg_diffs[pkg] = info
                if info.get('similarity') is not None:
                    sim_map[pkg] = info['similarity']
            done_res += 1
            if progress_cb is not None:
                progress_cb(done_res, total_res, f'Resources diff: {pkg}')
    return sim_map, pkg_status_map, pkg_diffs


def collect_attack_surface_tags(baseline, candidate):
    """Collect component/Binder class descriptors & entrypoint method names for dex_diff.db."""
    component_pkg_descs = set()
    component_entrypoint_names = {}
    for dump in (baseline, candidate):
        for (pkg, comp_type, comp_name), entry in load_component_targets(dump).items():
            cls_name = component_target_class(comp_name, entry['component'])
            if not cls_name:
                continue
            desc = 'L' + cls_name.replace('.', '/') + ';'
            component_pkg_descs.add((pkg, desc))
            eps = COMPONENT_ENTRYPOINTS.get(comp_type)
            if eps:
                component_entrypoint_names.setdefault((pkg, desc), set()).update(eps)

    binder_impl_descs = set()
    binder_aidl_method_names = {}
    for dump in (baseline, candidate):
        aidl_map, _ = load_aidl(dump)
        for blocks in aidl_map.values():
            for (kind, _desc), block in blocks.items():
                if kind != 'java':
                    continue
                impl = block.get('impl')
                if not impl:
                    continue
                dex_desc = 'L' + impl.replace('.', '/') + ';'
                binder_impl_descs.add(dex_desc)
                mnames = binder_aidl_method_names.setdefault(dex_desc, set())
                for sig in block.get('methods') or []:
                    norm = aidl_sig_to_norm(sig)
                    if norm:
                        mnames.add(norm[0])
    return (
        component_pkg_descs,
        binder_impl_descs,
        component_entrypoint_names,
        binder_aidl_method_names,
    )


DEX_PRIMITIVES = {
    'Z': 'boolean', 'B': 'byte', 'S': 'short', 'C': 'char',
    'I': 'int', 'J': 'long', 'F': 'float', 'D': 'double', 'V': 'void',
}


def dex_type_to_java(desc):
    desc = (desc or '').strip()
    dims = 0
    while desc.startswith('['):
        dims += 1
        desc = desc[1:]
    if desc in DEX_PRIMITIVES:
        base = DEX_PRIMITIVES[desc]
    elif desc.startswith('L') and desc.endswith(';'):
        base = desc[1:-1].replace('/', '.').replace('$', '.')
    else:
        base = desc.replace('/', '.').replace('$', '.')
    return base + '[]' * dims


def dex_method_key_to_norm(key):
    if not key or '(' not in key or ')' not in key:
        return None
    name, rest = key.split('(', 1)
    params_raw, ret_raw = rest.rsplit(')', 1)
    params = tuple(dex_type_to_java(p) for p in params_raw.split(',') if p.strip())
    return name.strip(), params, dex_type_to_java(ret_raw)


def dex_method_key_to_java_sig(key):
    norm = dex_method_key_to_norm(key)
    if not norm:
        return key
    name, params, ret = norm
    return f"{name}({', '.join(params)}):{ret}"


def strip_generics(text):
    out = []
    depth = 0
    for ch in text:
        if ch == '<':
            depth += 1
        elif ch == '>':
            if depth > 0:
                depth -= 1
        elif depth == 0:
            out.append(ch)
    return ''.join(out)


def aidl_sig_to_norm(sig):
    if not sig or '(' not in sig or '):' not in sig:
        return None
    clean = strip_generics(sig.strip())
    left, rest = clean.split('(', 1)
    params_raw, ret_raw = rest.rsplit('):', 1)
    name = left.rsplit('.', 1)[-1].strip()
    params = []
    for item in params_raw.split(','):
        part = item.strip()
        if not part:
            continue
        if part.endswith('...'):
            part = part[:-3].strip() + '[]'
        params.append(part.replace('$', '.'))
    ret = ret_raw.strip().replace('$', '.')
    return name, tuple(params), ret


def merge_services(old, bytecode, baseline, candidate):
    maps = bytecode_class_maps(bytecode, 'binder_impl')
    aidl_a, _ = load_aidl(baseline)
    aidl_b, _ = load_aidl(candidate)

    def block_of(aidl, service, kind, descriptor):
        return aidl.get(service, {}).get((kind, descriptor)) or {}

    def methods_of(aidl, service, kind, descriptor):
        return list(block_of(aidl, service, kind, descriptor).get('methods') or [])

    def impl_info(impl):
        info = class_status(impl, maps)
        if not info:
            return 'unchanged', None, None, None, [], {}
        status = info.get('status') or 'unchanged'
        fields = {
            fkey: info[fkey]
            for fkey in ('fields_added', 'fields_removed', 'fields_changed',
                         'inline_classes_added', 'inline_classes_removed',
                         'inline_classes_changed')
            if info.get(fkey)
        }
        return (
            'body_changed' if status == 'changed' else status,
            info.get('enclosing'),
            info.get('super'),
            info.get('similarity'),
            info.get('changed_methods') or [],
            fields,
        )

    def matched_changed_methods(service, kind, descriptor, impl):
        if kind != 'java' or not impl:
            return []
        status, _enclosing, _super, _similarity, dex_methods, _fields = impl_info(impl)
        if status != 'body_changed' or not dex_methods:
            return []
        dex_norm = {}
        if isinstance(dex_methods, dict):
            items = dex_methods.items()
        else:
            items = ((key, None) for key in dex_methods)
        for key, sim in items:
            norm = dex_method_key_to_norm(key)
            if not norm:
                continue
            if norm not in dex_norm or (sim is not None and dex_norm[norm] is None):
                dex_norm[norm] = sim
        if not dex_norm:
            return []
        common = sorted(set(methods_of(aidl_a, service, kind, descriptor))
                        & set(methods_of(aidl_b, service, kind, descriptor)))
        matched = []
        for sig in common:
            norm = aidl_sig_to_norm(sig)
            if norm in dex_norm:
                obj = {'name': sig}
                if dex_norm[norm] is not None:
                    obj['similarity'] = dex_norm[norm]
                matched.append(obj)
        return matched

    so_hash_cache = {}

    def so_hash(dump_root, rel_path):
        cache_key = (dump_root, rel_path)
        if cache_key not in so_hash_cache:
            target = dump_root / rel_path
            if target.is_file():
                try:
                    so_hash_cache[cache_key] = sha256_file(target)
                except OSError:
                    so_hash_cache[cache_key] = None
            else:
                so_hash_cache[cache_key] = None
        return so_hash_cache[cache_key]

    def changed_native_sos(service, descriptor):
        sos_a = set(block_of(aidl_a, service, 'native', descriptor).get('so') or [])
        sos_b = set(block_of(aidl_b, service, 'native', descriptor).get('so') or [])
        changed = []
        for rel_path in sorted(sos_a & sos_b):
            ha = so_hash(baseline, rel_path)
            hb = so_hash(candidate, rel_path)
            if ha and hb and ha != hb:
                changed.append(rel_path)
        return changed

    def entry(service, kind, descriptor, impl, old=None, added=None, removed=None,
              changed=None, so_changed=None):
        item = {'name': service, 'type': kind, 'descriptor': descriptor}
        if impl:
            status, enclosing, super_cls, similarity, _dex_methods, impl_fields = impl_info(impl)
            impl_obj = {'name': impl}
            if old and old != impl:
                impl_obj['old'] = old
            impl_obj['status'] = status
            if enclosing:
                impl_obj['enclosing'] = enclosing
            if super_cls:
                impl_obj['super'] = super_cls
            if status == 'body_changed' and similarity is not None:
                impl_obj['similarity'] = similarity
            if status == 'body_changed' and impl_fields:
                impl_obj.update(impl_fields)
            item['impl'] = impl_obj
        if added:
            item['methods_added'] = added
        if removed:
            item['methods_removed'] = removed
        if changed:
            item['methods_changed'] = changed
        if so_changed:
            item['so_changed'] = so_changed
        return item

    result = {
        'availability': old['availability'],
        'added': [],
        'removed': [],
        'newly_accessible': [],
        'newly_blocked': [],
        'unresolved_classes': list(((bytecode or {}).get('binder_impl') or {}).get('unresolved') or []),
    }

    added_services = {item['name'] for item in old['services']['added']}
    removed_services = {item['name'] for item in old['services']['removed']}
    result['added'] = sorted(added_services)
    result['removed'] = sorted(removed_services)
    changed_entries = []
    result['newly_accessible'] = sorted({
        item['name'] for item in old['services']['accessibility_changed']
        if item.get('to') is True})
    result['newly_blocked'] = sorted({
        item['name'] for item in old['services']['accessibility_changed']
        if item.get('to') is False})

    seen_interfaces = set()
    for item in old['interfaces']['added']:
        if item['service'] in added_services:
            continue
        name, kind, descriptor = item['service'], item['kind'], item['descriptor']
        block = block_of(aidl_b, name, kind, descriptor)
        changed_entries.append(entry(
            name, kind, descriptor, block.get('impl') or item.get('impl'),
            added=methods_of(aidl_b, name, kind, descriptor)))
        seen_interfaces.add((name, kind, descriptor))
    for item in old['interfaces']['removed']:
        if item['service'] in removed_services:
            continue
        name, kind, descriptor = item['service'], item['kind'], item['descriptor']
        block = block_of(aidl_a, name, kind, descriptor)
        changed_entries.append(entry(
            name, kind, descriptor, block.get('impl') or item.get('impl'),
            removed=methods_of(aidl_a, name, kind, descriptor)))
        seen_interfaces.add((name, kind, descriptor))
    for item in old['interfaces']['changed']:
        name, kind, descriptor = item['service'], item['kind'], item['descriptor']
        candidate_impl = block_of(aidl_b, name, kind, descriptor).get('impl')
        baseline_impl = block_of(aidl_a, name, kind, descriptor).get('impl')
        if isinstance(item.get('impl'), dict):
            baseline_impl = item['impl'].get('from') or baseline_impl
            candidate_impl = item['impl'].get('to') or candidate_impl
        changed_entry = entry(
            name, kind, descriptor, candidate_impl, old=baseline_impl,
            added=item.get('methods_added') or None,
            removed=item.get('methods_removed') or None,
            changed=matched_changed_methods(name, kind, descriptor, candidate_impl) or None,
            so_changed=changed_native_sos(name, descriptor) if kind == 'native' else None)
        if isinstance(item.get('so'), dict):
            changed_entry['so'] = {
                'value': item['so'].get('to'), 'old': item['so'].get('from')}
        if isinstance(item.get('backend'), dict):
            changed_entry['backend'] = {
                'value': item['backend'].get('to'), 'old': item['backend'].get('from')}
        changed_entries.append(changed_entry)
        seen_interfaces.add((name, kind, descriptor))

    if old['availability'].get('aidl'):
        for name in sorted(set(aidl_a) & set(aidl_b)):
            if name in added_services or name in removed_services:
                continue
            blocks_a = aidl_a[name]
            blocks_b = aidl_b[name]
            for key in sorted(set(blocks_a) & set(blocks_b)):
                kind, descriptor = key
                if (name, kind, descriptor) in seen_interfaces:
                    continue
                if kind == 'java':
                    impl = blocks_b[key].get('impl')
                    if impl and impl_info(impl)[0] == 'body_changed':
                        changed_entries.append(entry(
                            name, kind, descriptor, impl,
                            changed=matched_changed_methods(name, kind, descriptor, impl) or None))
                        seen_interfaces.add((name, kind, descriptor))
                elif kind == 'native':
                    native_sos = changed_native_sos(name, descriptor)
                    if native_sos:
                        changed_entries.append(entry(
                            name, kind, descriptor, None, so_changed=native_sos))
                        seen_interfaces.add((name, kind, descriptor))

    result['changed'] = sorted(changed_entries, key=lambda x: (x['name'], x['descriptor']))
    return result


# --------------------------------------------------------------------------- #
# CLI
# --------------------------------------------------------------------------- #

def write_json(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(path.name + '.tmp')
    with temporary.open('w', encoding='utf-8') as handle:
        json.dump(data, handle, ensure_ascii=False, indent=2)
        handle.write('\n')
    os.replace(temporary, path)


_OFFLINE_ALLOWED_MISSING = frozenset((
    'service_list.txt',
    'accessible_services.txt',
    'permissions/permissions.txt',
))


def load_dump_metadata(dump):
    """Load <dump>/metadata.json if present, else return None."""
    data = load_json(dump / 'metadata.json')
    return data if isinstance(data, dict) else None


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog='ase_diff',
        description='Compare two ASE dump directories and write diff.json.')
    parser.add_argument('baseline', help='baseline (old) ASE dump directory')
    parser.add_argument('candidate', help='candidate (new) ASE dump directory')
    parser.add_argument('-o', '--output',
                        help='output path (default: <candidate>/diff.json)')
    parser.add_argument('--workers', type=int, default=8,
                        help='hashing worker threads (default: 8)')
    parser.add_argument('--quiet', action='store_true', help='do not print the summary')
    parser.add_argument('--ignore-missing', action='store_true',
                        help='continue when one side is missing required artifacts '
                             '(affected sections are marked unavailable)')
    args = parser.parse_args(argv)

    baseline = Path(os.path.expanduser(args.baseline)).resolve()
    candidate = Path(os.path.expanduser(args.candidate)).resolve()
    for label, path in (('baseline', baseline), ('candidate', candidate)):
        if not path.is_dir():
            parser.error(f'{label} is not a directory: {path}')

    output = Path(os.path.expanduser(args.output)).resolve() if args.output \
        else candidate / 'diff.json'

    meta_a = load_dump_metadata(baseline)
    meta_b = load_dump_metadata(candidate)
    source_a = (meta_a or {}).get('source')
    source_b = (meta_b or {}).get('source')
    side_is_offline = {
        'baseline': source_a == 'offline_rom',
        'candidate': source_b == 'offline_rom',
    }

    files_info = {'baseline': str(baseline), 'candidate': str(candidate)}
    if source_a:
        files_info['baseline_source'] = source_a
    if source_b:
        files_info['candidate_source'] = source_b

    report = {
        'schema_version': 5,
        'generated_at': datetime.now().astimezone().isoformat(timespec='seconds'),
        'files': files_info,
    }

    dex_missing = []
    for side, dump in (('baseline', baseline), ('candidate', candidate)):
        issue = artifact_issue(dump, 'dex', 'dex_index.db')
        if issue:
            dex_missing.append((side, dump, issue))
    if dex_missing:
        print('error: dex_index.db is required on both sides and cannot be skipped '
              'with --ignore-missing:', file=sys.stderr)
        for side, dump, issue in dex_missing:
            print(f'  {side}: {dump / "dex_index.db"} ({issue})', file=sys.stderr)
            print(f'    run: ./run.sh "{dump}" --dex-export', file=sys.stderr)
        return 2

    missing = []
    for section in SECTIONS:
        for side, dump in (('baseline', baseline), ('candidate', candidate)):
            for issue in section_missing(dump, section):
                missing.append({'section': section, 'side': side, **issue})
    for side, dump in (('baseline', baseline), ('candidate', candidate)):
        if not (dump / 'permissions' / 'permissions.txt').is_file():
            missing.append({'section': 'permissions', 'side': side,
                            'artifact': 'permissions/permissions.txt',
                            'reason': 'file missing'})

    side_dumps = {'baseline': baseline, 'candidate': candidate}
    blocking_missing = [
        item for item in missing
        if not (
            side_is_offline.get(item.get('side'))
            and (
                item.get('artifact') in _OFFLINE_ALLOWED_MISSING
                or (
                    item.get('artifact') == 'apex'
                    and item.get('reason') == 'directory is empty'
                    and not load_apex_index(side_dumps[item['side']])
                )
            )
        )
    ]
    if blocking_missing and not args.ignore_missing:
        print('error: missing ASE artifacts, aborting '
              '(use --ignore-missing to continue):', file=sys.stderr)
        for item in blocking_missing:
            print(f"  {item['side']}: {item['section']}: "
                  f"{item['artifact']} ({item['reason']})", file=sys.stderr)
        return 2
    if missing:
        report['missing_artifacts'] = missing

    progress = (
        None if args.quiet
        else (lambda now, total, msg: show_progress(
            now, total, msg, non_tty_interval=max(1, total // 20)))
    )

    components_result = diff_components(baseline, candidate, args.workers, progress_cb=progress)
    services_result = diff_services(baseline, candidate)

    resources_sim_map, apk_pkg_status, pkg_resource_diffs = compute_all_resources_similarity(
        components_result, baseline, candidate, args.workers, progress_cb=progress)
    resource_diff_path = candidate / 'resource_diff.db'
    resource_diff_summary = resource_diff_db.write_resource_diff_db(
        baseline, candidate, resource_diff_path, pkg_resource_diffs)
    sys_cfg_diff_path = candidate / 'system_config.diff'
    sys_cfg_summary = system_config_diff.build_system_config_diff(
        baseline, candidate, sys_cfg_diff_path)
    comp_tags, binder_tags, comp_eps, binder_eps = collect_attack_surface_tags(
        baseline, candidate)
    dex_diff_path = candidate / 'dex_diff.db'
    dex_diff_summary = dex_diff_db.build_dex_diff_db(
        baseline, candidate, dex_diff_path,
        resources_sim_map=resources_sim_map,
        apk_only_packages=apk_pkg_status,
        component_pkg_descs=comp_tags,
        binder_impl_descs=binder_tags,
        component_entrypoint_names=comp_eps,
        binder_aidl_method_names=binder_eps,
        progress_cb=progress,
    )

    diff_db = dex_diff_db.DexDiffDbReader(dex_diff_path)
    try:
        bytecode = diff_bytecode(
            baseline, candidate, components_result, diff_db, progress_cb=progress)
    finally:
        diff_db.close()

    report['packages'] = merge_components(components_result, bytecode, baseline, candidate)
    report['permissions'] = diff_permission_definitions(baseline, candidate)
    report['binder'] = merge_services(services_result, bytecode, baseline, candidate)
    report['apex'] = diff_apex(baseline, candidate)

    write_json(output, report)

    if not args.quiet:
        print(f'ASE image diff')
        print(f'  baseline:  {baseline}')
        print(f'  candidate: {candidate}')
        if not components_result['availability']['available']:
            print('  components: unavailable, skipped (missing artifacts)')
        else:
            component_summary = components_result['summary']
            packages = component_summary['packages']
            components = component_summary['components']
            entrypoint_changed_components = sum(
                len((package.get('components') or {}).get('entrypoint_changed') or [])
                for package in report['packages']['changed'])
            changed_components = sum(
                len((package.get('components') or {}).get('changed') or [])
                for package in report['packages']['changed'])
            print(f"  packages:  {packages['baseline']} -> {packages['candidate']} "
                  f"(+{packages['added']} / -{packages['removed']})")
            print(f"  components:{components['baseline']} -> {components['candidate']} "
                  f"(+{components['added']} / -{components['removed']})")
            print(f"  entrypoint changed: {entrypoint_changed_components}")
            print(f"  changed components: {changed_components}")
            print(f"  newly exported:   {components['newly_exported']}")
            print(f"  newly accessible: {components['newly_accessible']}")
            print(f"  intent filters changed: {components['intent_filter_changed']}")
            print(f"  uses-permissions:      +{components['uses_permissions_added']} "
                  f"/ -{components['uses_permissions_removed']}")
            print(f"  protected-broadcasts:  +{components['protected_broadcasts_added']} "
                  f"/ -{components['protected_broadcasts_removed']}")

        permissions = report['permissions']
        if not permissions['available']:
            print('  permissions: unavailable, skipped (missing artifacts)')
        else:
            definitions = permissions['definitions']
            print(f"  permissions: +{len(definitions['added'])} "
                  f"/ -{len(definitions['removed'])} "
                  f"/ ~{len(definitions['changed'])}")

        binder = report['binder']
        availability = binder['availability']
        if not availability['registry']:
            print('  services: unavailable, skipped (missing artifacts)')
        else:
            print(f"  services:  +{len(binder['added'])} / -{len(binder['removed'])}")
        if availability['accessibility']:
            print(f"  newly accessible services: {len(binder['newly_accessible'])} "
                  f"/ newly blocked: {len(binder['newly_blocked'])}")
        else:
            print('  accessibility: unavailable on one side, skipped')
        if availability['aidl']:
            print(f"  changed interfaces: {len(binder['changed'])}")
        else:
            print('  AIDL: unavailable on one side, skipped')

        if not report['apex']['availability']['available']:
            print('  apex: unavailable, skipped (missing artifacts)')
        else:
            apex = report['apex']['apex']
            print(f"  apex:      +{len(apex['added'])} / -{len(apex['removed'])}")

        if bytecode.get('available'):
            components = bytecode.get('components') or {}
            binder_impl = bytecode.get('binder_impl') or {}
            print(f"  class diff: components {components.get('changed_count', 0)} changed "
                  f"(+{components.get('added_count', 0)} / -{components.get('removed_count', 0)}) "
                  f"/ {components.get('resolved', 0)} resolved; "
                  f"binder impl {binder_impl.get('changed_count', 0)} changed "
                  f"(+{binder_impl.get('added_count', 0)} / -{binder_impl.get('removed_count', 0)}) "
                  f"/ {binder_impl.get('resolved', 0)} resolved")
        else:
            print(f"  class diff: unavailable ({bytecode.get('error', '')})")
        print(f'  dex diff db: {dex_diff_path} '
              f'(packages={dex_diff_summary["packages"]}, '
              f'changed={dex_diff_summary["changed_packages"]}, '
              f'classes={dex_diff_summary["classes_written"]}, '
              f'methods={dex_diff_summary["methods_written"]}, '
              f'fields={dex_diff_summary["fields_written"]}, '
              f'inline_classes={dex_diff_summary["inline_classes_written"]})')
        print(f'  resource diff db: {resource_diff_path} '
              f'(packages={resource_diff_summary["packages"]}, '
              f'changed={resource_diff_summary["changed_packages"]}, '
              f'files={resource_diff_summary["resource_files_written"]})')
        print(f'  system config diff: {sys_cfg_diff_path} '
              f'(+{sys_cfg_summary["files_added"]} / '
              f'-{sys_cfg_summary["files_removed"]} / '
              f'~{sys_cfg_summary["files_changed"]} files, '
              f'{sys_cfg_summary["total_lines"]} lines)')
        print(f'  wrote: {output}')

    return 0


if __name__ == '__main__':
    sys.exit(main())
