import os
import sys
import re
import json
import copy
import argparse
import logging
import subprocess
import xml.etree.ElementTree as ET
from collections import namedtuple
from datetime import datetime

logging.basicConfig(level=logging.INFO, format='%(message)s')
logger = logging.getLogger('collect')

CommandResult = namedtuple('CommandResult', ['returncode', 'stdout', 'stderr'])

settings_table = ['global', 'system', 'secure']

ASE_PACKAGE = 'net.wrlu.ase'
ASE_PROVIDER_URI = 'content://net.wrlu.ase.probe/binder_service'
ASE_PROJECT_DIR = os.path.normpath(os.path.join(
    os.path.dirname(os.path.abspath(__file__)), '..', 'AttackSurfaceExplorer'))
PREBUILT_ASE_APK = os.path.normpath(os.path.join(ASE_PROJECT_DIR, 'app-release.apk'))
BUILT_ASE_APK = os.path.normpath(os.path.join(
    ASE_PROJECT_DIR, 'app', 'build', 'outputs', 'apk', 'release', 'app-release.apk'))
ASE_SOURCE_PATHS = [
    os.path.join(ASE_PROJECT_DIR, 'app', 'src'),
    os.path.join(ASE_PROJECT_DIR, 'app', 'build.gradle.kts'),
    os.path.join(ASE_PROJECT_DIR, 'build.gradle.kts'),
    os.path.join(ASE_PROJECT_DIR, 'settings.gradle.kts'),
    os.path.join(ASE_PROJECT_DIR, 'gradle'),
]


def run_command(cmds, cwd='.'):
    try:
        result = subprocess.run(cmds, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                cwd=cwd, check=False)
        return CommandResult(result.returncode, result.stdout, result.stderr)
    except FileNotFoundError:
        logger.error('Command not found: %s', cmds[0])
        return CommandResult(127, b'', b'command not found')


class AdbDevice:
    def __init__(self, serial, status='device'):
        self.serial = serial
        self.status = status
        self._root_status = None
        self._fingerprint = None

    def _run(self, *args, cwd='.'):
        return run_command(['adb', '-s', self.serial, *args], cwd=cwd)

    def shell(self, *cmd):
        return self._run('shell', *cmd).stdout

    def shell_su(self, *cmd):
        return self._run('shell', 'su', '-c', ' '.join(cmd)).stdout

    def shell_with_root(self, *cmd):
        if self.root_status == 'su_root':
            return self.shell_su(*cmd)
        return self.shell(*cmd)

    def is_dir(self, remote_path):
        res = self.shell('[', '-d', remote_path, ']', '&&', 'echo', '1')
        return res.strip() == b'1'

    def pull(self, remote, dest_name=None, cwd='.', warn=True):
        args = ['pull', remote]
        if dest_name:
            args.append(dest_name)
        r = self._run(*args, cwd=cwd)
        if r.returncode != 0 and warn:
            details = r.stderr.decode('utf-8', errors='replace').strip()
            if not details:
                details = r.stdout.decode('utf-8', errors='replace').strip()
            if sys.stderr.isatty():
                sys.stderr.write('\n')
                sys.stderr.flush()
            logger.warning('%s', details if details else f'adb pull failed: {remote}: Unknown reason')
        return r.returncode == 0

    def root(self):
        return self._run('root')

    def install(self, apk, replace=True, grant=True):
        args = ['install']
        if replace:
            args.append('-r')
        if grant:
            args.append('-g')
        args.append(apk)
        return self._run(*args)

    def whoami(self):
        return self.shell('whoami').decode('ascii').strip()

    def get_prop(self, name):
        return self.shell('getprop', name).decode('ascii').strip()

    @property
    def root_status(self):
        if self._root_status is None:
            self.root()
            if self.whoami() == 'root':
                self._root_status = 'adb_root'
            elif self.shell_su('whoami').decode('ascii').strip() == 'root':
                self._root_status = 'su_root'
            else:
                self._root_status = 'shell'
        return self._root_status

    @property
    def build_fingerprint(self):
        if self._fingerprint is None:
            self._fingerprint = self.get_prop('ro.build.fingerprint')
        return self._fingerprint


def list_adb_devices():
    output = run_command(['adb', 'devices']).stdout.decode('ascii')
    devices = []
    for line in output.split('\n'):
        line = line.strip()
        if '\t' in line:
            parts = line.split('\t')
            serial, status = parts[0], parts[1]
            dev = AdbDevice(serial, status)
            if status == 'device':
                dev._fingerprint = dev.get_prop('ro.build.fingerprint')
                _ = dev.root_status
            else:
                dev._fingerprint = 'unknown'
                dev._root_status = 'unknown'
            devices.append(dev)
    return devices


def select_device(pre_select_serial=None):
    devices = list_adb_devices()
    if not devices:
        logger.error('No adb devices found.')
        return None

    if pre_select_serial:
        for dev in devices:
            if dev.serial == pre_select_serial:
                if dev.status != 'device':
                    logger.warning('Device not available, status is: %s', dev.status)
                    return None
                if dev.root_status == 'shell':
                    logger.warning('Non-root device, can only dump less binaries & libraries due to permission issue.')
                return dev
        logger.error('Device %s not found.', pre_select_serial)
        return None

    logger.info('Please select an adb device:')
    for i, dev in enumerate(devices, 1):
        if dev.status == 'device':
            logger.info('%d => %s\t%s\t%s', i, dev.serial, dev.build_fingerprint, dev.root_status)
        else:
            logger.info('%d => %s\t%s', i, dev.serial, dev.status)

    try:
        select = int(input())
    except (ValueError, EOFError):
        logger.error('Invalid selection.')
        return None
    logger.info('You select device on line %d', select)
    if select < 1 or select > len(devices):
        logger.error('Out of range.')
        return None
    dev = devices[select - 1]
    if dev.status != 'device':
        logger.warning('Device not available, status is: %s', dev.status)
        return None
    if dev.root_status == 'shell':
        logger.warning('Non-root device, can only dump less binaries & libraries due to permission issue.')
    return dev


def list_packages(device, scope='all'):
    args = ['pm', 'list', 'packages', '--user', '0', '-f', '-U']
    if scope == 'system':
        args.append('-s')
    elif scope == 'third':
        args.append('-3')
    return device.shell(*args).decode('ascii')


def parse_pm_list(output, with_uid=False):
    items = []
    for line in output.split('\n'):
        line = line.strip().removeprefix('package:')
        if with_uid:
            if '=' in line and ' ' in line:
                path = line[:line.rindex('=')]
                rest = line[line.rindex('=') + 1:]
                name = rest[:rest.rindex(' ')]
                uid = rest[rest.rindex(' ') + 1:].removeprefix('uid:')
                if ',' in uid:
                    uid = uid.split(',')[0]
                items.append({'package_name': name, 'path': path, 'uid': uid})
        else:
            if '=' in line:
                path = line[:line.rindex('=')]
                name = line[line.rindex('=') + 1:]
                items.append({'apex_name': name, 'path': path})
    return items


def dump_apk_folder(device, package, workspace):
    apk_folder = package['path'][:package['path'].rindex('/')]
    if package['package_name'] == 'com.miui.rom':
        apk_folder = '/system_ext/framework'
    dest_dir = os.path.join(workspace, 'packages', package['package_name'])
    os.makedirs(dest_dir, exist_ok=True)
    file_list = device.shell('ls', '-1', apk_folder).decode('ascii', 'ignore').strip()
    for filename in file_list.split('\n'):
        filename = filename.strip()
        if not filename:
            continue
        if 'auto_generated_rro' in filename:
            continue
        if filename == 'oat':
            continue
        if filename == 'app.metadata':
            continue
        if filename.endswith('.digests'):
            continue
        device.pull(apk_folder + '/' + filename, filename, cwd=dest_dir)


def dump_extra_framework_jars(device, workspace):
    """Pull shared framework JARs/APKs from non-system partitions into packages/android/."""
    dest_dir = os.path.join(workspace, 'packages', 'android')
    os.makedirs(dest_dir, exist_ok=True)
    for part in ('system_ext', 'product', 'vendor', 'odm'):
        fw_dir = f'/{part}/framework'
        if not device.is_dir(fw_dir):
            continue
        file_list = device.shell('ls', '-1', fw_dir).decode('ascii', 'ignore').strip()
        for filename in file_list.split('\n'):
            filename = filename.strip()
            if not filename or not filename.lower().endswith(('.jar', '.apk')):
                continue
            if 'auto_generated_rro' in filename:
                continue
            if os.path.exists(os.path.join(dest_dir, filename)):
                continue
            device.pull(f'{fw_dir}/{filename}', filename, cwd=dest_dir, warn=False)


def get_apex_mount_info(device):
    """Parse active APEX mounts and apex-info-list.xml from device."""
    mounted_paths = set()
    try:
        proc_mounts = device.shell('cat', '/proc/mounts').decode('utf-8', 'ignore')
        for line in proc_mounts.strip().split('\n'):
            parts = line.split()
            if len(parts) >= 2 and parts[1].startswith('/apex/'):
                p = parts[1]
                if p != '/apex/apex-info-list.xml':
                    mounted_paths.add(p)
    except Exception:
        pass

    path_map = {}
    module_map = {}
    try:
        xml_out = device.shell('cat', '/apex/apex-info-list.xml').decode('utf-8', 'ignore')
        if xml_out.strip().startswith('<?xml') or '<apex-info-list>' in xml_out:
            root = ET.fromstring(xml_out)
            for info in root.findall('apex-info'):
                if info.get('isActive') == 'true':
                    mname = info.get('moduleName')
                    vcode = info.get('versionCode')
                    mpath = info.get('modulePath')
                    prepath = info.get('preinstalledModulePath')

                    actual_mount = None
                    cands = [f'/apex/{mname}', f'/apex/{mname}@{vcode}']
                    for c in cands:
                        if c in mounted_paths:
                            actual_mount = c
                            break
                    if not actual_mount:
                        for mp in mounted_paths:
                            if mp == f'/apex/{mname}' or mp.startswith(f'/apex/{mname}@'):
                                actual_mount = mp
                                break
                    if not actual_mount:
                        actual_mount = f'/apex/{mname}'

                    module_map[mname] = actual_mount
                    if mpath:
                        path_map[mpath] = actual_mount
                    if prepath:
                        path_map[prepath] = actual_mount
    except Exception:
        pass

    mount_by_name = {}
    for mp in mounted_paths:
        name = mp[len('/apex/'):]
        mount_by_name[name] = mp
        if '@' in name:
            base_name = name.split('@')[0]
            if base_name not in mount_by_name:
                mount_by_name[base_name] = mp

    return {
        'path_map': path_map,
        'module_map': module_map,
        'mount_by_name': mount_by_name,
        'mounted_paths': mounted_paths,
    }


def resolve_mounted_apex_path(apex, mount_info):
    """Resolve the actual mounted directory under /apex for a given APEX entry."""
    name = apex.get('apex_name', '')
    path = apex.get('path', '')

    path_map = mount_info.get('path_map', {})
    module_map = mount_info.get('module_map', {})
    mount_by_name = mount_info.get('mount_by_name', {})

    # 1. Exact match from xml modulePath or preinstalledModulePath
    if path and path in path_map:
        return path_map[path]

    # 2. Match from xml moduleName
    if name and name in module_map:
        return module_map[name]

    # 3. Direct match in mount_by_name
    if name and name in mount_by_name:
        return mount_by_name[name]

    # 4. Extract base name from apex file path
    base = ''
    if path:
        base = os.path.basename(path).split('@')[0]
        for ext in ('.decompressed.apex', '.decompressed.capex', '.apex', '.capex'):
            if base.endswith(ext):
                base = base[:-len(ext)]
                break
        if base in module_map:
            return module_map[base]
        if base in mount_by_name:
            return mount_by_name[base]

    # 5. Transform name variants (e.g. com.google.android.* -> com.android.*)
    candidates = [name]
    if base:
        candidates.append(base)
    if name.startswith('com.google.android.'):
        candidates.append('com.android.' + name[len('com.google.android.'):])
    if name.startswith('com.google.'):
        candidates.append(name[len('com.google.'):])
        candidates.append('com.' + name[len('com.google.'):])

    for c in list(candidates):
        c_stripped = re.sub(r'[\d\-_]+$', '', c)
        if c_stripped and c_stripped != c:
            candidates.append(c_stripped)

    for c in candidates:
        if c in module_map:
            return module_map[c]
        if c in mount_by_name:
            return mount_by_name[c]

    # 6. Prefix match against mounted directories
    for c in candidates:
        for mname, mp in mount_by_name.items():
            if mname.startswith(c) or c.startswith(mname):
                return mp

    return '/apex/' + name


def dump_apex_folder(device, apex, workspace, mount_info=None):
    if mount_info is None:
        mount_info = get_apex_mount_info(device)
    mounted_apex_path = resolve_mounted_apex_path(apex, mount_info)
    apex_dir = os.path.join(workspace, 'apex')
    ok = device.pull(mounted_apex_path, apex['apex_name'], cwd=apex_dir)
    mounted_name = os.path.basename(mounted_apex_path).split('@')[0]
    if ok and mounted_name and mounted_name != apex['apex_name']:
        link_path = os.path.join(apex_dir, mounted_name)
        if not os.path.exists(link_path):
            try:
                os.symlink(apex['apex_name'], link_path)
            except OSError:
                pass
    return ok


def dump_readable_files(device, remote_path, local_dest):
    """Fallback for directories where direct adb pull failed or was partial due to permissions.

    Enumerates readable files (including subdirectories) and pulls them
    preserving relative directory structure.
    """
    os.makedirs(local_dest, exist_ok=True)
    # Enumerate arbitrarily deep regular files; the previous fixed three-level glob missed
    # deeper entries. Unreadable files simply fail pull() and are skipped.
    cmd = f'find {remote_path} -type f 2>/dev/null'
    out = device.shell(cmd).decode('ascii', errors='ignore').strip()
    if not out:
        return 0
    files = [line.strip() for line in out.splitlines() if line.strip()]
    pulled_count = 0
    remote_prefix = remote_path.rstrip('/') + '/'
    for f in files:
        if not f.startswith(remote_prefix):
            continue
        rel_f = f[len(remote_prefix):]
        dest_file = os.path.join(local_dest, rel_f)
        if os.path.exists(dest_file):
            continue
        os.makedirs(os.path.dirname(dest_file), exist_ok=True)
        if device.pull(f, dest_name=os.path.basename(dest_file), cwd=os.path.dirname(dest_file), warn=False):
            pulled_count += 1
    return pulled_count


def dump_binary_folder(device, remote_path, partition, workspace, sub_dir):
    remote_path = remote_path.rstrip('/')
    if not device.is_dir(remote_path):
        return

    partition_dir = os.path.join(workspace, partition)
    local_dest = os.path.join(partition_dir, sub_dir)
    os.makedirs(partition_dir, exist_ok=True)

    ok = False
    if device.root_status == 'su_root':
        # su_root: use su to copy to /data/local/tmp (ext4/f2fs supports symlinks, unlike /sdcard)
        tmp_dir = f'/data/local/tmp/.dump_android_script/{partition}_{sub_dir}'
        device.shell_su('rm', '-rf', tmp_dir)
        device.shell_su('mkdir', '-p', tmp_dir)
        device.shell_su('cp', '-a', f'{remote_path}/.', tmp_dir)
        device.shell_su('chmod', '-R', '777', tmp_dir)
        ok = device.pull(tmp_dir, dest_name=sub_dir, cwd=partition_dir, warn=False)
        device.shell_su('rm', '-rf', tmp_dir)

    if not ok:
        ok = device.pull(remote_path, dest_name=sub_dir, cwd=partition_dir, warn=False)

    # Universal tolerance for restricted directories across all folders:
    # If direct pull failed or missed files due to permission/SELinux restrictions,
    # enumerate and pull all remaining readable files.
    dump_readable_files(device, remote_path, local_dest)


def dump_binary_folder_directly(device, binary_path, workspace, sub_dir):
    device.pull(binary_path, cwd=os.path.join(workspace, sub_dir), warn=False)


def dump_selinux_policy(device, workspace):
    selinux_dir = os.path.join(workspace, 'selinux')
    os.makedirs(selinux_dir, exist_ok=True)
    device.pull('/sys/fs/selinux/policy', cwd=selinux_dir)
    link_if_exists(os.path.join(workspace, 'system', 'etc', 'selinux'),
                   os.path.join(selinux_dir, 'selinux'))


def dump_permissions_policy_xml(device, workspace):
    perms_dir = os.path.join(workspace, 'permissions')
    os.makedirs(perms_dir, exist_ok=True)
    for part, name in [('system', 'system_permissions'),
                       ('system_ext', 'system_ext_permissions'),
                       ('product', 'product_permissions'),
                       ('vendor', 'vendor_permissions')]:
        link_if_exists(os.path.join(workspace, part, 'etc', 'permissions'),
                       os.path.join(perms_dir, name))


_REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _REPO_ROOT not in sys.path:
    sys.path.insert(0, _REPO_ROOT)

from common.progress import show_progress as _show_progress


def show_progress(now, total, msg):
    _show_progress(now, total, msg, log_fn=logger.info)


def gen_jadx_project_file(packages_dir):
    template = {"projectVersion": 1, "files": []}
    for package in os.listdir(packages_dir):
        if 'auto_generated_rro_product' in package:
            continue
        package_dir = os.path.join(packages_dir, package)
        if os.path.isdir(package_dir):
            jadx_file = os.path.join(package_dir, package + '.jadx')
            content = copy.deepcopy(template)
            for file in os.listdir(package_dir):
                full = os.path.join(package_dir, file)
                if 'auto_generated_rro_product' in file:
                    continue
                if os.path.isfile(full) and (file.endswith('.apk') or file.endswith('.jar') or file.endswith('.dex')):
                    content['files'].append(file)
            with open(jadx_file, 'w') as f:
                json.dump(content, f)


def dump_packages(device, workspace, pkg_filter_mode):
    scope = 'all' if pkg_filter_mode == 0 else ('system' if pkg_filter_mode == 1 else 'third')
    packages = parse_pm_list(list_packages(device, scope), with_uid=True)
    # Skip AttackSurfaceExplorer itself (installed by the collector for probing)
    packages = [p for p in packages if p['package_name'] != ASE_PACKAGE]
    packages_dir = os.path.join(workspace, 'packages')
    os.makedirs(packages_dir, exist_ok=True)
    with open(os.path.join(workspace, 'package_index.csv'), 'w') as f:
        f.write('package_name,path,uid\n')
        total = len(packages)
        for i, package in enumerate(packages):
            f.write(package['package_name'] + ',' + package['path'] + ',' + package['uid'] + '\n')
            f.flush()
            if '/overlay/' in package['path']:
                continue
            dump_apk_folder(device, package, workspace)
            show_progress(i + 1, total, 'Dump package binaries for ' + package['package_name'])
    if pkg_filter_mode != 2:
        dump_extra_framework_jars(device, workspace)


def dump_apexes(device, workspace):
    mount_info = get_apex_mount_info(device)
    output = device.shell('pm', 'list', 'packages', '--user', '0', '-f', '--apex-only').decode('ascii', 'ignore')
    apexes = parse_pm_list(output, with_uid=False)
    if not apexes and mount_info.get('mounted_paths'):
        for mp in sorted(mount_info['mounted_paths']):
            mname = os.path.basename(mp).split('@')[0]
            apexes.append({'apex_name': mname, 'path': mp})
    apex_dir = os.path.join(workspace, 'apex')
    os.makedirs(apex_dir, exist_ok=True)
    with open(os.path.join(workspace, 'apex_index.csv'), 'w') as f:
        f.write('apex_name,path\n')
        total = len(apexes)
        for i, apex in enumerate(apexes):
            f.write(apex['apex_name'] + ',' + apex['path'] + '\n')
            f.flush()
            dump_apex_folder(device, apex, workspace, mount_info=mount_info)
            show_progress(i + 1, total, 'Dump apex binaries for ' + apex['apex_name'])


def dump_overlays(device, workspace):
    overlay_dir = os.path.join(workspace, 'overlay')
    os.makedirs(overlay_dir, exist_ok=True)
    with open(os.path.join(workspace, 'overlay_index.csv'), 'w') as f:
        f.write('overlay_path\n')
        for part in ['vendor', 'product']:
            src_dir = '/' + part + '/overlay'
            listing = device.shell('find', src_dir, '-name', '*.apk', '-type', 'f').decode('ascii', 'ignore').strip()
            if not listing:
                continue
            apk_paths = [p.strip() for p in listing.split('\n') if p.strip()]
            total = len(apk_paths)
            for i, apk_path in enumerate(apk_paths):
                if 'auto_generated_rro' in apk_path:
                    continue
                name = apk_path[apk_path.rindex('/') + 1:]
                device.pull(apk_path, name, cwd=overlay_dir)
                f.write(apk_path + '\n')
                f.flush()
                show_progress(i + 1, total, 'Dump overlay ' + name)


def build_ase_apk():
    """Build the AttackSurfaceExplorer release APK via its Gradle wrapper."""
    gradlew = os.path.join(ASE_PROJECT_DIR, 'gradlew')
    if not os.path.isfile(gradlew):
        logger.warning('AttackSurfaceExplorer project not found: %s', ASE_PROJECT_DIR)
        return False
    logger.info('Build AttackSurfaceExplorer release APK')
    r = run_command([gradlew, ':app:assembleRelease'], cwd=ASE_PROJECT_DIR)
    if r.returncode != 0:
        logger.warning('Failed to build ASE APK: %s',
                       r.stderr.decode('ascii', 'ignore').strip())
        return False
    return True


def apk_is_fresh(apk_path):
    """Return True when apk_path is at least as new as every ASE source/build file."""
    try:
        apk_mtime = os.path.getmtime(apk_path)
    except OSError:
        return False
    for path in ASE_SOURCE_PATHS:
        if os.path.isfile(path):
            if os.path.getmtime(path) > apk_mtime:
                return False
        elif os.path.isdir(path):
            for root, _, files in os.walk(path):
                for name in files:
                    if os.path.getmtime(os.path.join(root, name)) > apk_mtime:
                        return False
    return True


def resolve_ase_apk(user_specified_apk=None):
    """Resolve which AttackSurfaceExplorer APK to use.

    Priority:
    1. User explicitly specified path (via --ase-apk).
    2. Up-to-date built APK in AttackSurfaceExplorer/app/build/.../app-release.apk.
    3. Optional local prebuilt AttackSurfaceExplorer/app-release.apk (not tracked in git).
    4. Build via gradlew :app:assembleRelease (when missing or sources changed).
    """
    if user_specified_apk:
        if os.path.isfile(user_specified_apk):
            return user_specified_apk
        logger.warning('User-specified ASE APK not found: %s', user_specified_apk)
        return None

    if os.path.isfile(BUILT_ASE_APK) and apk_is_fresh(BUILT_ASE_APK):
        logger.info('Using up-to-date built AttackSurfaceExplorer APK: %s', BUILT_ASE_APK)
        return BUILT_ASE_APK

    if os.path.isfile(PREBUILT_ASE_APK) and apk_is_fresh(PREBUILT_ASE_APK):
        logger.info('Using up-to-date prebuilt AttackSurfaceExplorer APK: %s', PREBUILT_ASE_APK)
        return PREBUILT_ASE_APK

    logger.info('AttackSurfaceExplorer APK missing or stale, building release APK...')
    if build_ase_apk() and os.path.isfile(BUILT_ASE_APK):
        return BUILT_ASE_APK

    # Last resort: use whatever exists, even if it may be stale.
    if os.path.isfile(PREBUILT_ASE_APK):
        logger.warning('Build failed; falling back to possibly stale prebuilt APK: %s', PREBUILT_ASE_APK)
        return PREBUILT_ASE_APK
    if os.path.isfile(BUILT_ASE_APK):
        logger.warning('Build failed; falling back to possibly stale built APK: %s', BUILT_ASE_APK)
        return BUILT_ASE_APK
    return None


def dump_accessible_services(device, workspace, ase_apk=None):
    """Install AttackSurfaceExplorer and probe binder service accessibility.

    Resolves the release APK (prioritizing precompiled APK, then built APK or building),
    installs it via overwrite (-r -g), then queries its ContentProvider and writes
    accessible_services.txt. When the APK is missing or the provider is unavailable
    the file is skipped (analyzers then run without accessibility verification).
    """
    resolved_apk = resolve_ase_apk(ase_apk)
    if not resolved_apk or not os.path.isfile(resolved_apk):
        logger.warning('ASE APK not found (skip accessible_services.txt)')
        return False
    logger.info('Install AttackSurfaceExplorer APK (overwrite): %s', resolved_apk)
    r = device.install(resolved_apk)
    if r.returncode != 0:
        logger.warning('Failed to install ASE APK (skip accessible_services.txt): %s',
                       r.stderr.decode('ascii', 'ignore').strip())
        return False

    output = device.shell('content', 'query', '--uri', ASE_PROVIDER_URI)
    if not output or b'Row:' not in output:
        logger.warning('No accessible result from AttackSurfaceExplorer '
                       '(skip accessible_services.txt)')
        return False
    with open(os.path.join(workspace, 'accessible_services.txt'), 'wb') as f:
        f.write(output)
    return True


def parse_dumpsys_component_states(text):
    """Parse User 0 package disabled state and enabledComponents/disabledComponents from dumpsys package."""
    packages = {}
    in_packages_section = False
    current_pkg = None
    in_user_0 = False
    section = None
    section_indent = 0

    pkg_re = re.compile(r'^\s+Package \[([^\]]+)\]')
    user_re = re.compile(r'^\s+User (\d+):(.*)$')
    enabled_re = re.compile(r'\benabled=(\d+)')

    def ensure_entry(pkg):
        return packages.setdefault(pkg, {
            'app_disabled': False,
            'disabled_components': set(),
            'enabled_components': set(),
        })

    for line in text.splitlines():
        if not line.strip():
            continue
        indent = len(line) - len(line.lstrip())
        stripped = line.strip()

        if indent == 0:
            in_packages_section = (stripped == 'Packages:')
            current_pkg = None
            in_user_0 = False
            section = None
            continue

        if not in_packages_section:
            continue

        m_pkg = pkg_re.match(line)
        if m_pkg:
            current_pkg = m_pkg.group(1).strip()
            in_user_0 = False
            section = None
            continue

        if current_pkg is None:
            continue

        m_user = user_re.match(line)
        if m_user:
            in_user_0 = (m_user.group(1) == '0')
            section = None
            if in_user_0:
                m_en = enabled_re.search(m_user.group(2))
                if m_en and m_en.group(1) in ('2', '3'):
                    ensure_entry(current_pkg)['app_disabled'] = True
            continue

        if not in_user_0:
            continue

        if stripped == 'disabledComponents:':
            section = 'disabled_components'
            section_indent = indent
            continue
        if stripped == 'enabledComponents:':
            section = 'enabled_components'
            section_indent = indent
            continue

        if section is not None:
            if indent > section_indent and ' ' not in stripped and ':' not in stripped:
                ensure_entry(current_pkg)[section].add(stripped)
            else:
                section = None

    result = {}
    for pkg, info in sorted(packages.items()):
        disabled = sorted(info['disabled_components'])
        enabled = sorted(info['enabled_components'])
        if info['app_disabled'] or disabled or enabled:
            entry = {}
            if info['app_disabled']:
                entry['app_disabled'] = True
            if disabled:
                entry['disabled_components'] = disabled
            if enabled:
                entry['enabled_components'] = enabled
            result[pkg] = entry
    return result


def dump_component_states(device, workspace):
    """Dump User 0 runtime component enabled/disabled overrides to component_states.json."""
    out = device.shell('dumpsys', 'package', 'packages').decode('utf-8', errors='replace')
    if 'Package [' not in out:
        out = device.shell('dumpsys', 'package').decode('utf-8', errors='replace')
    if 'Package [' not in out:
        return
    pkgs = parse_dumpsys_component_states(out)
    payload = {
        'schema_version': 1,
        'user': 0,
        'packages': pkgs,
    }
    state_path = os.path.join(workspace, 'component_states.json')
    tmp_path = state_path + '.tmp'
    with open(tmp_path, 'w', encoding='utf-8') as f:
        json.dump(payload, f, ensure_ascii=False, indent=2)
        f.write('\n')
    os.replace(tmp_path, state_path)


def run_metadata_commands(device, workspace):
    with open(os.path.join(workspace, 'service_list.txt'), 'wb') as f:
        f.write(device.shell_with_root('service', 'list'))
    with open(os.path.join(workspace, 'lshal.txt'), 'wb') as f:
        f.write(device.shell_with_root('lshal'))
    with open(os.path.join(workspace, 'netstat.txt'), 'wb') as f:
        f.write(device.shell_with_root('netstat', '-nlptu'))
    with open(os.path.join(workspace, 'getprop.txt'), 'wb') as f:
        f.write(device.shell('getprop'))
    perms_dir = os.path.join(workspace, 'permissions')
    os.makedirs(perms_dir, exist_ok=True)
    with open(os.path.join(perms_dir, 'permissions.txt'), 'wb') as f:
        f.write(device.shell('pm', 'list', 'permissions', '-f'))
    dump_permissions_policy_xml(device, workspace)
    dump_component_states(device, workspace)
    for table in settings_table:
        with open(os.path.join(workspace, 'settings_' + table + '.txt'), 'wb') as f:
            f.write(device.shell('settings', 'list', table))


def link_if_exists(src, dst):
    if os.path.exists(src):
        os.makedirs(os.path.dirname(dst), exist_ok=True)
        if os.path.lexists(dst):
            os.remove(dst)
        os.symlink(os.path.abspath(src), dst)


def dump_binaries(device, workspace):
    partitions = ['system', 'vendor', 'system_ext', 'product', 'odm']
    sub_dirs = ['bin', 'lib64', 'lib', 'etc']
    total = len(partitions) * len(sub_dirs)
    step = 0
    for part in partitions:
        os.makedirs(os.path.join(workspace, part), exist_ok=True)
        for sub in sub_dirs:
            step += 1
            remote_path = '/' + part + '/' + sub
            show_progress(step, total, 'Dump binaries for ' + remote_path)
            dump_binary_folder(device, remote_path, part, workspace, sub)


def dump_init_scripts(device, workspace):
    init_dir = os.path.join(workspace, 'init')
    os.makedirs(init_dir, exist_ok=True)
    for part, name in [('system', 'system_init'), ('vendor', 'vendor_init'), ('odm', 'odm_init')]:
        link_if_exists(os.path.join(workspace, part, 'etc', 'init'),
                       os.path.join(init_dir, name))


def write_metadata(workspace, device, binder_probe=False, runtime_metadata=True):
    """Atomically write <workspace>/metadata.json identifying this dump as a real-device dump."""
    meta_path = os.path.join(workspace, 'metadata.json')
    meta = {
        'schema_version': 1,
        'source': 'device',
        'created_at': datetime.now().astimezone().isoformat(timespec='seconds'),
        'capabilities': {
            'runtime_metadata': bool(runtime_metadata),
            'binder_probe': bool(binder_probe),
            'static_analysis': True,
            'firmware_diff': True,
        },
        'device_fingerprint': device.build_fingerprint if device is not None else '',
    }
    tmp_path = meta_path + '.tmp'
    with open(tmp_path, 'w', encoding='utf-8') as f:
        json.dump(meta, f, ensure_ascii=False, indent=2)
        f.write('\n')
    os.replace(tmp_path, meta_path)


def cleanup_tmp(device):
    device.shell('rm', '-rf', '/sdcard/.dump_android_script')
    device.shell('rm', '-rf', '/data/local/tmp/.dump_android_script')
    if device.root_status == 'su_root':
        device.shell_su('rm', '-rf', '/data/local/tmp/.dump_android_script')


def main():
    parser = argparse.ArgumentParser(description='Dump useful files from Android devices.')
    parser.add_argument('-o', '--output', help='Output directory for dumped firmware (default: current directory).')
    parser.add_argument('-d', '--device', help='adb serial id (non-interactive selection).')
    parser.add_argument('--ase-apk', help='AttackSurfaceExplorer APK installed before probing '
                                         '(default: auto-build/reuse app/build/outputs/apk/release/app-release.apk).')
    parser.add_argument('--probe-only', action='store_true',
                        help='Only run the binder service accessibility probe and generate accessible_services.txt.')
    parser.add_argument('--skip-probe', action='store_true',
                        help='Skip the binder service accessibility probe (do not install/query AttackSurfaceExplorer).')
    parser.add_argument('--apex-only', action='store_true',
                        help='Only dump APEX packages and generate apex_index.csv.')
    exclusive_group = parser.add_mutually_exclusive_group()
    exclusive_group.add_argument('-s', '--system', action='store_true', help='Only dump system packages.')
    exclusive_group.add_argument('-3', '--third-party', action='store_true', help='Only dump third party packages.')
    args = parser.parse_args()

    ase_apk = args.ase_apk

    pkg_filter_mode = 0
    if args.system:
        pkg_filter_mode = 1
        logger.info('-s or --system: will only dump system packages.')
    elif args.third_party:
        pkg_filter_mode = 2
        logger.info('-3 or --third-party detected: will only dump third party packages.')

    workspace = args.output or '.'
    os.makedirs(workspace, exist_ok=True)

    device = select_device(args.device)
    if device is None:
        sys.exit(1)

    if args.probe_only:
        logger.info('[Probe] Run binder service probe only')
        probe_ok = dump_accessible_services(device, workspace, ase_apk)
        write_metadata(
            workspace, device,
            binder_probe=probe_ok,
            runtime_metadata=os.path.isfile(os.path.join(workspace, 'service_list.txt')),
        )
        if not probe_ok:
            logger.error('Failed to obtain accessible_services.txt from AttackSurfaceExplorer. '
                         'Please ensure the device is unlocked and retry with: '
                         'python3 collect.py -o %s --probe-only (or ./run.sh %s --probe-only)',
                         workspace, workspace)
        logger.info('Done')
        return

    if args.apex_only:
        logger.info('[APEX] Dump APEX packages only')
        dump_apexes(device, workspace)
        logger.info('Done')
        return

    probe_ok = True
    try:
        logger.info('[Task 1] Dump Android framework & Apps')
        dump_packages(device, workspace, pkg_filter_mode)
        gen_jadx_project_file(os.path.join(workspace, 'packages'))

        if pkg_filter_mode == 2:
            logger.info('Third-party mode, skip apex/selinux/binaries dump.')
            write_metadata(workspace, device, binder_probe=False, runtime_metadata=False)
            return

        dump_apexes(device, workspace)
        dump_overlays(device, workspace)
        logger.info('[Task 2] Dump binaries')
        dump_binaries(device, workspace)
        logger.info('[Task 3] Dump SELinux policy & init scripts & permissions')
        dump_selinux_policy(device, workspace)
        dump_init_scripts(device, workspace)
        logger.info('[Task 4] Run useful commands')
        run_metadata_commands(device, workspace)
        if not args.skip_probe:
            logger.info('[Task 5] Probe accessible binder services')
            probe_ok = dump_accessible_services(device, workspace, ase_apk)
        else:
            probe_ok = False
        write_metadata(workspace, device, binder_probe=probe_ok, runtime_metadata=True)
    finally:
        cleanup_tmp(device)

    if not args.skip_probe and not probe_ok:
        logger.error('Failed to obtain accessible_services.txt from AttackSurfaceExplorer. '
                     'Please ensure the device is unlocked and retry with: '
                     './run.sh %s --probe-only', workspace)
    logger.info('Done')


if __name__ == '__main__':
    main()
