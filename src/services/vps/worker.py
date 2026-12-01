"""Miao remote worker. Root-owned task/result files; no SSH credentials.
Invoked by a detached launcher. All mutations hold a host-wide flock.
"""
import base64
import contextlib
import fcntl
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import secrets
import signal
import stat
import shutil
import subprocess
import sys
import time
import urllib.request

ROOT = Path('/var/lib/miao-vps')
CONFIG = Path('/etc/hysteria')
BINARY = Path('/usr/local/bin/hysteria')
UNIT = Path('/etc/systemd/system/hysteria-server.service')
RC = Path('/etc/init.d/hysteria-server')
LOGROTATE = Path('/etc/logrotate.d/miao-hysteria')
VERSION = 'v2.12.1'
SERVICE = 'hysteria-server'
LOCK_WAIT_SECONDS = 120


def run(args, timeout=60, check=True):
    # Never return raw subprocess output to the UI: it can include config secrets.
    return subprocess.run(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                          timeout=timeout, check=check, text=True)


def atomic(path, value, mode=0o600):
    temp = path.with_name(path.name + '.new')
    fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, mode)
    with os.fdopen(fd, 'w') as stream:
        json.dump(value, stream, ensure_ascii=False)
        stream.flush()
        os.fsync(stream.fileno())
    os.replace(temp, path)
    sync_directory(path.parent)


def sync_directory(path):
    directory_fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(directory_fd)
    finally:
        os.close(directory_fd)


SYSTEMD_UNIT = '''[Unit]
Description=Miao Hysteria2
After=network-online.target
Wants=network-online.target
[Service]
User=miao-hysteria
Group=miao-hysteria
ExecStart=/usr/local/bin/hysteria server -c /etc/hysteria/config.yaml
Restart=on-failure
RestartSec=5
LogRateLimitIntervalSec=30s
LogRateLimitBurst=100
NoNewPrivileges=true
PrivateTmp=true
ProtectHome=true
ProtectSystem=strict
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
[Install]
WantedBy=multi-user.target
'''
OPENRC_SCRIPT = '''#!/sbin/openrc-run
name="Miao Hysteria2"
command="/usr/local/bin/hysteria"
command_args="server -c /etc/hysteria/config.yaml"
command_user="miao-hysteria:miao-hysteria"
command_background=true
pidfile="/run/hysteria-server.pid"
output_log="/var/log/hysteria-server.log"
error_log="/var/log/hysteria-server.log"
depend() { need net; }
'''


def write_service_file(path, kind):
    path.write_text(SYSTEMD_UNIT if kind == 'systemd' else OPENRC_SCRIPT)
    path.chmod(0o644 if kind == 'systemd' else 0o755)


def init_kind():
    if shutil.which('systemctl') and Path('/run/systemd/system').is_dir():
        return 'systemd'
    if shutil.which('rc-service') and shutil.which('rc-update') and Path('/run/openrc').exists():
        return 'openrc'
    raise RuntimeError('unsupported_init')


def service(action, kind, check=True):
    args = ['systemctl', action, SERVICE] if kind == 'systemd' else ['rc-service', SERVICE, action]
    return run(args, check=check)


def running(kind):
    return service('is-active' if kind == 'systemd' else 'status', kind, False).returncode == 0


def enabled(kind):
    if kind == 'systemd':
        return service('is-enabled', kind, False).returncode == 0
    return (Path('/etc/runlevels/default') / SERVICE).exists()


def autostart(value, kind):
    if kind == 'systemd':
        service('enable' if value else 'disable', kind)
    else:
        run(['rc-update', 'add' if value else 'del', SERVICE, 'default'])


def reload(kind):
    if kind == 'systemd':
        run(['systemctl', 'daemon-reload'])


def stable(kind):
    pid = service_pid(kind)
    for _ in range(6):
        time.sleep(1)
        if not pid or not running(kind) or service_pid(kind) != pid:
            raise RuntimeError('service_unhealthy')


def service_pid(kind):
    if kind == 'systemd':
        pid = run(['systemctl', 'show', SERVICE, '--property=MainPID', '--value'], check=False).stdout.strip()
    else:
        file = Path('/run/hysteria-server.pid')
        pid = file.read_text().strip() if file.is_file() else ''
    return pid if pid.isdigit() and pid != '0' else None


def owns_listener(kind, port):
    sockets = [line for line in run(['ss', '-H', '-lunp']).stdout.splitlines()
               if len(parts := line.split()) > 3 and parts[3].rsplit(':', 1)[-1] == str(port)]
    if not sockets:
        return False
    pid = service_pid(kind)
    if not pid or not all(('pid=' + pid + ',') in line for line in sockets):
        raise RuntimeError('udp_port_in_use')
    return True


def verify_listener(kind, port):
    if not owns_listener(kind, port):
        raise RuntimeError('service_udp_listener_missing')


def check_effective_unit():
    properties = run(['systemctl', 'show', SERVICE, '-p', 'FragmentPath', '-p', 'DropInPaths'],
                     check=False).stdout.splitlines()
    for prop in properties:
        if prop.startswith('DropInPaths=') and prop != 'DropInPaths=':
            raise RuntimeError('unknown_service_override')
        if prop.startswith('FragmentPath=') and prop not in ('FragmentPath=', 'FragmentPath=' + str(UNIT)):
            raise RuntimeError('third_party_deployment_protected')


def check_identity(config, san):
    cert, key = config['tls']['cert'], config['tls']['key']
    if not Path(cert).is_file() or not Path(key).is_file():
        raise RuntimeError('managed_tls_files_missing')
    valid = run(['openssl', 'verify', '-CAfile', cert, '-verify_hostname', 'miao-hysteria', cert], check=False)
    if valid.returncode or 'DNS:miao-hysteria' not in san:
        raise RuntimeError('invalid_certificate')
    public = run(['openssl', 'x509', '-in', cert, '-noout', '-pubkey'], check=False)
    private = run(['openssl', 'pkey', '-in', key, '-passin', 'pass:', '-pubout'], check=False)
    if public.returncode or private.returncode or not public.stdout.strip() or public.stdout != private.stdout:
        raise RuntimeError('managed_tls_key_mismatch')


def inspect(req):
    if os.geteuid() != 0 or platform.system() != 'Linux':
        raise RuntimeError('requires_root_linux')
    if platform.machine() not in ('x86_64', 'aarch64', 'arm64'):
        raise RuntimeError('unsupported_architecture')
    kind = init_kind()
    for path in (ROOT, ROOT / 'tasks', ROOT / 'deployment.json', CONFIG, CONFIG / 'config.yaml', CONFIG / 'server.crt', CONFIG / 'server.key', BINARY, UNIT, RC, LOGROTATE):
        if path.is_symlink():
            raise RuntimeError('unsafe_symlink')
        if path.exists() and path.stat().st_mode & 0o022:
            raise RuntimeError('unsafe_permissions')
    # Unknown overrides can change ExecStart, credentials or security policy.
    if Path(str(UNIT) + '.d').exists() or Path('/etc/conf.d/hysteria-server').exists():
        raise RuntimeError('unknown_service_override')
    metadata = ROOT / 'deployment.json'
    exists = any(p.exists() for p in (metadata, CONFIG, BINARY, UNIT, RC))
    if not exists:
        return {'action': 'install', 'init': kind}, None
    if CONFIG.exists() and any(path.is_symlink() for path in CONFIG.rglob('*')):
        raise RuntimeError('unsafe_symlink')
    if not (CONFIG / 'config.yaml').is_file():
        raise RuntimeError('unknown_existing_deployment')
    import yaml
    config = yaml.safe_load((CONFIG / 'config.yaml').read_text())
    if not isinstance(config, dict):
        raise RuntimeError('invalid_existing_config')
    managed = metadata.is_file()
    legacy = False
    if not managed:
        cert = CONFIG / 'server.crt'
        subject = run(['openssl', 'x509', '-in', str(cert), '-noout', '-subject']).stdout if cert.is_file() else ''
        # Legacy ownership is conservative: require the generated unit, cert,
        # config and binary paths together, not CN alone.
        unit = UNIT if kind == 'systemd' else RC
        text = unit.read_text() if unit.is_file() else ''
        legacy = ('miao-hysteria' in subject and str(BINARY) in text
                  and str(CONFIG / 'config.yaml') in text and BINARY.is_file()
                  and config.get('masquerade', {}).get('proxy', {}).get('url') == 'https://www.bing.com/')
        if not legacy:
            raise RuntimeError('third_party_deployment_protected')
    if config.get('tls', {}).get('cert') != str(CONFIG / 'server.crt') or config.get('tls', {}).get('key') != str(CONFIG / 'server.key'):
        raise RuntimeError('unsupported_certificate_paths')
    auth = config.get('auth', {})
    obfs = config.get('obfs', {})
    if auth.get('type') != 'password' or not isinstance(auth.get('password'), str) or not auth['password']:
        raise RuntimeError('unsupported_existing_auth')
    if obfs.get('type') not in ('gecko', 'salamander'):
        raise RuntimeError('unsupported_existing_obfs')
    if not isinstance(obfs.get(obfs['type'], {}).get('password'), str):
        raise RuntimeError('invalid_existing_obfs')
    try:
        port = int(str(config['listen']).rsplit(':', 1)[1])
    except (KeyError, ValueError, IndexError):
        raise RuntimeError('unsupported_existing_listener')
    if port != req['listen_port']:
        raise RuntimeError('existing_port_mismatch')
    if managed:
        if metadata.stat().st_uid != 0:
            raise RuntimeError('unsafe_permissions')
        meta = json.loads(metadata.read_text())
        if not isinstance(meta, dict) or not isinstance(meta.get('id'), str) or not meta['id']:
            raise RuntimeError('invalid_deployment_metadata')
        if meta.get('config_sha256') != hashlib.sha256((CONFIG / 'config.yaml').read_bytes()).hexdigest():
            raise RuntimeError('managed_config_changed')
    # Preserve a healthy legacy deployment too. Migration is explicit only when needed.
    san = run(['openssl', 'x509', '-in', str(CONFIG / 'server.crt'), '-noout', '-ext', 'subjectAltName'], check=False).stdout
    if legacy and 'DNS:miao-hysteria' not in san:
        return {'action': 'migrate', 'init': kind, 'legacy': True}, config
    if managed:
        check_identity(config, san)
        if kind == 'systemd':
            check_effective_unit()
        service_file = UNIT if kind == 'systemd' else RC
        missing = [name for name, path in [('binary', BINARY), ('service', service_file)] if not path.exists()]
        if BINARY.exists() and (not BINARY.is_file() or not os.access(BINARY, os.X_OK) or BINARY.stat().st_uid != 0):
            raise RuntimeError('invalid_managed_binary')
        if service_file.exists() and (not service_file.is_file() or service_file.stat().st_uid != 0 or
                service_file.read_text() != (SYSTEMD_UNIT if kind == 'systemd' else OPENRC_SCRIPT)):
            raise RuntimeError('unknown_service_override')
        if missing:
            version = meta.get('version')
            if not isinstance(version, str) or not re.fullmatch(r'v2\.\d+\.\d+', version):
                raise RuntimeError('unknown_deployed_version')
            account = run(['id', '-u', 'miao-hysteria'], check=False)
            if account.returncode or not account.stdout.strip().isdigit() or int(account.stdout) == 0:
                raise RuntimeError('unsafe_service_account')
            owns_listener(kind, port)
            return {'action': 'restore_components', 'init': kind, 'missing': missing, 'version': version}, config
    listening = owns_listener(kind, port)
    action = 'recover' if listening and running(kind) else 'repair'
    return {'action': action, 'init': kind, 'legacy': legacy}, config


def result_node(req, config, deployment_id):
    cert_path = Path(config['tls']['cert'])
    # Embed the exact trusted certificate; sing-box verifies it rather than insecure=true.
    cert = cert_path.read_text()
    if '-----BEGIN CERTIFICATE-----' not in cert or len(cert) > 65536:
        raise RuntimeError('invalid_certificate')
    subject = run(['openssl', 'x509', '-in', str(cert_path), '-noout', '-subject', '-nameopt', 'RFC2253']).stdout
    # Our own certificate has this name. Custom certificates require explicit user import.
    if 'CN=miao-hysteria' not in subject:
        raise RuntimeError('unsupported_certificate_name')
    return {'type': 'hysteria2', 'tag': req.get('name') or 'vps-' + deployment_id[:12],
            'server': req['node_host'], 'server_port': req['node_port'],
            'password': config['auth']['password'],
            'obfs': {'type': config['obfs']['type'], 'password': config['obfs'][config['obfs']['type']]['password']},
            'tls': {'enabled': True, 'server_name': 'miao-hysteria', 'certificate': [cert], 'insecure': False}}


def download(url, path, prefix, progress=None):
    for source in ([url, prefix + url] if prefix else [url]):
        for attempt in range(3):
            try:
                with urllib.request.urlopen(source, timeout=30) as response, open(path, 'wb') as out:
                    deadline = time.monotonic() + 180
                    size = 0
                    total = int(response.headers.get('Content-Length', '0'))
                    last_update = 0
                    while True:
                        chunk = response.read(65536)
                        if not chunk:
                            break
                        size += len(chunk)
                        if size > 128 * 1024 * 1024 or time.monotonic() > deadline:
                            raise RuntimeError('download_limit')
                        out.write(chunk)
                        if progress and time.monotonic() - last_update > 1:
                            progress(size, total, 'direct' if source == url else 'proxy')
                            last_update = time.monotonic()
                    if progress:
                        progress(size, total, 'direct' if source == url else 'proxy')
                return
            except Exception:
                if attempt < 2:
                    time.sleep(attempt + 1)
    raise RuntimeError('download_failed')


def release_binary(task, req, stage, version, existing=None):
    stage('downloading')
    arch = 'amd64' if platform.machine() == 'x86_64' else 'arm64'
    asset = 'hysteria-linux-' + arch
    base = 'https://github.com/apernet/hysteria/releases/download/app/' + version + '/'
    binary = existing or task / 'binary'
    if existing is None:
        download(base + asset, binary, req.get('download_proxy', ''),
                 lambda size, total, source: stage('downloading', downloaded=size, total=total, source=source))
    hashes = task / 'hashes.txt'
    download(base + 'hashes.txt', hashes, req.get('download_proxy', ''))
    stage('verifying_download')
    expected = [line.split()[0] for line in hashes.read_text().splitlines()
                if len(line.split()) == 2 and line.split()[1].lstrip('*') in ('build/' + asset, asset)]
    if len(expected) != 1 or not re.fullmatch(r'[a-fA-F0-9]{64}', expected[0]):
        raise RuntimeError('checksum_mismatch')
    if hashlib.sha256(binary.read_bytes()).hexdigest() != expected[0].lower():
        raise RuntimeError('managed_binary_changed' if existing else 'checksum_mismatch')
    if existing is not None:
        return binary
    binary.chmod(0o755)
    if not re.search(r'(?<![\w.])v?' + re.escape(version[1:]) + r'(?![\w.])', run([str(binary), 'version']).stdout):
        raise RuntimeError('binary_version_mismatch')
    return binary


def remove(path):
    if path.is_dir() and not path.is_symlink():
        shutil.rmtree(path)
    elif path.exists() or path.is_symlink():
        path.unlink()


def component_paths(kind, missing, task):
    files = {'binary': BINARY, 'service': UNIT if kind == 'systemd' else RC}
    for name in missing:
        path = files[name]
        yield name, path, path.with_name(path.name + '.miao-' + task.name)


def restore(task, journal):
    kind = journal['init']
    if 'components' in journal:
        if journal.get('starting'):
            service('stop', kind, False)
            if running(kind):
                raise RuntimeError('cannot_stop_service')
        for _, path, staged in component_paths(kind, journal['components'], task):
            if path.exists() or path.is_symlink():
                if path.is_symlink() or not staged.is_file() or not path.samefile(staged):
                    raise RuntimeError('repair_component_changed')
                path.unlink()
            remove(staged)
            if path.parent.is_dir():
                sync_directory(path.parent)
        reload(kind)
        if journal['running'] and not running(kind):
            raise RuntimeError('original_service_unavailable')
        return
    service('stop', kind, False)
    if running(kind):
        raise RuntimeError('cannot_stop_service')
    for index, path in enumerate((CONFIG, BINARY, UNIT, RC, ROOT / 'deployment.json', LOGROTATE)):
        remove(path)
        old = task / 'backup' / str(index)
        if old.exists():
            path.parent.mkdir(parents=True, exist_ok=True)
            if old.is_dir():
                shutil.copytree(old, path)
            else:
                shutil.copy2(old, path)
    remove(CONFIG.with_name('hysteria.miao-' + task.name))
    remove(BINARY.with_name('hysteria.miao-' + task.name))
    reload(kind)
    # Restore availability even if restoring autostart fails.
    error = None
    try:
        if (UNIT if kind == 'systemd' else RC).exists():
            autostart(journal['enabled'], kind)
        else:
            if kind == 'systemd':
                service('disable', kind, False)
            else:
                run(['rc-update', 'del', SERVICE, 'default'], check=False)
            if enabled(kind):
                raise RuntimeError('autostart_restore_failed')
    except Exception as exc:
        error = exc
    if journal['running']:
        service('restart', kind)
        stable(kind)
    if error:
        raise error


def publish_status(task, value, **extra):
    # Preserve short-lived phases between SSH polls. Never retain node secrets or
    # subprocess output in the progress history.
    previous = {}
    with contextlib.suppress(OSError, ValueError):
        previous = json.loads((task / 'status.json').read_text())
    if not isinstance(previous, dict):
        previous = {}
    history = previous.get('phase_history', [previous['stage']] if previous.get('stage') else [])
    if not isinstance(history, list):
        history = []
    history = [phase for phase in history if isinstance(phase, str) and phase.replace('_', '').isascii()
               and phase.replace('_', '').isalpha()]
    offset = previous.get('phase_history_start', 0)
    if not isinstance(offset, int) or offset < 0:
        offset = 0
    if not history or history[-1] != value:
        history.append(value)
    offset += max(0, len(history) - 100)
    history = history[-100:]
    progress = {key: previous[key] for key in ('downloaded', 'total', 'source') if key in previous}
    atomic(task / 'status.json', {'stage': value, 'updated': int(time.time()),
                                 'phase_history': history, 'phase_history_start': offset, **progress, **extra})


def deployment_lock():
    # Never follow a lock symlink or replace its inode: every Miao must lock
    # the same root-owned file, including read-only preflight inspections.
    fd = os.open(ROOT / 'deploy.lock', os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
    lock = os.fdopen(fd, 'r+')
    st = os.fstat(lock.fileno())
    if not stat.S_ISREG(st.st_mode) or st.st_uid != 0 or st.st_mode & 0o022:
        lock.close()
        raise RuntimeError('unsafe_permissions')
    return lock


def preflight(req):
    if os.geteuid() != 0 or platform.system() != 'Linux':
        raise RuntimeError('requires_root_linux')
    if not ROOT.exists():
        # No managed files can be activated until ROOT and its lock exist.
        ROOT.mkdir(mode=0o700, parents=True, exist_ok=True)
    if ROOT.is_symlink() or ROOT.stat().st_uid != 0 or ROOT.stat().st_mode & 0o022:
        raise RuntimeError('unsafe_permissions')
    with deployment_lock() as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_SH | fcntl.LOCK_NB)
        except BlockingIOError:
            return {'action': 'busy'}
        info, _ = inspect(req)
        return info


def wait_for_deployment_lock(lock, stage):
    deadline = time.monotonic() + LOCK_WAIT_SECONDS
    waiting = False
    while True:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return
        except BlockingIOError:
            if not waiting:
                stage('waiting_for_deployment')
                waiting = True
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise RuntimeError('host_deployment_busy_timeout')
            time.sleep(min(1, remaining))


def error_code(exc):
    return str(exc) if isinstance(exc, RuntimeError) else type(exc).__name__


@contextlib.contextmanager
def activation(task, journal, stage):
    atomic(task / 'journal.json', journal)
    try:
        yield
    except BaseException as exc:
        if journal['phase'] == 'healthy':
            raise
        stage('rolling_back')
        # Older workers only know how to undo full installations. They must
        # never interpret a component journal as an empty installation backup.
        journal['phase'] = 'undoing_components' if 'components' in journal else 'rolling_back'
        atomic(task / 'journal.json', journal)
        try:
            restore(task, journal)
            journal['phase'] = 'rolled_back'
            atomic(task / 'journal.json', journal)
            stage('rolled_back', error=error_code(exc))
        except BaseException as rollback_error:
            stage('recovery_required', error=error_code(rollback_error))
        raise


def finish_activation(task, journal, stage, node, deployment_id):
    atomic(task / 'journal.json', dict(journal, phase='healthy'))
    journal['phase'] = 'healthy'
    stage('remote_ready', node=node, deployment_id=deployment_id)
    with contextlib.suppress(OSError):
        for _, _, staged in component_paths(journal['init'], journal.get('components', []), task):
            remove(staged)
        for artifact in ('binary', 'hashes.txt', 'config'):
            remove(task / artifact)
        completed = []
        for path in (ROOT / 'tasks').glob('*/journal.json'):
            if (path.parent / 'backup').is_dir():
                with contextlib.suppress(OSError, ValueError, KeyError):
                    if json.loads(path.read_text())['phase'] in ('healthy', 'rolled_back'):
                        completed.append(path.parent)
        for old_task in sorted(completed, key=lambda p: p.stat().st_mtime, reverse=True)[2:]:
            remove(old_task / 'backup')


def repair_components(req, task, info, stage, node, deployment_id):
    kind, missing = info['init'], info['missing']
    stage('restoring_components')
    binary = release_binary(task, req, stage, info['version'], None if 'binary' in missing else BINARY)
    journal = {'phase': 'restoring_components', 'init': kind, 'components': missing, 'running': running(kind)}
    for _, path, staged in component_paths(kind, missing, task):
        if path.exists() or path.is_symlink() or staged.exists() or staged.is_symlink():
            raise RuntimeError('repair_component_changed')
    with activation(task, journal, stage):
        for name, path, staged in component_paths(kind, missing, task):
            stage('restoring_' + name)
            path.parent.mkdir(parents=True, exist_ok=True)
            staged.touch(mode=0o600, exist_ok=False)
            if name == 'binary':
                shutil.copy2(binary, staged)
                if kind == 'openrc' and req['listen_port'] < 1024:
                    run(['setcap', 'cap_net_bind_service=+ep', str(staged)])
            else:
                write_service_file(staged, kind)
            # Atomic publication without replacing a concurrently created file.
            # Keep the other link until commit to identify exactly what we own.
            with staged.open('rb') as stream:
                os.fsync(stream.fileno())
            os.link(staged, path)
            sync_directory(path.parent)
        reload(kind)
        if kind == 'systemd':
            check_effective_unit()
        if not owns_listener(kind, req['listen_port']) or not running(kind):
            journal['starting'] = True
            atomic(task / 'journal.json', journal)
            if service('restart', kind, False).returncode:
                raise RuntimeError('service_start_failed')
        stage('checking_service')
        stable(kind)
        verify_listener(kind, req['listen_port'])
        finish_activation(task, journal, stage, node, deployment_id)


def execute(req, task, reconcile=False, existing_only=False):
    def stage(value, **extra):
        publish_status(task, value, **extra)
    with deployment_lock() as lock:
        wait_for_deployment_lock(lock, stage)
        # Repair an interrupted previous activation before allowing new work.
        for journal_path in sorted((ROOT / 'tasks').glob('*/journal.json')):
            old = json.loads(journal_path.read_text())
            if old['phase'] in ('activating', 'rolling_back', 'restoring_components', 'undoing_components'):
                old['phase'] = 'undoing_components' if 'components' in old else 'rolling_back'
                atomic(journal_path, old)
                try:
                    restore(journal_path.parent, old)
                except Exception as exc:
                    publish_status(journal_path.parent, 'recovery_required', error=error_code(exc))
                    stage('recovery_required', error=error_code(exc))
                    return
                old['phase'] = 'rolled_back'
                atomic(journal_path, old)
                if journal_path.parent == task:
                    if 'components' in old and reconcile:
                        stage('rechecking_service')
                        continue
                    stage('rolled_back')
                    return
                publish_status(journal_path.parent, 'rolled_back')
        stage('checking')
        info, config = inspect(req)
        kind = info['init']
        deployment_id = (json.loads((ROOT / 'deployment.json').read_text()).get('id')
                         if (ROOT / 'deployment.json').exists() else secrets.token_hex(16))
        if existing_only and info['action'] in ('install', 'migrate'):
            raise RuntimeError('managed_deployment_required')
        if info['action'] == 'restore_components':
            node = result_node(req, config, deployment_id)
            repair_components(req, task, info, stage, node, deployment_id)
            return
        if config and info['action'] != 'migrate':
            node = result_node(req, config, deployment_id)
            try:
                if info['action'] == 'recover':
                    stage('recovering_existing')
                else:
                    stage('repairing')
                    if service('restart', kind, False).returncode:
                        raise RuntimeError('service_start_failed')
                stage('checking_service')
                stable(kind)
                verify_listener(kind, req['listen_port'])
            except RuntimeError as exc:
                if str(exc) not in ('service_start_failed', 'service_unhealthy', 'service_udp_listener_missing'):
                    raise
                # The files can disappear after inspection while systemd still
                # has the old unit cached. Diagnose once under the same lock.
                latest, current = inspect(req)
                if latest['action'] != 'restore_components':
                    raise
                repair_components(req, task, latest, stage, result_node(req, current, deployment_id), deployment_id)
                return
            stage('remote_ready', node=node, deployment_id=deployment_id)
            return
        if reconcile:
            stage('error', error='interrupted_before_activation')
            return
        if shutil.disk_usage(ROOT).free < 256 * 1024 * 1024 or shutil.disk_usage('/etc').free < 32 * 1024 * 1024 or shutil.disk_usage('/usr/local').free < 128 * 1024 * 1024:
            raise RuntimeError('insufficient_disk_space')
        # Refuse occupied ports before stopping anything; parsing ss is only preflight,
        # bind/start checks remain authoritative.
        sockets = run(['ss', '-H', '-lun']).stdout
        if not config and any(line.split()[3].rsplit(':', 1)[-1] == str(req['listen_port']) for line in sockets.splitlines() if len(line.split()) > 3):
            raise RuntimeError('udp_port_in_use')
        binary = release_binary(task, req, stage, VERSION)
        stage('preparing')
        new_config = task / 'config'
        if config:
            shutil.copytree(CONFIG, new_config)
        else:
            new_config.mkdir(mode=0o700)
        run(['openssl', 'req', '-x509', '-nodes', '-newkey', 'rsa:2048', '-sha256', '-days', '3650',
             '-keyout', str(new_config / 'server.key'), '-out', str(new_config / 'server.crt'),
             '-subj', '/CN=miao-hysteria', '-addext', 'subjectAltName=DNS:miao-hysteria'])
        (new_config / 'server.key').chmod(0o600)
        if config:
            # Preserve legacy auth, obfs and custom configuration during the
            # certificate/binary migration. Existing Miao clients use insecure TLS.
            config['tls'] = {'cert': str(CONFIG / 'server.crt'), 'key': str(CONFIG / 'server.key')}
        else:
            config = {'listen': ':' + str(req['listen_port']),
                      'tls': {'cert': str(CONFIG / 'server.crt'), 'key': str(CONFIG / 'server.key')},
                      'auth': {'type': 'password', 'password': secrets.token_hex(24)},
                      'obfs': {'type': 'gecko', 'gecko': {'password': secrets.token_hex(24)}},
                      'masquerade': {'type': 'proxy', 'proxy': {'url': 'https://www.bing.com/', 'rewriteHost': True}}}
        atomic(new_config / 'config.yaml', config)
        stage('backing_up')
        backup = task / 'backup'
        backup.mkdir(mode=0o700)
        for index, path in enumerate((CONFIG, BINARY, UNIT, RC, ROOT / 'deployment.json', LOGROTATE)):
            if path.exists():
                if path.is_dir():
                    shutil.copytree(path, backup / str(index))
                else:
                    shutil.copy2(path, backup / str(index))
        journal = {'phase': 'activating', 'init': kind, 'running': running(kind), 'enabled': enabled(kind)}
        with activation(task, journal, stage):
            stage('activating')
            # /etc and /usr/local staging are on their destination filesystems.
            config_stage = CONFIG.with_name('hysteria.miao-' + task.name)
            shutil.copytree(new_config, config_stage)
            binary_stage = BINARY.with_name('hysteria.miao-' + task.name)
            BINARY.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(binary, binary_stage)
            # A dedicated account avoids running the proxy as root.
            account = run(['id', '-u', 'miao-hysteria'], check=False)
            if account.returncode == 0 and account.stdout.strip() == '0':
                raise RuntimeError('unsafe_service_account')
            if account.returncode != 0:
                if shutil.which('useradd'):
                    run(['useradd', '--system', '--user-group', '--no-create-home', '--shell', '/bin/false', 'miao-hysteria'])
                else:
                    run(['addgroup', '-S', 'miao-hysteria'])
                    run(['adduser', '-S', '-D', '-H', '-G', 'miao-hysteria', '-s', '/bin/false', 'miao-hysteria'])
            for path in [config_stage, *config_stage.rglob('*')]:
                shutil.chown(path, user='miao-hysteria', group='miao-hysteria')
            service('stop', kind, False)
            if running(kind):
                raise RuntimeError('cannot_stop_service')
            remove(CONFIG)
            os.replace(config_stage, CONFIG)
            os.replace(binary_stage, BINARY)
            if kind == 'systemd':
                write_service_file(UNIT, kind)
            else:
                write_service_file(RC, kind)
                if not LOGROTATE.exists():
                    LOGROTATE.parent.mkdir(parents=True, exist_ok=True)
                    LOGROTATE.write_text('/var/log/hysteria-server.log {\n daily\n rotate 7\n size 10M\n missingok\n notifempty\n compress\n copytruncate\n}\n')
                    LOGROTATE.chmod(0o644)
                if req['listen_port'] < 1024:
                    run(['setcap', 'cap_net_bind_service=+ep', str(BINARY)])
            reload(kind)
            autostart(True, kind)
            service('restart', kind)
            stage('checking_service')
            stable(kind)
            verify_listener(kind, req['listen_port'])
            atomic(ROOT / 'deployment.json', {'id': deployment_id, 'version': VERSION,
                   'config_sha256': hashlib.sha256((CONFIG / 'config.yaml').read_bytes()).hexdigest()})
            node = result_node(req, config, deployment_id)
            finish_activation(task, journal, stage, node, deployment_id)


def main():
    os.umask(0o077)
    req = json.loads(base64.b64decode(sys.argv[2]))
    if sys.argv[1] != 'inspect':
        def interrupted(_signal, _frame):
            raise RuntimeError('deployment_interrupted')
        signal.signal(signal.SIGTERM, interrupted)
        signal.signal(signal.SIGINT, interrupted)
    if sys.argv[1] == 'inspect':
        try:
            info = preflight(req)
            print(json.dumps(info))
        except ImportError:
            print(json.dumps({'action': 'dependencies_required'}))
        except Exception as exc:
            code = str(exc) if isinstance(exc, RuntimeError) else type(exc).__name__
            print(json.dumps({'action': 'blocked', 'error': code}))
        return
    task = ROOT / 'tasks' / req['id']
    try:
        atomic(task / 'process.json', {'pid': os.getpid(), 'start': Path('/proc/self/stat').read_text().split()[21]})
        execute(req, task, sys.argv[1] == 'reconcile', req.get('existing_only', False))
    except BaseException as exc:
        current = json.loads((task / 'status.json').read_text()) if (task / 'status.json').exists() else {}
        journal_path = task / 'journal.json'
        healthy = journal_path.exists() and json.loads(journal_path.read_text()).get('phase') == 'healthy'
        if healthy and current.get('stage') != 'remote_ready':
            publish_status(task, 'unknown')
        elif current.get('stage') not in ('rolled_back', 'recovery_required', 'remote_ready'):
            # Only expose fixed error codes, never subprocess stderr or config data.
            code = str(exc) if isinstance(exc, RuntimeError) else type(exc).__name__
            publish_status(task, 'error', error=code)
        if current.get('stage') != 'recovery_required' and not healthy:
            with contextlib.suppress(OSError):
                for artifact in ('binary', 'hashes.txt', 'config'):
                    remove(task / artifact)


if __name__ == '__main__':
    main()
