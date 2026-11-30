#!/usr/bin/env python3
"""Inspect or start the single-writer coordinator for paper account 20261130-01."""
import argparse
from contextlib import closing
from datetime import datetime, timedelta, timezone
import fcntl
import hashlib
import json
import os
from pathlib import Path
from types import SimpleNamespace
import shlex
import sqlite3
import subprocess
import sys
import tempfile
import time
import uuid

sys.dont_write_bytecode = True
from keep_checkpoint import MANIFEST, materialize_account
from quant_lease import GitLease, LeaseError

ACCOUNT = '20261130-01'


class Blocked(Exception):
    def __init__(self, status, message, **fields):
        super().__init__(message)
        self.status, self.fields = status, fields


def held(path):
    """Probe the same Linux flock used by the coordinator and watcher. Do not create a lock file."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    except FileNotFoundError:
        return False
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return True
        return False
    finally:
        os.close(fd)


def pid_matches(pid, script, option, path):
    if type(pid) is not int or pid < 1:
        return False
    try:
        proc = Path('/proc')/str(pid)
        args = [os.fsdecode(v) for v in (proc/'cmdline').read_bytes().split(b'\0') if v]
        def same(arg, expected):
            candidate = Path(arg)
            if not candidate.is_absolute():
                try:
                    candidate = (proc/'cwd').resolve(strict=True)/candidate
                except OSError:
                    return False
            return candidate.resolve() == expected.resolve()
        has_script = any(Path(v).name == script.name and same(v, script) for v in args[1:])
        for i,value in enumerate(args):
            if value == option and i+1 < len(args):
                return has_script and same(args[i+1], path)
            if value.startswith(option+'='):
                return has_script and same(value[len(option)+1:],path)
        return False
    except (OSError, IndexError, ValueError):
        return False


def owns_lock(pid, path):
    """Check Linux flock's PID and inode when a sandbox hides a process's working directory."""
    if type(pid) is not int or pid<1:
        return False
    try:
        st=path.stat()
        identity = (os.major(st.st_dev), os.minor(st.st_dev), st.st_ino)
        for line in Path('/proc/locks').read_text().splitlines():
            parts=line.split()
            if len(parts)<8 or parts[1]!='FLOCK' or parts[3:5]!=['WRITE',str(pid)]:
                continue
            major,minor,inode=parts[5].split(':')
            if (int(major,16),int(minor,16),int(inode))==identity:
                return True
    except (OSError, ValueError):
        pass
    return False


def local_status(a):
    coord = held(a.runtime/'checkpoint-coordinator.lock')
    writer = held(a.runtime/'paper.sqlite.watch.lock')
    gate = {}
    try:
        document = json.loads(a.gate.read_bytes())
        if isinstance(document, dict):
            uuid.UUID(document['owner'])
            gate = document
    except (FileNotFoundError, KeyError, TypeError, ValueError, AttributeError):
        pass
    try:
        left = float(gate.get('valid_until_epoch', 0)) - time.time()
    except (TypeError, ValueError):
        left = 0
    coordinator_pid, watcher_pid = gate.get('coordinator_pid'), gate.get('watch_pid')
    if coord and writer and left>55:
        coord_matches = pid_matches(coordinator_pid,a.coordinator,'--db',a.db) or owns_lock(
            coordinator_pid,a.runtime/'checkpoint-coordinator.lock')
        watch_matches = pid_matches(watcher_pid,a.watcher,'--lease-gate',a.gate) or owns_lock(
            watcher_pid,a.runtime/'paper.sqlite.watch.lock')
        if coord_matches and watch_matches:
            return {'status':'healthy', 'coordinator_pid':coordinator_pid, 'watch_pid':watcher_pid,
                    'lease_valid_until_epoch':gate['valid_until_epoch']}
    if writer and not coord:
        return {'status':'writer_conflict', 'message':'local writer owns the account lock without the managed coordinator'}
    if coord and writer:
        return {'status':'gate_unconfirmed', 'message':'both locks held; waiting for a valid gate matching both processes'}
    if coord:
        return {'status':'starting', 'message':'coordinator lock held; waiting for checkpoint confirmation and watcher'}
    try:
        launch = json.loads((a.runtime/'ensure-launch.json').read_bytes())
    except (FileNotFoundError, ValueError):
        launch = {}
    if isinstance(launch, dict) and pid_matches(launch.get('pid'), a.coordinator, '--db', a.db):
        return {'status':'starting', 'coordinator_pid':launch['pid'], 'message':'coordinator process started'}
    return {'status':'inactive', 'ledger_exists':a.db.is_file()}


def audit_command(a):
    if not a.audit.is_file() or not a.venv.is_file() or not a.db.is_file():
        return None
    end = datetime.now(timezone.utc).replace(second=0,microsecond=0) - timedelta(minutes=1)
    minute = lambda t: t.strftime('%Y-%m-%dT%H:%MZ')
    name = Path(tempfile.gettempdir()) / ('quant-audit-'+uuid.uuid4().hex[:12])
    return shlex.join(map(str, [a.venv, '-B', a.audit, '--db', a.db, '--model-dir', a.desk,
                      '--start', minute(end-timedelta(minutes=14)), '--end', minute(end),
                      '--csv', name.with_suffix('.csv'), '--json', name.with_suffix('.json')]))


def executable(path, label):
    if not path.is_file() or not os.access(path,os.X_OK):
        raise Blocked('missing_dependency', f'{label} missing or not executable', path=str(path))


def dependencies(a):
    for component in (a.coordinator, a.watcher, a.checkpoint,
                      a.engine/'quant_lab/cloud_watch.py', a.engine/'contracts/cloud_sessions.json'):
        if not component.is_file():
            raise Blocked('missing_dependency','required file missing',path=str(component))
    executable(a.venv, 'engine virtual environment Python')
    executable(a.python, 'checkpoint Python')
    if not a.key.is_file() or a.key.is_symlink() or a.key.stat().st_mode & 0o077:
        raise Blocked('missing_key','supply the existing private recovery key with mode 0600', path=str(a.key))
    if a.coverage and not a.coverage.is_file():
        raise Blocked('missing_dependency','requested coverage index is missing',path=str(a.coverage))
    for command, cwd, reason in [
        ([a.python, '-B', '-c', 'from cryptography.hazmat.primitives.ciphers.aead import AESGCM'],a.repo,
         'checkpoint Python needs cryptography with AESGCM'),
        ([a.venv, '-B', '-c', 'from quant_lab.cloud_feed import _calendar; from quant_lab.cloud_watch import Watcher; _calendar()'],
         a.engine,'project virtual environment or its exchange calendar is incomplete')]:
        p = subprocess.run(list(map(str,command)),cwd=cwd,capture_output=True,text=True,timeout=25)
        if p.returncode:
            raise Blocked('missing_dependency',reason,path=str(command[0]))


def compare_chain(local, remote):
    def read(path):
        return sqlite3.connect(path.as_uri()+'?mode=ro',uri=True,timeout=8)
    from quant_lab.assistant.journal import Journal
    with closing(read(local)) as left, closing(read(remote)) as right:
        for db in (left,right):
            db.execute('PRAGMA query_only=ON')
            db.execute('BEGIN')
        if left.execute('PRAGMA quick_check').fetchone() != ('ok',):
            raise Blocked('local_invalid','local SQLite integrity check failed')
        left.row_factory = sqlite3.Row
        try:
            Journal.verify(SimpleNamespace(db=left))
        except ValueError as exc:
            raise Blocked('local_invalid','local ledger hash chain failed verification') from exc
        finally:
            left.row_factory = None
        tail = 'SELECT seq,hash FROM events ORDER BY seq DESC LIMIT 1'
        a, b = left.execute(tail).fetchone(), right.execute(tail).fetchone()
        if not a or not b or left.execute('SELECT count(*) FROM events').fetchone()[0] != a[0]:
            raise Blocked('local_invalid','empty or discontinuous local journal')
        shared = min(a[0],b[0])
        get = 'SELECT hash FROM events WHERE seq=?'
        if left.execute(get,(shared,)).fetchone() != right.execute(get,(shared,)).fetchone():
            raise Blocked('local_diverged','local and authenticated remote chains differ; existing files preserved',
                          local_seq=a[0],remote_seq=b[0])
        if a[0] < b[0]:
            raise Blocked('local_behind','existing local ledger precedes the authenticated remote; preserved both versions',
                          local_seq=a[0],remote_seq=b[0])
        return {'chain_relation':'equal' if a==b else 'local_unpublished_tail','local_seq':a[0],
                'remote_seq':b[0], 'local_head':a[1], 'remote_head':b[1]}


def run_git(repo, *args):
    return subprocess.run(['git','-C',str(repo),*args],capture_output=True,text=True,
                          env=dict(os.environ,GIT_TERMINAL_PROMPT='0',GIT_OPTIONAL_LOCKS='0'),timeout=30)


def verify_checkout(a, lease, tip):
    branch = run_git(a.repo,'symbolic-ref','--quiet','--short','HEAD')
    if branch.returncode or branch.stdout.strip()!='main':
        raise Blocked('checkout_not_main','expected an attached main branch; preserved checkout')
    dirty = run_git(a.repo,'status','--porcelain=v1','-z','--untracked-files=all')
    if dirty.returncode:
        raise Blocked('checkout_unreadable','could not inspect state checkout')
    # Python bytecode caches are untracked local interpreter output.
    ignored = lambda item: item.startswith('?? ') and '/__pycache__/' in item and item.endswith('.pyc')
    if any(entry and not ignored(entry) for entry in dirty.stdout.split('\0')):
        raise Blocked('checkout_dirty','state checkout has uncommitted changes; existing files preserved')
    head = lease.git('rev-parse','HEAD')
    if head==tip:
        return 'equal'
    if run_git(a.repo,'merge-base','--is-ancestor',tip,head).returncode==0:
        return 'unpublished_local_commits'
    if run_git(a.repo,'merge-base','--is-ancestor',head,tip).returncode==0:
        # Updating an unmodified checkout is a fast-forward. This never replaces an existing account database.
        p = run_git(a.repo,'-c','core.hooksPath=/dev/null','merge','--ff-only','--no-edit',tip)
        if p.returncode:
            raise Blocked('checkout_behind','safe fast-forward of the state checkout failed; preserved local files')
        return 'fast_forwarded_clean_checkout'
    raise Blocked('checkout_diverged','state checkout and remote main have divergent commits; preserved checkout')


def restore(args, source, output):
    command = [args.python, '-B',args.checkpoint, 'restore','--repo',source,'--key',args.key,'--out',output]
    p = subprocess.run(list(map(str,command)),capture_output=True,text=True,timeout=600)
    if p.returncode:
        raise Blocked('restore_failed','authenticated checkpoint verification/restore failed: '+p.stderr.strip()[:350])
    result = json.loads(p.stdout)
    if result.get('account')!=ACCOUNT or not (output/'paper.sqlite').is_file():
        raise Blocked('restore_failed','restored snapshot lacks the requested account')
    return result


def install_new_ledger(a, private):
    # Publish complete receipts first, and the database last; existing files always win races.
    raw = a.runtime/'raw'
    conflicts = [raw, a.db,*[Path(str(a.db)+s) for s in ('-wal','-shm','-journal')]]
    if any(os.path.lexists(path) for path in conflicts[1:]) or raw.is_symlink() or (raw.exists() and not raw.is_dir()):
        raise Blocked('local_orphan','existing database, unexpected raw path or SQLite sidecars require reconciliation')
    expected = {p.name:p for p in (private/'raw').iterdir()}
    created = not raw.exists()
    if created:
        raw.mkdir(mode=0o700)
    for path in raw.iterdir():
        if path.is_symlink() or not path.is_file() or path.name not in expected:
            raise Blocked('local_orphan','unidentified local receipts preserved',file=path.name)
        with path.open('rb') as old, expected[path.name].open('rb') as new:
            if hashlib.file_digest(old,'sha256').digest() != hashlib.file_digest(new,'sha256').digest():
                raise Blocked('local_orphan','local receipt differs from verified checkpoint',file=path.name)
    added = []
    try:
        for name,original in expected.items():
            target = raw/name
            if not target.exists():
                os.link(original,target)
                added.append(target)
        os.link(private/'paper.sqlite',a.db)
    except BaseException:
        for path in added:
            path.unlink(missing_ok=True)
        if created:
            raw.rmdir()
        raise


def cold_start(a):
    sys.path.insert(0,str(a.engine))
    lease = GitLease(a.repo,remote=a.remote)
    _, owner = lease.read()
    if owner.get('expires_at',0)>time.time():
        raise Blocked('remote_busy','existing instance holds the remote writer lease',expires_at=owner['expires_at'])
    tip = lease.remote_head('refs/heads/main')
    if not tip:
        raise Blocked('remote_unavailable','selected remote does not advertise main')
    lease.git('fetch','--quiet','--no-tags','--no-write-fetch-head',a.remote,tip)
    if not lease.git('ls-tree','--name-only',tip,'--',MANIFEST):
        raise Blocked('remote_missing_account','no published manifest for account '+ACCOUNT)
    checkout = verify_checkout(a,lease,tip)
    with tempfile.TemporaryDirectory(prefix='.ensure-',dir=a.runtime) as staging:
        root=Path(staging)
        tree=root/'ciphertext'
        tree.mkdir()
        materialize_account(a.repo,tip,tree)
        recovered=root/'recovered'
        remote=restore(a,tree,recovered)
        state=local_status(a)
        if state['status']!='inactive':
            return state
        if a.db.exists():
            relation=compare_chain(a.db,recovered/'paper.sqlite')
        else:
            install_new_ledger(a,recovered)
            relation={'chain_relation':'restored_verified_remote','remote_seq':remote['seq'],'remote_head':remote['head']}
    state=local_status(a)
    if state['status']!='inactive':
        return state
    cmd=[a.python,'-B','-u',a.coordinator,'--repo',a.repo,'--remote',a.remote,'--db',a.db,'--key',a.key,
         '--gate',a.gate,'--checkpoint',a.checkpoint,'--python',a.python,'--watch-command',
         a.venv,'-B','-u',a.watcher,'--engine',a.engine,'--db',a.db,'--desk',a.desk]
    if a.coverage:
        cmd.extend(['--coverage-index',a.coverage])
    with a.log.open('a',encoding='utf-8') as log:
        child=subprocess.Popen(list(map(str,cmd)),cwd=a.repo,stdin=subprocess.DEVNULL,stdout=log,stderr=log,
                               start_new_session=True,close_fds=True,env=dict(os.environ,PYTHONDONTWRITEBYTECODE='1',
                                                                            GIT_TERMINAL_PROMPT='0'))
    with tempfile.NamedTemporaryFile(dir=a.runtime,mode='w',delete=False) as f:
        json.dump({'pid':child.pid,'started_epoch':time.time()},f)
    os.replace(f.name,a.runtime/'ensure-launch.json')
    for _ in range(12):
        if child.poll() is not None:
            raise Blocked('launch_failed','coordinator exited during startup; inspect private log',exit_code=child.returncode)
        if held(a.runtime/'checkpoint-coordinator.lock'):
            break
        time.sleep(.05)
    return {'status':'starting','coordinator_pid':child.pid,'checkout_relation':checkout,'remote_commit':tip,**relation}


def configure():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--status',action='store_true',help='local, read-only inspection without a remote request or launch')
    for flag,default in [('repo',str(Path(__file__).resolve().parents[1])),('engine','/workspace/ai-quant-lab'),
                         ('runtime','/workspace/quant-live/'+ACCOUNT),('desk','/workspace/scratch/decisions'),
                         ('key',None),('checkpoint',None),('checkpoint-python','/usr/bin/python3'),
                         ('audit-script',None),('coverage-index',None)]:
        p.add_argument('--'+flag,type=Path,default=Path(default) if default else None)
    p.add_argument('--remote',default='origin')
    a=p.parse_args()
    a.repo,a.engine,a.runtime,a.desk=[x.absolute() for x in (a.repo,a.engine,a.runtime,a.desk)]
    a.python=a.checkpoint_python.absolute()
    a.checkpoint=(a.checkpoint or a.repo/'operations/quant-checkpoint.py').absolute()
    a.key=(a.key or a.runtime/'recovery.key').absolute()
    a.audit=(a.audit_script or a.repo/'operations/quant-session-audit.py').absolute()
    a.coverage=a.coverage_index.absolute() if a.coverage_index else None
    a.coordinator=a.repo/'operations/keep_checkpoint.py'
    a.watcher=a.repo/'operations/watch_account.py'
    a.db=a.runtime/'paper.sqlite'
    a.gate=a.runtime/'writer-gate.json'
    a.log=a.runtime/'coordinator.log'
    a.venv=a.engine/'.venv/bin/python'
    return a


def main():
    a=configure()
    os.umask(0o077)
    try:
        state=local_status(a)
        if state['status']=='inactive' and not a.status:
            if any(x.resolve().is_relative_to(a.repo.resolve()) for x in (a.runtime,a.key,a.desk)):
                raise Blocked('invalid_paths','runtime, key and decision desk must remain outside the state checkout')
            dependencies(a)
            a.runtime.mkdir(parents=True,mode=0o700,exist_ok=True)
            with (a.runtime/'ensure-session.lock').open('a') as guard:
                try:
                    fcntl.flock(guard,fcntl.LOCK_EX|fcntl.LOCK_NB)
                except BlockingIOError:
                    raise Blocked('starting','another local ensure is checking the coordinator')
                state=local_status(a)
                if state['status']=='inactive':
                    state=cold_start(a)
    except Blocked as exc:
        state={'status':exc.status,'message':str(exc),**exc.fields}
    except (OSError,ValueError,RuntimeError,KeyError,sqlite3.Error,subprocess.SubprocessError,LeaseError) as exc:
        state={'status':'blocked','message':str(exc)[:400]}
    print(json.dumps({'account':ACCOUNT,**state,'db':str(a.db),'log':str(a.log),
                      'audit_command':audit_command(a)},ensure_ascii=False),flush=True)
    return 0 if state['status'] in ('healthy','starting','inactive') else 2


if __name__=='__main__':
    raise SystemExit(main())
