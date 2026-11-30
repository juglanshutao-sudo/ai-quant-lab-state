"""Guard a paper-account watcher and publish authenticated encrypted checkpoints."""
import argparse
from contextlib import closing
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import signal
import sqlite3
import subprocess
import sys
import tarfile
import tempfile
import threading
import time

from quant_lease import GitLease, LeaseError


ACCOUNT = "accounts/20261130-01"
MANIFEST = ACCOUNT + "/manifest.json"
BLOB = re.compile(r"snapshots/([a-f0-9]{64})\.aesgcm")
OPERATIONS = re.compile(r"operations/[A-Za-z0-9_-]+\.(py|sh|md)")
KEYS = {"format", "account", "file", "sha256", "bytes"}
OBJECT = re.compile(r"objects/([a-f0-9]{2})/([a-f0-9]{64})\.aesgcm")
ENVELOPES = (b"AQL-CP1\x00", b"AQL-CP2\x00")
OBJECT_MAGIC = b"AQL-OBJ2\x00"


def account_path(path):
    if path == MANIFEST:
        return True
    if not path.startswith(ACCOUNT + "/"):
        return False
    suffix = path[len(ACCOUNT) + 1:]
    item = OBJECT.fullmatch(suffix)
    return BLOB.fullmatch(suffix) or (item and item[2].startswith(item[1]))



def log(event, **fields):
    print(json.dumps(dict(time=time.time(), event=event, **fields)), flush=True)


def check_manifest(doc):
    if (set(doc) != KEYS or doc["account"] != ACCOUNT.split("/")[1] or
            doc["format"] not in ("aql-aes256gcm-v1", "aql-aes256gcm-v2") or not BLOB.fullmatch(doc["file"]) or
            doc["file"] != f"snapshots/{doc['sha256']}.aesgcm"):
        raise ValueError("invalid public account manifest")
    return ACCOUNT + "/" + doc["file"]


def run_checkpoint(args, verb, root):
    cmd = [args.python, str(args.checkpoint), verb, "--repo", str(root), "--key", str(args.key)]
    if verb == "save":
        cmd.extend(["--db", str(args.db)])
    result = subprocess.run(cmd, capture_output=True, text=True, timeout=600)
    if result.returncode:
        raise RuntimeError(f"checkpoint {verb} failed: {result.stderr.strip()[:400]}")
    return json.loads(result.stdout)


def db_read(path, query, params=()):
    with closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True, timeout=8)) as db:
        return db.execute(query, params).fetchone()


def materialize_account(repo: Path, base: str, target: Path):
    """Export encrypted files from the exact Git revision into an empty private directory."""
    with tempfile.TemporaryFile() as archive:
        subprocess.run(["git", "-C", str(repo), "archive", base, "--", ACCOUNT],
                       stdout=archive, check=True, timeout=150)
        archive.seek(0)
        with tarfile.open(fileobj=archive, mode="r|") as tree:
            for entry in tree:
                if entry.isdir():
                    continue
                if not entry.isfile() or not account_path(entry.name):
                    raise ValueError("unexpected account file in remote checkpoint")
                file = target / entry.name
                file.parent.mkdir(parents=True, exist_ok=True)
                with tree.extractfile(entry) as src, file.open("xb") as out:
                    shutil.copyfileobj(src, out)


def startup(args, lease):
    base = lease.remote_head("refs/heads/main")
    if not base:
        raise LeaseError("expected existing state repository main")
    lease.git("fetch", "--quiet", "--no-tags", "--no-write-fetch-head", lease.remote, base)
    lease.git("merge-base", "--is-ancestor", base, "HEAD")
    # Verify the exact remote pointer, even after a crash left a newer local manifest.
    listing = lease.git("ls-tree", "-r", "--name-only", base, "--", ACCOUNT)
    if not listing:
        return base, 0
    if MANIFEST not in listing.splitlines():
        raise ValueError("remote account exists without manifest")
    with tempfile.TemporaryDirectory(prefix="verify-remote-paper-") as tmp:
        target = Path(tmp)
        materialize_account(args.repo, base, target)
        verified = run_checkpoint(args, "verify", target)
    matching = db_read(args.db, "SELECT hash FROM events WHERE seq=?", (verified["seq"],))
    if matching != (verified["head"],):
        raise ValueError("local ledger is missing the verified remote chain head")
    return base, int(verified["seq"])


def review_commits(lease, base, tip):
    # Validate every new commit, including files deleted in later commits.
    for commit in lease.git("rev-list", f"{base}..{tip}").splitlines():
        parents = lease.git("show", "-s", "--format=%P", commit).split()
        if len(parents) != 1:
            raise ValueError("checkpoint history must extend the current state branch linearly")
        paths = lease.git("diff", "--name-only", parents[0], commit).splitlines()
        for path in paths:
            if not (OPERATIONS.fullmatch(path) or account_path(path)):
                raise ValueError(f"unexpected file in unpublished history: {path}")
            tree = lease.git("ls-tree", commit, "--", path)
            if not tree.startswith(("100644 blob ", "100755 blob ")):
                raise ValueError(f"unexpected file mode or deletion: {path}")
            if path == MANIFEST:
                check_manifest(json.loads(lease.git("show", f"{commit}:{path}")))
            elif path.startswith(ACCOUNT + "/"):
                # Verify incoming encrypted format without decoding binary Git output.
                with tempfile.TemporaryFile() as temp:
                    subprocess.run(["git", "-C", str(lease.repo), "show", f"{commit}:{path}"],
                                   stdout=temp, check=True, timeout=60)
                    temp.seek(0)
                    header = temp.read(10)
                    if "/objects/" in path:
                        if not header.startswith(OBJECT_MAGIC):
                            raise ValueError("expected encrypted checkpoint object")
                    else:
                        if not header.startswith(ENVELOPES):
                            raise ValueError("expected encrypted checkpoint descriptor")
                        temp.seek(0)
                        if hashlib.file_digest(temp, "sha256").hexdigest() != Path(path).stem:
                            raise ValueError("checkpoint filename does not match encrypted content")


class Coordinator:
    def __init__(self, args):
        self.args = args
        self.lease = GitLease(args.repo, remote=args.remote)
        self.stop = threading.Event()
        self.write_lock = threading.RLock()
        self.gate_lock = threading.RLock()
        self.child = None
        self.heartbeat_failure = None
        self.confirmed = False

    def gate(self, status):
        with self.gate_lock:
            if self.stop.is_set() or not self.confirmed:
                return
            data = {"owner": self.lease.owner, "valid_until_epoch": status["expires_at"],
                    "coordinator_pid": os.getpid(), "watch_pid": self.child.pid if self.child else None}
            tmp = self.args.gate.with_suffix(".tmp")
            tmp.write_text(json.dumps(data))
            os.replace(tmp, self.args.gate)

    def halt(self):
        self.stop.set()
        with self.gate_lock:
            self.args.gate.unlink(missing_ok=True)
        if self.child and self.child.poll() is None:
            self.child.terminate()

    def heartbeat(self):
        while not self.stop.wait(45):
            try:
                with self.write_lock:
                    fresh = self.lease.renew()
                self.gate(fresh)
                log("lease_renewed", valid_until_epoch=fresh["expires_at"])
            except Exception as err:
                self.heartbeat_failure = err
                self.halt()
                return

    def snapshot(self, expected):
        args, lease = self.args, self.lease
        saved = run_checkpoint(args, "save", args.repo)
        manifest = json.loads((args.repo / MANIFEST).read_text())
        check_manifest(manifest)
        if lease.git("diff", "--cached", "--name-only"):
            raise ValueError("unexpected staged changes before publishing checkpoint")
        changes = lease.git("ls-files", "--others", "--exclude-standard", "--modified", "--", ACCOUNT).splitlines()
        if any(not account_path(name) for name in changes):
            raise ValueError("unexpected file under account directory; refusing to stage")
        lease.git("add", "--", ACCOUNT)
        if lease.git("diff", "--cached", "--name-only"):
            lease.git("commit", "--quiet", "-m", "Save encrypted paper-account checkpoint",
                      "--", ACCOUNT)
        tip = lease.git("rev-parse", "HEAD")
        if tip != expected:
            review_commits(lease, expected, tip)
        with self.write_lock:
            if self.stop.is_set():
                raise LeaseError("coordinator stopped before publishing")
            status = (lease.publish(tip, expected) if tip != expected else lease.renew())
        self.confirmed = True
        self.gate(status)
        log("checkpoint_confirmed", commit=tip, seq=saved["seq"], chain_head=saved["head"])
        return tip, int(saved["seq"])

    def run(self):
        args = self.args
        self.args.gate.unlink(missing_ok=True)
        self.lease.acquire()
        worker = None
        try:
            worker = threading.Thread(target=self.heartbeat, daemon=True)
            worker.start()
            expected, _ = startup(args, self.lease)
            # The first successful snapshot also renews the lease and opens the gate.
            expected, saved_seq = self.snapshot(expected)
            if args.once:
                return
            if args.watch_command:
                self.child = subprocess.Popen([*args.watch_command, "--lease-gate", str(args.gate)])
                self.gate(self.lease.check())
                log("watcher_started", pid=self.child.pid)
            last_save = time.monotonic()
            while not self.stop.wait(2):
                if self.child and self.child.poll() is not None:
                    raise RuntimeError(f"watcher exited with status {self.child.returncode}")
                current, = db_read(args.db, "SELECT max(seq) FROM events")
                requested = args.trigger.exists()
                elapsed = time.monotonic() - last_save
                due = elapsed >= 300 and current > saved_seq
                if current > saved_seq and not due and not requested:
                    due = bool(db_read(args.db,
                        "SELECT 1 FROM events WHERE seq>? AND kind='observation' AND "
                        "json_extract(payload,'$.order_result.status')='filled' LIMIT 1", (saved_seq,)))
                if due or requested:
                    if requested:
                        args.trigger.unlink(missing_ok=True)
                    expected, saved_seq = self.snapshot(expected)
                    last_save = time.monotonic()
            if self.heartbeat_failure:
                raise self.heartbeat_failure
        finally:
            self.halt()
            if worker:
                worker.join(timeout=80)
            if self.child and self.child.poll() is None:
                try:
                    self.child.wait(timeout=15)
                except subprocess.TimeoutExpired:
                    self.child.kill()
                    self.child.wait()
            try:
                with self.write_lock:
                    self.lease.release()
            except Exception as err:
                log("lease_release_unconfirmed", error=str(err))
            log("stopped", owner=self.lease.owner)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", type=Path, required=True)
    parser.add_argument("--db", type=Path, required=True)
    parser.add_argument("--checkpoint", type=Path)
    parser.add_argument("--python", default=sys.executable)
    parser.add_argument("--remote", default="origin")
    parser.add_argument("--key", type=Path)
    parser.add_argument("--gate", type=Path)
    parser.add_argument("--trigger", type=Path)
    parser.add_argument("--once", action="store_true", help="publish once, release the lease, and exit")
    parser.add_argument("--watch-command", nargs=argparse.REMAINDER,
                        help="watcher executable and arguments; --lease-gate is appended")
    args = parser.parse_args()
    args.repo = args.repo.resolve(strict=True)
    args.db = args.db.resolve(strict=True)
    args.key = (args.key or args.db.with_name("recovery.key")).absolute()
    args.checkpoint = (args.checkpoint or args.repo / "operations/quant-checkpoint.py").resolve(strict=True)
    args.gate = (args.gate or args.db.with_name("writer-gate.json")).absolute()
    args.trigger = (args.trigger or args.db.with_name("checkpoint-now")).absolute()
    for private in (args.key, args.gate, args.trigger, args.db):
        if private.resolve().is_relative_to(args.repo):
            parser.error("runtime data and the recovery key belong outside the state checkout")
    args.gate.parent.mkdir(parents=True, exist_ok=True)
    with args.db.with_name("checkpoint-coordinator.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        coordinator = Coordinator(args)
        def on_stop(*_):
            coordinator.halt()
        for sig in (signal.SIGTERM, signal.SIGINT):
            signal.signal(sig, on_stop)
        coordinator.run()


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        log("failed", error=f"{type(exc).__name__}: {exc}")
        sys.exit(1)
