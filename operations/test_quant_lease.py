import concurrent.futures
import subprocess
import tempfile
import time
import unittest
from pathlib import Path

from quant_lease import GitLease, LeaseError


def git(path, *args):
    return subprocess.check_output(
        ["git", "-C", str(path), *args], stderr=subprocess.DEVNULL, text=True
    ).strip()


class LeaseTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.remote = self.root / "state.git"
        git(self.root, "init", "--bare", "--initial-branch=main", str(self.remote))
        self.a = self.root / "a"
        self.b = self.root / "b"
        for path in [self.a, self.b]:
            git(self.root, "clone", str(self.remote), str(path))
        for k, v in [("user.name", "Test"), ("user.email", "test@example.invalid")]:
            git(self.a, "config", k, v)
        git(self.a, "commit", "--allow-empty", "-m", "snapshot")
        git(self.a, "push", "origin", "HEAD:main")
        self.base = git(self.a, "rev-parse", "HEAD")
        git(self.a, "commit", "--allow-empty", "-m", "next snapshot")
        self.tip = git(self.a, "rev-parse", "HEAD")

    def test_competing_writers_and_atomic_publication(self):
        writers = [GitLease(self.a), GitLease(self.b)]
        def claim(writer):
            try:
                writer.acquire()
                return writer
            except LeaseError:
                return None
        with concurrent.futures.ThreadPoolExecutor() as executor:
            winners = [w for w in executor.map(claim, writers) if w]
        self.assertEqual(len(winners), 1)
        winner = winners[0]
        loser = next(w for w in writers if w is not winner)
        with self.assertRaises(LeaseError):
            loser.renew()
        winner.release()
        with self.assertRaises(LeaseError):
            winner.check()
        writer = GitLease(self.a)
        writer.acquire()
        writer.renew()
        writer.publish(self.tip, self.base)
        self.assertEqual(git(self.remote, "rev-parse", "refs/heads/main"), self.tip)
        with self.assertRaises(LeaseError):
            writer.publish(self.tip, self.base)

    def test_takeover_between_precheck_and_push_is_fenced(self):
        old = GitLease(self.a, ttl=1)
        old.acquire()
        new = GitLease(self.b)
        original_update = old.update
        def takeover_then_update(*args, **kwargs):
            time.sleep(1.05)
            new.acquire()
            return original_update(*args, **kwargs)
        old.update = takeover_then_update
        with self.assertRaises(LeaseError):
            old.publish(self.tip, self.base)
        self.assertEqual(git(self.remote, "rev-parse", "refs/heads/main"), self.base)
        new.check()

    def test_stale_owner_cannot_renew_or_publish(self):
        old = GitLease(self.a, ttl=1)
        old.acquire()
        time.sleep(1.05)
        new = GitLease(self.b)
        new.acquire()
        for operation in [old.renew, old.release, lambda: old.publish(self.tip, self.base)]:
            with self.assertRaises(LeaseError):
                operation()
        self.assertEqual(git(self.remote, "rev-parse", "refs/heads/main"), self.base)
        new.check()
