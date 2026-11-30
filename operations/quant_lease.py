"""One writer across cloud instances. Use publish() for every remote checkpoint."""
import argparse
import json
import os
import re
import subprocess
import sys
import time
import uuid
from pathlib import Path


LEASE_REF = "refs/heads/quant-writer-lease"


class LeaseError(RuntimeError):
    """Stop writing on this error, including when remote state is unknown."""


class GitLease:
    def __init__(self, repo, owner=None, *, ttl=240, remote="origin"):
        self.repo = Path(repo)
        self.owner = str(uuid.UUID(owner)) if owner else str(uuid.uuid4())
        if not 0 < ttl <= 240:
            raise ValueError("ttl must be between 1 and 240 seconds")
        self.ttl = ttl
        self.remote = remote

    def git(self, *args, data=None):
        env = dict(os.environ, GIT_TERMINAL_PROMPT="0", GIT_AUTHOR_NAME="Paper watch",
                   GIT_COMMITTER_NAME="Paper watch", GIT_AUTHOR_EMAIL="watch@localhost",
                   GIT_COMMITTER_EMAIL="watch@localhost")
        try:
            p = subprocess.run(["git", "-C", str(self.repo), *args], input=data,
                               capture_output=True, text=True, timeout=15, env=env)
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise LeaseError(f"git {args[0]} unavailable or timed out") from exc
        if p.returncode:
            raise LeaseError(f"git {args[0]} failed ({p.returncode}); pause and recheck remote state")
        return p.stdout.strip()

    def remote_head(self, ref):
        line = self.git("ls-remote", "--refs", self.remote, ref)
        if not line:
            return ""
        sha, actual_ref = line.split()
        if actual_ref != ref or not re.fullmatch("[0-9a-f]{40}|[0-9a-f]{64}", sha):
            raise LeaseError("unexpected remote ref")
        return sha

    def read(self):
        sha = self.remote_head(LEASE_REF)
        if not sha:
            return "", {}
        self.git("fetch", "--quiet", "--no-tags", "--no-write-fetch-head", self.remote, sha)
        payload = json.loads(self.git("show", "-s", "--format=%B", sha))
        if payload["version"] != 1:
            raise LeaseError("unrecognized remote lease")
        return sha, payload

    def owned(self):
        sha, lease = self.read()
        if lease.get("owner") != self.owner or lease.get("expires_at", 0) <= time.time():
            raise LeaseError("another instance owns the lease or this lease expired")
        return sha, lease

    def check(self):
        sha, lease = self.owned()
        return dict(lease, ref=sha)

    def update(self, old, *, release=False, snapshot=None):
        lease = {"version": 1, "owner": None if release else self.owner,
                 "expires_at": 0 if release else time.time() + self.ttl}
        tree = self.git("mktree", data="")
        parent = ["-p", old] if old else []
        commit = self.git("commit-tree", tree, *parent, data=json.dumps(lease) + "\n")
        guards = [f"--force-with-lease={LEASE_REF}:{old}"]
        updates = [f"{commit}:{LEASE_REF}"]
        if snapshot:
            ref, expected, tip = snapshot
            guards.append(f"--force-with-lease={ref}:{expected}")
            updates.append(f"{tip}:{ref}")
        # A fresh lease commit forces the server to compare the fencing ref even
        # when a snapshot happens to be identical to its previous version.
        self.git("push", "--atomic", *guards, self.remote, *updates)
        if not release and time.time() >= lease["expires_at"]:
            raise LeaseError("lease already expired when push completed")
        return dict(lease, ref=commit)

    def acquire(self):
        sha, lease = self.read()
        if lease.get("expires_at", 0) > time.time():
            raise LeaseError("remote lease already held")
        return self.update(sha)

    def renew(self):
        sha, _ = self.owned()
        return self.update(sha)

    def release(self):
        sha, _ = self.owned()
        return self.update(sha, release=True)

    def publish(self, commit, expected, *, branch="main"):
        """Publish a descendant of the exact restored snapshot while renewing."""
        ref = f"refs/heads/{branch}"
        if ref == LEASE_REF:
            raise LeaseError("checkpoint and lease branches must differ")
        self.git("check-ref-format", ref)
        if self.remote_head(ref) != expected:
            raise LeaseError("remote snapshot changed since restore or last publication")
        tip = self.git("rev-parse", "--verify", "--end-of-options", f"{commit}^{{commit}}")
        if expected:
            self.git("merge-base", "--is-ancestor", expected, tip)
        old, _ = self.owned()
        return self.update(old, snapshot=(ref, expected, tip))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", default=".")
    parser.add_argument("--owner", help="unique UUID returned by acquire")
    parser.add_argument("--ttl", type=int, default=240)
    parser.add_argument("--remote", default="origin")
    commands = parser.add_subparsers(dest="action", required=True)
    for action in ["acquire", "renew", "check", "release"]:
        commands.add_parser(action)
    publish = commands.add_parser("publish")
    publish.add_argument("--commit", required=True)
    publish.add_argument("--expected", required=True, help="exact previously restored remote SHA")
    publish.add_argument("--branch", default="main")
    args = parser.parse_args()
    if args.action != "acquire" and not args.owner:
        parser.error("--owner is required after acquire")
    lease = GitLease(args.repo, args.owner, ttl=args.ttl, remote=args.remote)
    if args.action == "publish":
        result = lease.publish(args.commit, args.expected, branch=args.branch)
    else:
        result = getattr(lease, args.action)()
    print(json.dumps(result))


if __name__ == "__main__":
    try:
        main()
    except (LeaseError, KeyError, ValueError) as exc:
        print(str(exc), file=sys.stderr)
        sys.exit(1)
