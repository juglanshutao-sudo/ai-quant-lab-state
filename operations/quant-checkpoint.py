#!/usr/bin/env python3
"""Seal, verify or restore an AES-256-GCM paper account checkpoint.

Use the system Python with the cryptography package. Save only prepares the
local checkout. Keep recovery.key outside Git and back it up separately.
Restore writes paper.sqlite, raw/, status.json and checksums.json into a
new directory. Existing live account files are never overwritten.
"""
import argparse
import base64
from collections import Counter
from contextlib import closing
from datetime import datetime, timezone
import fcntl
import hmac
import hashlib
import io
import json
import os
from pathlib import Path
import re
import sqlite3
import sys
import zipfile
import zlib
from tempfile import NamedTemporaryFile, TemporaryDirectory
from urllib.parse import parse_qs, urlsplit

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

ACCOUNT = "20261130-01"
GENESIS = "d077208214db5f5eee24f929d11dd3f287ce64960d181f9d9f5b52fdd4685acb"
DEFAULT_KEY = Path("/workspace/quant-live") / ACCOUNT / "recovery.key"
MAGIC = b"AQL-CP1\x00"
AAD = MAGIC + ACCOUNT.encode()
MAGIC2 = b"AQL-CP2\x00"
OBJ_MAGIC = b"AQL-OBJ2\x00"
BLOCK_SIZE = 64 * 1024

ZERO = "0" * 64
HASH = re.compile(r"[0-9a-f]{64}")
BODY = re.compile(r"\d{8}T\d{6}-[0-9a-f]{10}\.body")
PRIVATE_VALUE = re.compile(
    r"-----BEGIN [A-Z ]*PRIVATE KEY-----|github_pat_[A-Za-z0-9_]{20,}|"
    r"gh[pousr]_[A-Za-z0-9]{20,}|sk-[A-Za-z0-9_-]{20,}|"
    r"\b(?:Bearer|Basic)\s+[A-Za-z0-9_./+=-]{16,}", re.IGNORECASE)
FIELDS = ("kind", "event_key", "logical_at", "recorded_at", "payload", "previous_hash")


def sha(data):
    return hashlib.sha256(data).hexdigest()


def file_hash(path):
    with path.open("rb") as source:
        return hashlib.file_digest(source, "sha256").hexdigest()


def canonical(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False)


def encoded(value):
    return (json.dumps(value, ensure_ascii=False, sort_keys=True, indent=2, allow_nan=False) + "\n").encode()


def child(root, relative):
    path = root / relative
    if not path.is_relative_to(root) or path.resolve() != path:
        raise ValueError("unexpected archive path or symlink")
    return path


def readonly(path, immutable=False):
    suffix = "?mode=ro&immutable=1" if immutable else "?mode=ro"
    return sqlite3.connect(path.resolve(strict=True).as_uri() + suffix, uri=True, timeout=10)


def archive_ref(receipts, ref):
    name, digest, url = ref["body_file"], ref["sha256"], ref["url"]
    if not BODY.fullmatch(name) or not HASH.fullmatch(digest):
        raise ValueError("malformed ledger receipt")
    parts = urlsplit(url)
    if parts.netloc == "query1.finance.yahoo.com":
        allowed = {"interval", "range", "includePrePost", "events"}
        endpoint = parts.path in ("/v8/finance/chart/AAPL", "/v8/finance/chart/MSFT")
    elif parts.netloc == "push2his.eastmoney.com":
        allowed = {"secid", "fields1", "fields2", "klt", "fqt", "beg", "end", "lmt", "ndays", "iscr"}
        endpoint = parts.path in ("/api/qt/stock/kline/get", "/api/qt/stock/trends2/get")
    else:
        raise ValueError("receipt source is outside the account's public market feeds")
    if parts.scheme != "https" or parts.fragment or not endpoint or not set(parse_qs(parts.query, keep_blank_values=True)) <= allowed:
        raise ValueError("unexpected receipt URL")
    if name in receipts and receipts[name] != (digest, url):
        raise ValueError("conflicting ledger references to the same receipt")
    receipts[name] = (digest, url)


def inspect_ledger(path, previous=None):
    """Read the standalone database exactly as a recovered account would be read."""
    receipts, counts = {}, Counter()
    head, genesis, seq, state, last_recorded = ZERO, None, 0, None, None
    with closing(readonly(path, immutable=True)) as conn:
        conn.row_factory = sqlite3.Row
        if conn.execute("PRAGMA integrity_check").fetchone()[0] != "ok":
            raise ValueError("SQLite integrity check failed")
        tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_schema WHERE type='table'")}
        if tables != {"events"}:
            raise ValueError("unexpected database tables")
        for row in conn.execute("SELECT * FROM events ORDER BY seq"):
            values = [row[k] for k in FIELDS]
            if row["seq"] != seq + 1 or row["previous_hash"] != head or sha(canonical(values).encode()) != row["hash"]:
                raise ValueError("broken journal sequence or hash chain")
            seq, head, last_recorded = row["seq"], row["hash"], row["recorded_at"]
            if PRIVATE_VALUE.search(row["payload"]):
                raise ValueError(f"credential-like material in ledger event {seq}")
            kind, data = row["kind"], json.loads(row["payload"])
            counts[kind] += 1
            if seq == 1:
                stamp = datetime.fromisoformat(row["logical_at"])
                if (kind != "state" or row["event_key"] != "genesis" or stamp.tzinfo is None or
                        stamp.astimezone(timezone.utc).strftime("%Y%m%d") != ACCOUNT.split("-")[0]):
                    raise ValueError("wrong account genesis")
                if head != GENESIS:
                    raise ValueError("genesis hash does not identify the designated new account")
                genesis = head
            if previous and seq == previous["seq"] and head != previous["head"]:
                raise ValueError("new snapshot diverges from the published journal")
            if kind == "state":
                state = data
                if state.get("version") != "codex-paper-v1" or state.get("mode") != "live":
                    raise ValueError("expected the live-data paper ledger")
            elif kind == "observation":
                archive_ref(receipts, data["packet"]["receipt"])
            elif kind == "minute_poll" and data.get("receipt") is not None:
                archive_ref(receipts, data["receipt"])
    if state is None or (previous and seq < previous["seq"]):
        raise ValueError("empty or older ledger")
    return {"seq": seq, "head": head, "genesis": genesis, "recorded_at": last_recorded,
            "counts": dict(counts), "state": state}, receipts


def receipt_files(name, ref, read):
    digest, url = ref
    meta_name = "raw/" + Path(name).with_suffix(".json").name
    body_name = "raw/" + name
    body, metadata = read(body_name), read(meta_name)
    meta = json.loads(metadata)
    if (set(meta) != {"body_file", "sha256", "url", "received_at", "status"} or
            meta["body_file"] != name or meta["status"] != 200 or
            meta["sha256"] != digest or meta["url"] != url or sha(body) != digest):
        raise ValueError(f"receipt bytes or metadata differ from ledger: {name}")
    return {body_name: body, meta_name: metadata}


def get_key(path, create):
    if path.is_symlink() or path.parent.resolve() != path.parent:
        raise ValueError("recovery key may not follow a symlink")
    if create and not path.exists():
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        with NamedTemporaryFile(dir=path.parent) as temp:
            temp.write(base64.urlsafe_b64encode(os.urandom(32)) + b"\n")
            temp.flush()
            os.fsync(temp.fileno())
            try:
                os.link(temp.name, path)
            except FileExistsError:
                pass
    if not path.is_file() or path.stat().st_mode & 0o077:
        raise ValueError("a private mode-0600 recovery key is required")
    key = base64.b64decode(path.read_bytes().strip(), altchars=b"-_", validate=True)
    if len(key) != 32:
        raise ValueError("invalid recovery key length")
    return Crypto(key)


class Crypto:
    def __init__(self, key):
        self.cipher = AESGCM(key)
        self.id_key = hmac.digest(key, b"quant-checkpoint-object-identifiers-v2", "sha256")

    def token(self, namespace, data):
        return hmac.digest(self.id_key, namespace + b"\x00" + data, "sha256").hex()


def decrypt(cipher, envelope):
    if not envelope.startswith(MAGIC):
        raise ValueError("unsupported checkpoint envelope")
    offset = len(MAGIC)
    try:
        return cipher.cipher.decrypt(envelope[offset:offset + 12], envelope[offset + 12:], AAD)
    except InvalidTag:
        raise ValueError("checkpoint authentication failed") from None


def load_envelope(base):
    manifest = json.loads(child(base, "manifest.json").read_bytes())
    digest = manifest["sha256"]
    if (manifest["format"] not in {"aql-aes256gcm-v1", "aql-aes256gcm-v2"} or manifest["account"] != ACCOUNT or
            not HASH.fullmatch(digest) or manifest["file"] != f"snapshots/{digest}.aesgcm"):
        raise ValueError("invalid public checkpoint manifest")
    envelope = child(base, manifest["file"]).read_bytes()
    if sha(envelope) != digest or manifest["bytes"] != len(envelope):
        raise ValueError("ciphertext checksum or length differs from public manifest")
    if not envelope.startswith(MAGIC if manifest["format"].endswith("-v1") else MAGIC2):
        raise ValueError("public checkpoint version mismatch")
    return envelope


def recover_bundle(plaintext, target):
    """Verify every byte and open the recovered account read-only, including the hash chain."""
    with zipfile.ZipFile(io.BytesIO(plaintext)) as bundle:
        checksums = json.loads(bundle.read("checksums.json"))
        names = bundle.namelist()
        if len(names) != len(set(names)) or set(names) != set(checksums) | {"checksums.json"}:
            raise ValueError("archive file inventory mismatch")
        db = target / "paper.sqlite"
        db.write_bytes(bundle.read("paper.sqlite"))
        info, refs = inspect_ledger(db)
        if file_hash(db) != checksums["paper.sqlite"]:
            raise ValueError("restored SQLite checksum mismatch")
        status = bundle.read("status.json")
        if json.loads(status) != info or sha(status) != checksums["status.json"]:
            raise ValueError("restored state differs from verified snapshot")
        (target / "status.json").write_bytes(status)
        (target / "checksums.json").write_bytes(bundle.read("checksums.json"))
        expected_names = {"paper.sqlite", "status.json"}
        (target / "raw").mkdir()
        for name, ref in refs.items():
            for relative, data in receipt_files(name, ref, bundle.read).items():
                if sha(data) != checksums[relative]:
                    raise ValueError("original receipt checksum mismatch")
                child(target, relative).write_bytes(data)
                expected_names.add(relative)
        if expected_names != set(checksums):
            raise ValueError("checkpoint contains files outside its ledger references")
    return info


def publish(base, envelope):
    digest = sha(envelope)
    relative = f"snapshots/{digest}.aesgcm"
    archive = child(base, relative)
    archive.parent.mkdir(parents=True, exist_ok=True)
    manifest = {"format": "aql-aes256gcm-v2", "account": ACCOUNT,
                "file": relative, "sha256": digest, "bytes": len(envelope)}
    with NamedTemporaryFile(dir=archive.parent, prefix=".encrypted-") as temp:
        temp.write(envelope)
        temp.flush()
        os.fsync(temp.fileno())
        try:
            os.link(temp.name, archive)
        except FileExistsError:
            if file_hash(archive) != digest:
                raise ValueError("existing snapshot has unexpected bytes")
    with NamedTemporaryFile(dir=base, delete=False) as pointer:
        try:
            pointer.write(encoded(manifest))
            pointer.flush()
            os.fsync(pointer.fileno())
            os.replace(pointer.name, child(base, "manifest.json"))
        finally:
            Path(pointer.name).unlink(missing_ok=True)


def restore(base, cipher, out):
    envelope = load_envelope(base)
    if envelope.startswith(MAGIC2):
        descriptor = open_descriptor(cipher, envelope)
        def recover(target):
            return recover_v2(base, cipher, descriptor, target, full=True)
    else:
        plaintext = decrypt(cipher, envelope)
        def recover(target):
            return recover_bundle(plaintext, target)
    if out is None:
        with TemporaryDirectory(prefix="quant-verify-") as private:
            return recover(Path(private))
    out = out.absolute()
    out.parent.mkdir(parents=True, exist_ok=True)
    # Reserve a fresh path, so an existing ledger is never replaced.
    out.mkdir(mode=0o700)
    try:
        return recover(out)
    except BaseException:
        import shutil
        shutil.rmtree(out)
        raise


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("operation", choices=["save", "verify", "restore"])
    parser.add_argument("--repo", type=Path, required=True)
    parser.add_argument("--db", type=Path)
    parser.add_argument("--raw-dir", type=Path)
    parser.add_argument("--key", type=Path, default=DEFAULT_KEY)
    parser.add_argument("--out", type=Path)
    args = parser.parse_args()
    if args.operation == "save" and args.db is None:
        parser.error("save requires --db")
    if args.operation == "restore" and args.out is None:
        parser.error("restore requires --out (a new private directory)")
    repo = args.repo.resolve(strict=True)
    if args.key.resolve().is_relative_to(repo) or (args.out and args.out.resolve().is_relative_to(repo)):
        raise ValueError("keep key and recovered plaintext outside the state repository")
    base = child(repo, f"accounts/{ACCOUNT}")
    lock = os.open(repo, os.O_RDONLY | os.O_DIRECTORY)
    try:
        fcntl.flock(lock, fcntl.LOCK_EX if args.operation == "save" else fcntl.LOCK_SH)
        exists = child(base, "manifest.json").exists()
        cipher = get_key(args.key.absolute(), create=args.operation == "save" and not exists)
        if args.operation == "save":
            db = args.db.resolve(strict=True)
            info = save(base, db, (args.raw_dir or db.parent / "raw").resolve(), cipher)
        else:
            info = restore(base, cipher, args.out if args.operation == "restore" else None)
    finally:
        os.close(lock)
    print(json.dumps({"account": ACCOUNT, "seq": info["seq"], "head": info["head"],
                      "manifest": str(base / "manifest.json")}, ensure_ascii=False))


def seal(cipher, magic, additional_data, data):
    nonce = os.urandom(12)
    return magic + nonce + cipher.cipher.encrypt(nonce, zlib.compress(data, 3), magic + ACCOUNT.encode() + additional_data)


def unseal(cipher, magic, additional_data, envelope):
    if not envelope.startswith(magic):
        raise ValueError("unrecognized encrypted object")
    offset = len(magic)
    try:
        data = cipher.cipher.decrypt(envelope[offset:offset + 12], envelope[offset + 12:],
                                     magic + ACCOUNT.encode() + additional_data)
    except InvalidTag:
        raise ValueError("checkpoint object authentication failed") from None
    return zlib.decompress(data)


def open_descriptor(cipher, envelope):
    return json.loads(unseal(cipher, MAGIC2, b"", envelope))


def object_path(base, token):
    if not HASH.fullmatch(token):
        raise ValueError("malformed encrypted object identifier")
    return child(base, f"objects/{token[:2]}/{token}.aesgcm")


def read_object(base, cipher, token):
    return unseal(cipher, OBJ_MAGIC, token.encode(), object_path(base, token).read_bytes())


def put_object(base, cipher, token, data):
    target = object_path(base, token)
    if target.is_file():
        return
    target.parent.mkdir(parents=True, exist_ok=True)
    with NamedTemporaryFile(dir=target.parent, prefix=".encrypted-") as temp:
        temp.write(seal(cipher, OBJ_MAGIC, token.encode(), data))
        temp.flush()
        os.fsync(temp.fileno())
        os.link(temp.name, target)
    if read_object(base, cipher, token) != data:
        raise ValueError("new encrypted object failed restore verification")


def raw_token(cipher, name, ref):
    return cipher.token(b"receipt", canonical([name, *ref]).encode())


def split_receipt(packed):
    size = int.from_bytes(packed[:4], "big")
    if size > len(packed) - 4:
        raise ValueError("invalid receipt metadata length")
    return packed[4:4 + size], packed[4 + size:]


def save_objects(base, cipher, snap, refs, raw_dir, prior):
    blocks = []
    with snap.open("rb") as db:
        while data := db.read(BLOCK_SIZE):
            token = cipher.token(b"sqlite", data)
            put_object(base, cipher, token, data)
            blocks.append(token)
    for name, ref in refs.items():
        token = raw_token(cipher, name, ref)
        if object_path(base, token).is_file():
            continue

        def read_source(relative):
            source = child(raw_dir, Path(relative).name)
            if source.is_file():
                return source.read_bytes()
            if prior and relative in prior.NameToInfo:
                return prior.read(relative)
            raise ValueError(f"missing ledger-referenced receipt: {relative}")

        body, meta = receipt_files(name, ref, read_source).values()
        put_object(base, cipher, token, len(meta).to_bytes(4, "big") + meta + body)
    return blocks


def recover_v2(base, cipher, descriptor, target, full):
    db = target / "paper.sqlite"
    with db.open("xb") as handle:
        for token in descriptor["blocks"]:
            data = read_object(base, cipher, token)
            if token != cipher.token(b"sqlite", data):
                raise ValueError("restored database block hash mismatch")
            handle.write(data)
    checksums = {"paper.sqlite": file_hash(db)}
    if checksums["paper.sqlite"] != descriptor["sqlite_sha256"]:
        raise ValueError("restored database checksum mismatch")
    info, refs = inspect_ledger(db)
    if info != descriptor["status"] or sha(canonical(refs).encode()) != descriptor["receipt_index_sha256"]:
        raise ValueError("restored journal does not match encrypted descriptor")
    status = encoded(info)
    checksums["status.json"] = sha(status)
    (target / "status.json").write_bytes(status)
    if full:
        (target / "raw").mkdir()
    for name, ref in refs.items():
        token = raw_token(cipher, name, ref)
        if not full:
            if not object_path(base, token).is_file():
                raise ValueError("missing prior encrypted market receipt")
            continue
        metadata, body = split_receipt(read_object(base, cipher, token))
        files = receipt_files(name, ref, lambda path: body if path.endswith(".body") else metadata)
        for relative, data in files.items():
            child(target, relative).write_bytes(data)
            checksums[relative] = sha(data)
    if full:
        (target / "checksums.json").write_bytes(encoded(checksums))
    return info


def save(base, db, raw_dir, cipher):
    base.mkdir(parents=True, exist_ok=True)
    prior_bundle = previous = old_descriptor = None
    if child(base, "manifest.json").exists():
        envelope = load_envelope(base)
        if envelope.startswith(MAGIC2):
            old_descriptor = open_descriptor(cipher, envelope)
            previous = old_descriptor["status"]
        else:
            prior_bundle = decrypt(cipher, envelope)
            with zipfile.ZipFile(io.BytesIO(prior_bundle)) as prior:
                previous = json.loads(prior.read("status.json"))
    with TemporaryDirectory(prefix="quant-backup-") as private:
        root = Path(private)
        snap = root / "paper.sqlite"
        with closing(readonly(db)) as live, closing(sqlite3.connect(snap)) as backup:
            live.backup(backup, pages=256, sleep=0.05)
            backup.execute("PRAGMA journal_mode=DELETE")
        info, refs = inspect_ledger(snap, previous)
        recovered = root / "restore-test"
        recovered.mkdir()
        if old_descriptor and info == previous:
            return recover_v2(base, cipher, old_descriptor, recovered, full=False)
        if prior_bundle is None:
            blocks = save_objects(base, cipher, snap, refs, raw_dir, None)
        else:
            with zipfile.ZipFile(io.BytesIO(prior_bundle)) as prior:
                blocks = save_objects(base, cipher, snap, refs, raw_dir, prior)
        descriptor = {"status": info, "blocks": blocks, "sqlite_sha256": file_hash(snap),
                      "receipt_index_sha256": sha(canonical(refs).encode())}
        sealed = seal(cipher, MAGIC2, b"", encoded(descriptor))
        if recover_v2(base, cipher, open_descriptor(cipher, sealed), recovered, full=False) != info:
            raise ValueError("encrypted checkpoint failed read-only restore test")
        publish(base, sealed)
        return info


if __name__ == "__main__":
    try:
        main()
    except (OSError, sqlite3.Error, ValueError, TypeError, KeyError, zipfile.BadZipFile, zlib.error) as error:
        sys.exit(str(error))
