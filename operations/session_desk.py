"""Claim a live paper decision for the supervising Codex session and return its answer."""
import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import sys
import tempfile
import time


NAME = re.compile(r'[A-Z0-9.]+-[0-9]{8}T[0-9]{12}Z\.json')
UTC = timezone.utc


def utcnow():
    return datetime.now(UTC)


def publish(path, value, deadline):
    """A fully written file becomes visible exactly once, under its final name."""
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix='.')
    try:
        with os.fdopen(fd, 'w', encoding='utf-8') as stream:
            json.dump(value, stream, ensure_ascii=False, allow_nan=False)
            stream.flush()
            os.fsync(stream.fileno())
        if utcnow() >= deadline:
            raise TimeoutError('request deadline passed')
        os.link(tmp, path)
    finally:
        os.unlink(tmp)


def load_request(path):
    raw = path.read_bytes()
    request = json.loads(raw)
    deadline = datetime.fromisoformat(request['deadline'])
    if deadline.utcoffset() is None:
        raise ValueError('request deadline needs a timezone')
    return request, deadline, hashlib.sha256(raw).hexdigest()


def evidence(name, doc):
    obs = doc['observation']
    packet = obs['packet']
    market = packet['market']
    state = doc['state']
    return {
        'filename': name, 'deadline': doc['deadline'], 'packet_id': obs['packet_id'],
        'symbol': packet['symbol'], 'market': market, 'currency': packet['currency'],
        'bar_end': packet['bar_end'], 'received_at': packet['observed_at'],
        'quality': packet['quality'], 'bar': packet['bar'], 'indicators': packet['indicators'],
        'equity': obs['equity'], 'cash': obs['account']['cash'], 'position': obs['position'],
        'positions': {s: {'shares': p['shares'], 'mark': p.get('mark')}
                      for s, p in state['positions'].items() if p['shares']},
        'pending': state['pending'],
    }


def get_next(desk, owner, wait_seconds):
    stop = time.monotonic() + wait_seconds
    while True:
        # Writer filenames contain the UTC request minute; all deadlines fall within that minute.
        stamp = utcnow().strftime('%Y%m%dT%H%M')
        for path in sorted((desk/'requests').glob(f'*-{stamp}*.json')):
            if not NAME.fullmatch(path.name) or (desk/'answers'/path.name).exists():
                continue
            claim = desk/'claims'/path.name
            previous = json.loads(claim.read_bytes()) if claim.exists() else None
            if previous is not None and previous.get('owner') != owner:
                continue
            doc, deadline, digest = load_request(path)
            if utcnow() >= deadline:
                continue
            data = evidence(path.name, doc)
            if previous is not None:
                if previous.get('request_sha256') != digest:
                    raise ValueError('claimed request changed')
                return data
            try:
                publish(claim, {'owner': owner, 'request_sha256': digest}, deadline)
            except (FileExistsError, TimeoutError):
                continue
            return data
        remaining = stop - time.monotonic()
        if remaining <= 0:
            return {'status': 'no_pending_request'}
        time.sleep(min(0.15, remaining))


def answer(desk, owner, filename, engine):
    if not NAME.fullmatch(filename):
        raise ValueError('invalid request filename')
    path = desk/'requests'/filename
    _, deadline, digest = load_request(path)
    if utcnow() >= deadline:
        raise TimeoutError('request deadline passed')
    claim = json.loads((desk/'claims'/filename).read_bytes())
    if claim != {'owner': owner, 'request_sha256': digest}:
        raise ValueError('claim owner or request digest mismatch')
    sys.path.insert(0, str(engine.resolve()))
    from quant_lab.cloud_decider import parse_decision
    raw = sys.stdin.buffer.read(16385)
    if len(raw) > 16384:
        raise ValueError('answer exceeds 16384 bytes')
    decision = parse_decision(raw.decode('utf-8'))
    publish(desk/'answers'/filename, decision, deadline)
    return {'status': 'answered', 'filename': filename}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--desk', type=Path, default=Path('/workspace/scratch/decisions'))
    parser.add_argument('--owner', required=True)
    parser.add_argument('--engine', type=Path, default=Path(__file__).resolve().parents[2]/'ai-quant-lab')
    cmds = parser.add_subparsers(dest='command', required=True)
    cmds.add_parser('next').add_argument('--wait', type=int, choices=range(56), default=0, metavar='0..55')
    cmds.add_parser('answer').add_argument('filename')
    args = parser.parse_args()
    if not args.owner.strip() or len(args.owner) > 200:
        parser.error('--owner must be a nonempty unique shift identifier of at most 200 characters')
    try:
        if args.command == 'next':
            (args.desk/'claims').mkdir(parents=True, exist_ok=True)
            result = get_next(args.desk, args.owner, args.wait)
        else:
            result = answer(args.desk, args.owner, args.filename, args.engine)
    except (OSError, ValueError, KeyError, TypeError) as err:
        print(json.dumps({'error': str(err)}, ensure_ascii=False), file=sys.stderr)
        return 1
    print(json.dumps(result, ensure_ascii=False, allow_nan=False, separators=(',',':')))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
