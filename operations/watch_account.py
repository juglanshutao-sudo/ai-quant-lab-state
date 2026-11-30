"""Run the project's single-writer paper watcher with decisions supplied by the supervising Codex task."""
import argparse
from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import signal
import sys
import threading
import time
import uuid

def emit(path, value):
    temp = path.with_name('.' + uuid.uuid4().hex)
    temp.write_text(json.dumps(value, ensure_ascii=False, allow_nan=False), encoding='utf-8')
    os.replace(temp, path)

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('engine', 'db', 'desk'):
        parser.add_argument('--' + name, type=Path, required=True)
    parser.add_argument('--coverage-index', type=Path)
    parser.add_argument('--lease-gate', type=Path)
    args = parser.parse_args()
    sys.path.insert(0, str(args.engine.resolve()))
    from quant_lab.assistant.journal import Journal
    from quant_lab.cloud_decider import parse_decision
    from quant_lab.cloud_feed import _calendar
    from quant_lab.cloud_paper import MARKETS
    from quant_lab.cloud_watch import Watcher, account_lock
    if not args.db.is_file():
        parser.error('restore the existing live ledger before starting')
    requests, answers = (args.desk / name for name in ('requests', 'answers'))
    for directory in (requests, answers):
        directory.mkdir(parents=True, exist_ok=True)
    stop = threading.Event()
    for signum in (signal.SIGTERM,signal.SIGINT):
        signal.signal(signum, lambda *_: stop.set())
    def owns_lease():
        if not args.lease_gate:
            return True
        try:
            doc = json.loads(args.lease_gate.read_text())
            return float(doc['valid_until_epoch']) > time.time() + 55
        except (OSError, ValueError, KeyError, TypeError):
            return False
    def decide(observation, state):
        packet = observation['packet']
        now = datetime.now(timezone.utc)
        next_minute = now.replace(second=0, microsecond=0) + timedelta(minutes=1)
        deadline = min(next_minute - timedelta(seconds=2), now + timedelta(seconds=21))
        name = packet['symbol'] + '-' + now.strftime('%Y%m%dT%H%M%S%fZ') + '.json'
        emit(requests/name, {'deadline':deadline.isoformat(), 'observation':observation,'state':state})
        while datetime.now(timezone.utc) < deadline and not stop.is_set():
            if (answers/name).is_file():
                decision = parse_decision((answers/name).read_text(encoding='utf-8'))
                if not owns_lease():
                    raise RuntimeError('writer lease expired before decision submission')
                return decision
            stop.wait(0.12)
        raise TimeoutError('本轮未在截止前收到 Codex 模型判断')
    with account_lock(args.db):
        journal = Journal(args.db)
        try:
            cal = _calendar()
            watcher = Watcher(journal, cal, decide, args.db.parent/'raw', coverage_index=args.coverage_index)
            first_tick = True
            while not stop.is_set():
                now = datetime.now(timezone.utc)
                tick = now.replace(second=8, microsecond=0)
                if now > tick + timedelta(seconds=2) and not (first_tick and now.second < 38):
                    tick += timedelta(minutes=1)
                first_tick = False
                if stop.wait(max(0, (tick-now).total_seconds())):
                    break
                if not owns_lease():
                    print('remote writer lease unavailable', flush=True)
                    break
                now = datetime.now(timezone.utc)
                if any(cal.status(s,now).startswith('交易中') for s in MARKETS):
                    rows = watcher.tick(now)
                    print(json.dumps({'minute':rows[0]['scheduled_minute'],'results':[
                        [r['symbol'],r['status'],r['action'],r['shares']] for r in rows
                    ]}, ensure_ascii=False), flush=True)
                stop.wait(max(0,(tick + timedelta(seconds=3)-datetime.now(timezone.utc)).total_seconds()))
        finally:
            journal.db.close()
if __name__ == '__main__':
    main()
