#!/workspace/ai-quant-lab/.venv/bin/python
"""Audit one UTC window of the live-data virtual account. All SQLite access is read-only."""
import argparse
import csv
import hashlib
import json
import os
import re
import sqlite3
import sys
import tempfile
from collections import Counter, defaultdict
from contextlib import closing
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace

sys.dont_write_bytecode = True
sys.path.insert(0, '/workspace/ai-quant-lab')
import requests
from quant_lab.assistant.journal import canonical
from quant_lab.assistant.market import Feed
from quant_lab.cloud_feed import _calendar, _packet
from quant_lab.cloud_paper import MARKETS, VERSION, digest, equity, is_fresh, timestamp, validate_packet

STEP = timedelta(minutes=1)
UTC = timezone.utc
FAIL_STATUSES = {'error', 'decision_error', 'proposal_rejected', 'missed_deadline'}
DECISION_FIELDS = ('action', 'shares', 'reason', 'risk')


def floor(t):
    return t.replace(second=0, microsecond=0)


def iso(t):
    return t.isoformat().replace('+00:00', 'Z')


def utc_input(s):
    t = datetime.fromisoformat(s)
    if t.utcoffset() != timedelta(0):
        raise ValueError('supply UTC with Z or +00:00')
    return t.astimezone(UTC)


def require(ok, text):
    if not ok:
        raise ValueError(text)


class SavedFeed(Feed):
    def __init__(self, calendar, meta, body):
        self.calendar, self.meta, self.body = calendar, meta, body

    def request(self, url, params):
        require(self.meta['url'] == requests.Request('GET', url, params=params).prepare().url,
                'original URL differs from expected symbol and five-minute request')
        response = requests.Response()
        response.status_code = 200
        response._content = self.body
        return response, self.meta


def replay(symbol, p, directory, calendar):
    receipt = p['receipt']
    name = receipt['body_file']
    require(re.fullmatch(r'\d{8}T\d{6}-[a-f0-9]{10}\.body', name), 'unexpected receipt filename')
    f = directory / name
    meta, body = json.loads(f.with_suffix('.json').read_bytes()), f.read_bytes()
    require(meta['body_file'] == name and meta['status'] == 200 and meta['url'] == receipt['url'] and
            meta['sha256'] == receipt['sha256'] == hashlib.sha256(body).hexdigest(), 'receipt SHA / metadata mismatch')
    require(timestamp(meta['received_at']) == timestamp(p['received_at']), 'receipt time mismatch')
    if MARKETS[symbol] == 'US':
        require(json.loads(body)['chart']['result'][0]['meta']['dataGranularity'] == '5m', 'source interval mismatch')
    packet = _packet(SavedFeed(calendar, meta, body).fetch(symbol, '5m'), calendar)
    require(timestamp(packet['bar_end']) == timestamp(p['bar_end']) and packet['quality'] == p['quality'],
            'receipt differs from poll bar end or quality')
    validate_packet(packet, 'live', timestamp(p['finished_at']))
    return packet


def ledger(dbfile, start, cutoff):
    """Keep one coherent WAL snapshot and validate its full hash chain before reporting."""
    previous = '0' * 64
    history = []
    before = state = genesis = None
    asof_hash = previous
    past_cutoff = False
    with closing(sqlite3.connect(dbfile.resolve().as_uri()+'?mode=ro', uri=True)) as db:
        db.row_factory = sqlite3.Row
        db.execute('PRAGMA query_only=ON')
        db.execute('BEGIN')
        require(db.execute('PRAGMA quick_check').fetchone()[0] == 'ok', 'SQLite quick_check failed')
        for r in db.execute('SELECT * FROM events ORDER BY seq'):
            value = [r[k] for k in ('kind', 'event_key', 'logical_at', 'recorded_at', 'payload', 'previous_hash')]
            require(previous == r['previous_hash'] and hashlib.sha256(canonical(value).encode()).hexdigest() == r['hash'],
                    'invalid hash chain at seq '+str(r['seq']))
            previous = r['hash']
            at = timestamp(r['recorded_at'])
            if at > cutoff:
                past_cutoff = True
                continue
            require(not past_cutoff, 'nonmonotonic journal clock across as-of cutoff')
            asof_hash = previous
            e = SimpleNamespace(seq=r['seq'], key=r['event_key'], kind=r['kind'], at=at, hash=r['hash'],
                                logical=timestamp(r['logical_at']), p=json.loads(r['payload']))
            history.append(e)
            if e.kind == 'state':
                state = e
                if e.key == 'genesis':
                    genesis = e
                if at < start:
                    before = e
    require(genesis and state and state.p.get('mode') == 'live' and state.p.get('version') == VERSION,
            'no compatible live-mode account as of cutoff')
    return history, before, state, genesis, asof_hash, previous


def balances(state, at):
    if state is None:
        return None
    s = state.p
    accts = {}
    for market, a in s['accounts'].items():
        total, stock = equity(s, market)
        accts[market] = {**a, 'currency': 'USD' if market == 'US' else 'CNY', 'equity': total, 'stock_value': stock,
                         'dividends_receivable': sum(x['amount'] for sym, p in s['positions'].items() if MARKETS[sym] == market
                                                     for x in p['receivables'])}
    active, expired = {}, {}
    for symbol, order in s['pending'].items():
        (expired if timestamp(order['expires']) < at else active)[symbol] = order
    return {'state_recorded_at': iso(state.at), 'state_seq': state.seq, 'accounts': accts, 'positions': s['positions'],
            'pending_active': active, 'pending_expired_awaiting_posting': expired}


def account_activity(events, by_key):
    orders, outcomes = [], []
    for e in events:
        p = e.p
        if e.kind == 'decision' and p['decision']['action'] in ('buy', 'sell'):
            sym = p['packet_id'].split('/')[0]
            state = by_key.get('state:decision:'+p['packet_id'])
            order = state.p['pending'].get(sym) if state else None
            require(order and order['packet_id'] == p['packet_id'], 'order decision missing matching pending state')
            seal = by_key.get('seal:'+p['packet_id'])
            orders.append({'posted_at': iso(e.at), 'symbol': sym, 'effective_at': seal.p['effective_at'] if seal else None,
                           **order})
        if e.kind == 'observation' and p.get('order_result'):
            outcome, sym = p['order_result'], p['packet']['symbol']
        elif e.kind == 'expiry':
            outcome, sym = p, p['symbol']
        else:
            continue
        origin = by_key.get('decision:'+outcome['decision_packet_id'])
        require(origin and origin.seq < e.seq, 'order outcome without prior origin decision')
        side = origin.p['decision']['action']
        result = {'posted_at': iso(e.at), 'symbol': sym, 'side': side, **outcome}
        if outcome['status'] == 'filled':
            seal = by_key.get('seal:'+outcome['decision_packet_id'])
            posted = by_key.get('state:quote:'+p['packet_id'])
            require(posted and posted.seq > e.seq and posted.p['positions'][sym] == p['position'] and
                    posted.p['accounts'][MARKETS[sym]] == p['account'] and sym not in posted.p['pending'] and
                    equity(posted.p, MARKETS[sym])[0] == p['equity'], 'filled order missing matching committed account state')
            require(seal and seal.seq < e.seq and timestamp(seal.p['effective_at']) < timestamp(outcome['bar_start']) and
                    outcome['symbol'] == sym and outcome['side'] == side and
                    origin.p['decision']['shares'] == outcome['shares'] and outcome['price'] > 0 and
                    outcome['fee'] >= 0, 'fill differs from originating sealed order')
        outcomes.append(result)
    return orders, outcomes


def model_receipts(directory, start, cutoff):
    """Group this runtime's saved desk request/answer files by packet-ID."""
    result = defaultdict(list)
    if not directory:
        return result
    for path in (directory/'requests').glob('*.json'):
        match = re.fullmatch(r'([A-Z0-9.]+)-([0-9]{8}T[0-9]{12}Z)', path.stem)
        if not match:
            continue
        sent = datetime.strptime(match[2], '%Y%m%dT%H%M%S%fZ').replace(tzinfo=UTC)
        if not start <= sent <= cutoff:
            continue
        req_bytes = path.read_bytes()
        req = json.loads(req_bytes)
        identity = req['observation']['packet_id']
        answer_file = directory/'answers'/path.name
        if answer_file.is_file():
            ans_bytes = answer_file.read_bytes()
            result[identity].append((match[1], sent, req, json.loads(ans_bytes),
                {'filename': path.name, 'request_sha256': hashlib.sha256(req_bytes).hexdigest(),
                 'answer_sha256': hashlib.sha256(ans_bytes).hexdigest(), 'request_time':iso(sent),
                 'reply_deadline':req['deadline']}))
    return result


def window_flags(r, poll, started_event, by_key, calendar, raw, replies):
    issues = []
    def test(value, msg):
        if not value:
            issues.append(msg)
        return bool(value)
    p = poll.p
    sym, tick = r['symbol'], timestamp(r['minute'])
    started, finished = timestamp(p['started_at']), timestamp(p['finished_at'])
    status = p['status']
    test(poll.key == 'minute:'+tick.isoformat()+':'+sym and poll.logical == tick, 'poll key/time mismatch')
    test(started_event and started_event.key == 'start:'+poll.key and started_event.logical == tick and
         timestamp(started_event.p['started_at']) == started and started_event.seq < poll.seq,
         'missing or inconsistent minute_started')
    test(started <= finished <= poll.at and floor(started) == tick and floor(finished) == tick,
         'poll timing outside scheduled minute')
    test(p.get('market_status') == calendar.status(sym, started), 'calendar mismatch')
    test((not r['market_open']) == (status == 'market_closed') or status in FAIL_STATUSES, 'open/closed status mismatch')
    test(p.get('action') in ('buy','sell','hold','wait') and type(p.get('shares')) is int and
         ((p['shares'] == 0 and p['action'] in ('hold','wait')) or (p['shares'] > 0 and p['action'] in ('buy','sell'))) and
         all(isinstance(p.get(k), str) and p[k].strip() for k in ('reason','risk')), 'invalid action, shares, reason or risk')
    pid = p.get('packet_id')
    obs = by_key.get('quote:'+pid) if pid else None
    decision = by_key.get('decision:'+pid) if pid else None
    seal = by_key.get('seal:'+pid) if pid else None
    action, shares = p.get('action'), p.get('shares')
    test(action in ('buy','sell','hold','wait') and type(shares) is int and
         ((action in ('buy','sell') and shares > 0) or (action in ('hold','wait') and shares == 0)) and
         all(isinstance(p.get(k), str) and p[k].strip() for k in ('reason','risk')), 'action, shares, reason or risk invalid')
    test(status == 'decision' or action in ('hold','wait'), 'fallback or repeat reported active order intent')
    test(status in FAIL_STATUSES | {'decision','market_closed','no_new_bar','untradable','pending_order'},
         'unknown watcher status')
    current = None
    if p.get('received_at'):
        received = timestamp(p['received_at'])
        end = timestamp(p['bar_end'])
        test(started <= received <= finished and floor(received) == tick, 'receipt timing outside scheduled minute')
        test(end == floor(end) and end.minute % 5 == 0 and end <= received and
             calendar.status(sym, end - STEP*5).startswith('交易中'), 'bar timestamp or session mismatch')
        test(pid == sym+'/'+end.isoformat(), 'symbol or packet ID mismatch')
        r['bar_age_sec_at_receipt'] = (received-end).total_seconds()
        current = replay(sym, p, raw, calendar)
        r['raw_replayed'] = True
        r['fresh_at_receipt'] = bool(is_fresh(current, received))
        r['close'] = current['bar']['close']
        if obs:
            sealed_packet = obs.p['packet']
            test(sealed_packet['mode'] == 'live' and sealed_packet['symbol'] == sym and
                 sealed_packet['bar'] == current['bar'] and obs.seq < poll.seq, 'sealed observation mismatch')
        elif status != 'error':
            test(False, 'missing sealed observation')
    elif r['market_open'] and status not in FAIL_STATUSES:
        test(False, 'open-market poll missing receipt')
    if p.get('decision_sealed'):
        valid_seal = test(obs and decision and seal and obs.seq < decision.seq < seal.seq < poll.seq and
             started <= timestamp(decision.p['decided_at']) <= timestamp(seal.p['effective_at']) <= finished and
             decision.p['evidence_sha256'] == digest(obs.p['packet']) and
             decision.p['decision'] == {k:p[k] for k in DECISION_FIELDS}, 'decision, evidence or seal mismatch')
        r['seal_verified'] = valid_seal
    if p.get('proposal') is not None:
        r['proposal_present'] = True
    if status == 'decision':
        if test(r['seal_verified'] and current and p.get('proposal') == decision.p['decision'] and
                is_fresh(obs.p['packet'], timestamp(decision.p['decided_at'])) and
                obs.p['packet'] == current, 'model proposal, fresh evidence or sealing mismatch'):
            r['fresh_model_decision'] = True
    if r['fresh_model_decision'] and replies.get(pid):
        expected_state = by_key['state:quote:'+pid]
        matched = [ref for requested_symbol, sent, req, ans, ref in replies[pid] if
                   requested_symbol == sym and received <= sent <= timestamp(decision.p['decided_at']) and
                   req['observation'] == obs.p and req['state'] == expected_state.p and
                   ans == p['proposal'] == decision.p['decision']]
        if test(len(matched) == 1, 'desk request/answer differs from sealed proposal, state or quote'):
            r['model_io_verified'] = True
            r['model_io_receipt'] = matched[0]
    if status == 'no_new_bar':
        test(decision and seal and seal.seq < poll.seq and seal.at < started and
             p.get('previous_decision') == decision.p['decision'], 'repeated bar missing prior sealed decision')
    if p.get('order_result') is not None:
        test(obs and obs.p.get('order_result') == p['order_result'] and obs.at >= started, 'poll order outcome mismatch')
    return issues


def build(args):
    start, end = utc_input(args.start), utc_input(args.end)
    # The terminal minute named without seconds defaults to its full duration. An exact instant can use --end-instant.
    if end == floor(end) and not args.end_instant:
        end += STEP - timedelta(microseconds=1)
    require(end >= start, '--end precedes --start')
    now = datetime.now(UTC)
    cutoff = min(end, now)
    require(cutoff >= start, 'window starts in the future')
    calendar = _calendar()
    replies = model_receipts(args.model_dir, start, cutoff)
    events, before, state, genesis, asof_hash, head = ledger(args.db, start, cutoff)
    by_key = {e.key:e for e in events}
    slots = defaultdict(list)
    begins = defaultdict(list)
    for e in events:
        if e.kind not in ('minute_poll','minute_started'):
            continue
        m = timestamp(e.p['scheduled_minute'])
        if start <= e.at and floor(start) <= m <= floor(cutoff):
            require(m == floor(m) and e.p['symbol'] in MARKETS, 'bad minute or unsupported symbol in ledger')
            (slots if e.kind == 'minute_poll' else begins)[(m,e.p['symbol'])].append(e)
    window_events = [e for e in events if e.at >= start]
    orders, outcomes = account_activity(events, by_key)
    counts, per_status, rows = Counter(), Counter(), []
    minutes_open, gaps, clean_minutes, observed_minutes = [], [], [], []
    model_proofs = []
    m = floor(start)
    while m <= floor(cutoff):
        expected = 0
        covered = successful = clean = 0
        for sym in MARKETS:
            market_status = calendar.status(sym, m)
            require(market_status != '日历未覆盖', 'exchange calendar outside coverage')
            is_open = market_status.startswith('交易中')
            polls, starts = slots.get((m,sym), []), begins.get((m,sym), [])
            if not is_open and not polls and not starts:
                continue
            expected += int(is_open)
            counts['duplicate_poll_rows'] += max(0,len(polls)-1)
            counts['duplicate_start_rows'] += max(0,len(starts)-1)
            for poll in polls or [None]:
                status = poll.p['status'] if poll else ('started_unfinished' if starts else 'missing')
                r = {'minute': iso(m), 'symbol': sym, 'market_open': is_open, 'status':status,
                     'market_status': market_status, 'raw_replayed':False, 'fresh_at_receipt':False,
                     'seal_verified':False, 'proposal_present':False, 'fresh_model_decision':False, 'model_io_verified':False}
                issues = []
                if poll:
                    for k in ('started_at','finished_at','packet_id','bar_end','received_at','action','shares','reason','risk',
                              'proposal','quality','receipt','order_result','pending_order','position','account','stage','error'):
                        r[k] = poll.p.get(k)
                    try:
                        issues += window_flags(r, poll, starts[0] if len(starts)==1 else None, by_key,
                                               calendar, args.raw_dir or args.db.parent/'raw', replies)
                    except (ValueError, KeyError, IndexError, OSError, TypeError) as exc:
                        issues.append(str(exc))
                    covered += int(is_open and len(polls)==1)
                else:
                    issues.append(status)
                if len(polls)>1 or len(starts)>1:
                    issues.append('duplicate slot')
                r['audit_issues'] = issues
                if issues:
                    r['fresh_model_decision'] = False
                    r['model_io_verified'] = False
                if is_open:
                    clean += int(not issues and status not in FAIL_STATUSES and r['raw_replayed'] and r['fresh_at_receipt'])
                    successful += int(not issues and r['raw_replayed'])
                    per_status[status] += 1
                    for k in ('raw_replayed','fresh_at_receipt','seal_verified','proposal_present','fresh_model_decision','model_io_verified'):
                        counts[k] += int(r[k])
                    counts['reused_sealed_five_minute_bar'] += int(status == 'no_new_bar')
                    counts['verified_stale_or_untradable_receipts'] += int(r['raw_replayed'] and not r['fresh_at_receipt'])
                    counts['missing_polls'] += int(poll is None)
                    counts['finished_after_minute'] += int(poll is not None and timestamp(poll.p['finished_at']) >= m + STEP)
                    counts['reported_timeout_rows'] += int('timeout' in str(r.get('error','')).lower() or
                                                          'timed out' in str(r.get('error','')).lower())
                    counts['poll_failure_status'] += int(status in FAIL_STATUSES)
                    counts['audit_issue_rows'] += int(bool(issues))
                    if r['fresh_model_decision']:
                        model_proofs.append({k:r.get(k) for k in ('minute','symbol','packet_id','received_at','action','shares','reason','risk','model_io_receipt')})
                else:
                    counts['closed_recorded_rows'] += int(bool(poll))
                rows.append(r)
        if expected:
            minutes_open.append(m)
            counts['expected_open_slots'] += expected
            counts['single_recorded_open_slots'] += covered
            if covered<expected:
                gaps.append(iso(m))
            if successful == expected:
                observed_minutes.append(m)
            if clean == expected:
                clean_minutes.append(m)
        m += STEP
    def streak(items):
        best = trailing = 0
        values = set(items)
        previous = None
        for m in minutes_open:
            if previous and previous + STEP != m:
                trailing = 0
            previous = m
            trailing = trailing+1 if m in values else 0
            best = max(best, trailing)
        return {'total':len(items), 'longest_consecutive_open_minutes':best,'trailing_open_minutes':trailing}
    def in_window(item):
        return timestamp(item['posted_at']) >= start
    window_outcomes = [o for o in outcomes if in_window(o)]
    fills = [o for o in outcomes if o['status']=='filled']
    summary = {
        'scope':'live-data paper account', 'window_start':iso(start),'requested_through':iso(end),
        'as_of':iso(cutoff), 'window_ended':end <= now, 'journal_sha256_at_cutoff':asof_hash,
        'journal_snapshot_head_sha256':head, 'genesis_sha256':genesis.hash,
        'genesis_recorded_at':iso(genesis.at), 'window_open_minutes':len(minutes_open),'open_poll_counts':dict(counts),
        'open_statuses':dict(per_status),'minutes_missing_open_slots':gaps,
        'full_receipt_minutes':streak(observed_minutes),'full_fresh_nonfailure_minutes':streak(clean_minutes),
        'fresh_model_decisions':model_proofs, 'model_provenance':'watcher recorded a proposal equal to its sealed decision on freshly replayed evidence; ledger does not identify the model backend',
        'balances_before_start':balances(before,start),'balances_as_of':balances(state,cutoff),
        'orders_posted_in_window':[o for o in orders if in_window(o)], 'order_outcomes_in_window':window_outcomes,
        'model_decisions':model_proofs, 'desk_receipts_checked': bool(args.model_dir),
        'account_at_genesis':balances(genesis,genesis.at), 'account_before_window':balances(before,start),
        'account_at_cutoff':balances(state,cutoff), 'orders_in_window':[o for o in orders if in_window(o)],
        'outcomes_in_window':window_outcomes,
        'fills_in_window':[o for o in window_outcomes if o['status']=='filled'], 'fills_since_account_genesis':fills,
        'order_count_since_account_genesis':len(orders), 'outcome_counts_since_account_genesis':dict(Counter(o['status'] for o in outcomes)),
        'event_counts_in_window':dict(Counter(e.kind for e in window_events)),
    }
    return rows, summary


CSV_FIELDS = ('minute','symbol','market_open','market_status','status','started_at','finished_at','packet_id','bar_end','received_at',
              'bar_age_sec_at_receipt','close','raw_replayed','fresh_at_receipt','seal_verified','proposal_present','fresh_model_decision',
              'model_io_verified','model_io_receipt',
              'action','shares','reason','risk','stage','error','audit_issues','order_result','pending_order','proposal',
              'position','account','quality','receipt')


def cell(v):
    if isinstance(v,(list,dict)):
        return json.dumps(v,ensure_ascii=False,allow_nan=False)
    if isinstance(v,str) and v.startswith(('=','+','-','@','\t','\r')):
        return "'"+v
    return v


def export_pair(csv_target, json_target, rows, summary):
    with (tempfile.TemporaryDirectory(dir=csv_target.parent) as csv_dir,
          tempfile.TemporaryDirectory(dir=json_target.parent) as json_dir):
        csv_temp = Path(csv_dir) / 'minute.csv'
        json_temp = Path(json_dir) / 'summary.json'
        with csv_temp.open('x', encoding='utf-8-sig', newline='') as stream:
            writer = csv.DictWriter(stream, fieldnames=CSV_FIELDS)
            writer.writeheader()
            writer.writerows({k:cell(r.get(k)) for k in CSV_FIELDS} for r in rows)
        with json_temp.open('x', encoding='utf-8') as stream:
            json.dump(summary, stream, ensure_ascii=False, indent=2, allow_nan=False)
            stream.write('\n')
        for path in (csv_temp,json_temp):
            path.chmod(0o600)
        os.link(csv_temp, csv_target)
        try:
            os.link(json_temp,json_target)
        except OSError:
            if csv_target.exists() and csv_temp.samefile(csv_target):
                csv_target.unlink()
            raise


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--db',type=Path,required=True)
    parser.add_argument('--start',required=True,help='UTC start e.g. 2026-11-30T15:15Z')
    parser.add_argument('--end',required=True,help='UTC through minute or instant, inclusive')
    parser.add_argument('--end-instant',action='store_true',help='interpret a whole-minute endpoint as an exact instant')
    parser.add_argument('--csv',type=Path,required=True,help='new file for all expected open slots and recorded closed slots')
    parser.add_argument('--json',type=Path,required=True,help='new file for summary, account history and fills')
    parser.add_argument('--raw-dir',type=Path,help='sidecar/body location; default DB directory/raw')
    parser.add_argument('--model-dir',type=Path,default=Path(__file__).parent/'decisions',
                        help='optional desk requests/ and answers/ source, defaults to decisions/ beside the script')
    args=parser.parse_args()
    if not (args.model_dir/'requests').is_dir():
        args.model_dir = None
    try:
        require(len({p.resolve() for p in (args.db,args.csv,args.json)})==3,'DB and outputs must be distinct')
        require(not args.csv.exists() and not args.json.exists(),'choose two new output files')
        rows, summary = build(args)
        export_pair(args.csv, args.json, rows, summary)
        print(json.dumps({k:summary[k] for k in ('as_of','window_open_minutes','open_statuses','full_receipt_minutes',
                                                  'full_fresh_nonfailure_minutes','open_poll_counts')},ensure_ascii=False))
    except (OSError,ValueError,KeyError,TypeError,sqlite3.Error) as exc:
        parser.exit(1, 'audit failed: '+str(exc)+'\n')


if __name__=='__main__':
    main()
