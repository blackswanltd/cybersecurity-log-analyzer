"""Defensive analysis of synthetic authentication logs; Python 3.10+."""
import csv, json, sqlite3, ipaddress
from datetime import datetime, timedelta, timezone
from collections import defaultdict, deque
from pathlib import Path

ROOT = Path(__file__).resolve().parent

def parse(row):
    ts = datetime.fromisoformat(row['timestamp'])
    if ts.tzinfo is None or row['outcome'] not in ('success','failure') or not row['user'].strip():
        raise ValueError('Invalid event')
    return (ts.astimezone(timezone.utc), str(ipaddress.ip_address(row['ip'])), row['user'], row['outcome'])

def detect(events, threshold=5, minutes=5):
    if threshold < 1 or minutes <= 0:
        raise ValueError('Invalid detection parameters')
    windows = defaultdict(deque)
    alerts = []
    for ts, ip, user, outcome in sorted(events):
        q = windows[ip, user]
        while q and ts-q[0] > timedelta(minutes=minutes):
            q.popleft()
        if outcome == 'failure':
            q.append(ts)
            if len(q) == threshold:
                alerts.append(dict(timestamp=ts.isoformat(),ip=ip,user=user,rule='repeated_failures',severity='medium'))
        elif len(q) >= threshold:
            alerts.append(dict(timestamp=ts.isoformat(),ip=ip,user=user,rule='success_after_failures',severity='high'))
            q.clear()
    return alerts

def analyze(source, output):
    events, rejected = [], 0
    with open(source, newline='') as f:
        for row in csv.DictReader(f):
            try: events.append(parse(row))
            except (ValueError, KeyError, TypeError): rejected += 1
    alerts = detect(events)
    output = Path(output); output.mkdir(parents=True, exist_ok=True)
    with sqlite3.connect(output/'security.db') as db:
        db.executescript('DROP TABLE IF EXISTS events; CREATE TABLE events(ts TEXT, ip TEXT, user TEXT, outcome TEXT); CREATE INDEX event_ip ON events(ip);')
        db.executemany('INSERT INTO events VALUES(?,?,?,?)', [(t.isoformat(),i,u,o) for t,i,u,o in events])
        counts = dict(db.execute('SELECT outcome, COUNT(*) FROM events GROUP BY outcome').fetchall())
    report = dict(processed=len(events)+rejected, valid=len(events), rejected=rejected, outcomes=counts, alerts=len(alerts), high=sum(a['severity']=='high' for a in alerts), medium=sum(a['severity']=='medium' for a in alerts))
    (output/'alerts.json').write_text(json.dumps(alerts,indent=2))
    (output/'results.json').write_text(json.dumps(report,indent=2))
    return report

if __name__ == '__main__':
    print(json.dumps(analyze(ROOT/'security_logs.csv', ROOT/'output'),indent=2))
