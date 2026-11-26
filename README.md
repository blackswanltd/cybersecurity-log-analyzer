# Cybersecurity Log Analyzer

AI-assisted educational portfolio project for defensive authentication-log monitoring. Uses only synthetic events and documentation-range IP addresses. No real user credentials or live systems are accessed.

## Features
- CSV ingestion, timestamp and IP validation, rejection counts
- Sliding five-minute window grouped by IP and username
- Medium alert on five failures; high alert on subsequent successful login while the threshold is still met
- SQLite event storage and indexed IP lookup
- JSON alert and summary reports

## Run (Python 3.10+, standard library only)

```sh
python3 generate_logs.py
python3 analyzer.py
python3 -m unittest -v
```

The analyzer writes `output/security.db`, `output/alerts.json` and `output/results.json`. Included root-level reports are sample execution evidence. Run against synthetic logs only unless authorized to process other data.

## Demonstration results
1,071 input rows; 1,070 valid events; 1 rejected row; 160 failed and 910 successful logins; 20 rule alerts (10 medium and 10 high). Seven automated tests passed in the development environment.

## Limitations
Rule alerts are not confirmed attacks. Thresholds are illustrative, not tuned on real security telemetry. Grouping by IP and account misses distributed attacks; no live SIEM integration, threat intelligence or measured false-positive rate. Personal execution and review remain pending.

## Practice extension
Change the threshold and window, run tests, inspect alerts, and explain the effect on investigation workload. Query the SQLite database to summarize failures by IP.
