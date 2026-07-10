# Security Log Analyser

a python system that goes through login logs and automatically finds suspicious behaviour, like constant failed logins from the same user or ip address and produces a clean, readable security report 

## Features 

- parsing structured  log lines
- Handles arbitrary inputs such as fields in any order, blank lines and missing fields
- tracks login activity per user and ip
- calculates a failure ratio(failed attempts vs overall attempts) for user/ip
- flags suspicious users and ips using count and ratio

## How it works

1. read - goes through data line by line
2. parse - each line is split into key fields (user, ip, action)
3. count - counts successes and failures
4. flag - users/ips are marked as suspicious if they meet:
   - 3 or more failures and 80% plus ratio
5. report - summary 

## Expected Log format
```
2026-01-15T10:23:45Z server1 sshd WARN user=admin ip=192.168.1.100 action=LOGIN_FAILED
```
## Sample output
```
==================================================
SECURITY LOG ANALYSIS REPORT
==================================================
Total log entries processed: 20
Successful logins: 3
Failed logins: 14

-- Per-User Failure Summary --
admin   : 6 failures, 1 success, 85.7% failure rate
bob     : 3 failures, 0 successes, 100.0% failure rate
root    : 3 failures, 0 successes, 100.0% failure rate
emma    : 2 failures, 2 successes, 50.0% failure rate

-- Suspicious Activity Detected --
 admin    — 6 failures, 85.7% failure rate
 bob      — 3 failures, 100.0% failure rate
 root     — 3 failures, 100.0% failure rate

-- Suspicious IPs Detected --
 192.168.1.100   — 6 failures, 85.7% failure rate
 192.168.1.101   — 3 failures, 100.0% failure rate
 203.0.113.5     — 3 failures, 100.0% failure rate
==================================================
```
## how to run
```
python main.py
```

by default it would read from logs/sample.log

## Known limitations / possible next steps

* **Fixed log format** — assumes `key=value` fields; a real-world log source with a different structure (e.g. JSON, Windows Event Logs) would need its own parser
* **Incomplete lines are skipped** — if `user=`, `ip=`, or `action=` is missing, the whole line is ignored rather than partially processed, so some data may be lost
* **Hardcoded thresholds** — the 3-failure / 80%-ratio rule is fixed in the code, not adjustable via command-line arguments
* **No time-window awareness** — 5 failures within 10 seconds and 5 failures spread across a month are treated identically, even though the first is a much stronger attack signal