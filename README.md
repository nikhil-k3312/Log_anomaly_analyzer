# SSH Log Anomaly Analyzer (Mini-SIEM)

A lightweight log analysis tool that parses SSH authentication logs and flags
suspicious patterns — the kind of correlation rules a real SIEM (Splunk, ELK,
Wazuh) runs on ingested auth logs, built from scratch to understand the logic
underneath.

## What it detects

| Detection | Logic |
|---|---|
| **Brute force** | 10+ failed logins against the same target from one IP within a 5-minute window |
| **Password spray** | One IP attempts logins against 5+ distinct usernames within a 5-minute window (low attempts-per-user, designed to dodge simple lockout rules) |
| **Impossible travel** | The same user has successful logins from two different IPs less than 8 minutes apart |

Thresholds are defined at the top of `analyzer.py` and are meant to be tuned —
real SIEM rules start simple like this and get refined against a baseline of
normal traffic to cut false positives.

## Project structure

```
log-anomaly-analyzer/
├── generate_sample_log.py   # creates a synthetic auth.log with 3 embedded attacks
├── log_parser.py            # regex parser: raw log lines -> structured DataFrame
├── analyzer.py               # detection rules (brute force / spray / impossible travel)
├── dashboard.py               # Streamlit UI
├── sample_logs/auth.log      # generated sample log (created by running the generator)
└── requirements.txt
```

## Running it

```bash
pip install -r requirements.txt
python generate_sample_log.py   # creates sample_logs/auth.log
streamlit run dashboard.py
```

Then open the local URL Streamlit prints (usually `http://localhost:8501`).

You can also point it at a **real** `auth.log` file via the "Upload a log file"
option in the sidebar — the parser expects standard `sshd` log lines:

```
Mar  1 08:12:03 server sshd[4021]: Failed password for root from 203.0.113.77 port 51422 ssh2
```

## Why these three detections

They cover three different attacker behaviors that a single "X failed logins"
counter misses on its own:

- **Brute force** — loud and fast, easy to catch with a simple threshold.
- **Password spray** — deliberately *stays under* per-user lockout thresholds
  by spreading attempts across many accounts instead of hammering one.
- **Impossible travel** — doesn't involve any failed logins at all; the
  credentials are already valid, so the only signal is the geography/timing
  of successful logins.

## Possible extensions

- GeoIP lookup to replace "different IP" with real physical-distance/speed checks
- Slack/email webhook on new alerts
- Persist alerts to SQLite instead of recomputing on each run
