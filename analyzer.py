"""
analyzer.py

Detection logic for the mini-SIEM. Takes a parsed DataFrame (from log_parser.py)
and returns a DataFrame of alerts.

Detections implemented:
  1. Brute-force        — one IP, one user, N+ failed logins inside a rolling
                           time window.
  2. Password spray      — one IP, M+ distinct users, each with a small number
                           of failed logins, inside a rolling time window.
  3. Impossible travel    — one user has successful logins from two different
                           IPs less than MAX_TRAVEL_MINUTES apart.

Thresholds are intentionally simple/tunable — this mirrors how real SIEM
correlation rules start before being tuned against a baseline of normal traffic.
"""

import pandas as pd
from datetime import timedelta

BRUTE_FORCE_THRESHOLD = 10      # failed attempts
BRUTE_FORCE_WINDOW_MIN = 5      # minutes

SPRAY_MIN_USERS = 5             # distinct users targeted
SPRAY_WINDOW_MIN = 5            # minutes

MAX_TRAVEL_MINUTES = 8           # successful logins from 2 IPs faster than this = suspicious


def detect_brute_force(df: pd.DataFrame) -> pd.DataFrame:
    alerts = []
    failed = df[df["status"] == "failed"].copy()
    for ip, group in failed.groupby("ip"):
        group = group.sort_values("timestamp")
        times = group["timestamp"].tolist()
        for i in range(len(times)):
            window_end = times[i] + timedelta(minutes=BRUTE_FORCE_WINDOW_MIN)
            count = sum(1 for t in times[i:] if t <= window_end)
            if count >= BRUTE_FORCE_THRESHOLD:
                users_hit = group[(group["timestamp"] >= times[i]) & (group["timestamp"] <= window_end)]["user"].unique()
                alerts.append({
                    "type": "Brute Force",
                    "severity": "High",
                    "source_ip": ip,
                    "detail": f"{count} failed logins targeting {list(users_hit)} within {BRUTE_FORCE_WINDOW_MIN} min",
                    "first_seen": times[i],
                })
                break  # one alert per IP is enough for this report
    return pd.DataFrame(alerts)


def detect_password_spray(df: pd.DataFrame) -> pd.DataFrame:
    alerts = []
    failed = df[df["status"] == "failed"].copy()
    for ip, group in failed.groupby("ip"):
        group = group.sort_values("timestamp")
        times = group["timestamp"].tolist()
        for i in range(len(times)):
            window_end = times[i] + timedelta(minutes=SPRAY_WINDOW_MIN)
            window_df = group[(group["timestamp"] >= times[i]) & (group["timestamp"] <= window_end)]
            distinct_users = window_df["user"].nunique()
            if distinct_users >= SPRAY_MIN_USERS:
                alerts.append({
                    "type": "Password Spray",
                    "severity": "High",
                    "source_ip": ip,
                    "detail": f"{distinct_users} distinct usernames attempted within {SPRAY_WINDOW_MIN} min ({len(window_df)} attempts)",
                    "first_seen": times[i],
                })
                break
    return pd.DataFrame(alerts)


def detect_impossible_travel(df: pd.DataFrame) -> pd.DataFrame:
    alerts = []
    success = df[df["status"] == "success"].copy()
    for user, group in success.groupby("user"):
        group = group.sort_values("timestamp")
        rows = group.to_dict("records")
        for i in range(len(rows) - 1):
            a, b = rows[i], rows[i + 1]
            if a["ip"] != b["ip"]:
                gap_min = (b["timestamp"] - a["timestamp"]).total_seconds() / 60
                if gap_min <= MAX_TRAVEL_MINUTES:
                    alerts.append({
                        "type": "Impossible Travel",
                        "severity": "Medium",
                        "source_ip": f"{a['ip']} → {b['ip']}",
                        "detail": f"User '{user}' logged in from two different IPs {gap_min:.1f} min apart",
                        "first_seen": a["timestamp"],
                    })
    return pd.DataFrame(alerts)


def run_all_detections(df: pd.DataFrame) -> pd.DataFrame:
    if df.empty:
        return pd.DataFrame(columns=["type", "severity", "source_ip", "detail", "first_seen"])
    frames = [detect_brute_force(df), detect_password_spray(df), detect_impossible_travel(df)]
    frames = [f for f in frames if not f.empty]
    if not frames:
        return pd.DataFrame(columns=["type", "severity", "source_ip", "detail", "first_seen"])
    alerts = pd.concat(frames, ignore_index=True).sort_values("first_seen").reset_index(drop=True)
    return alerts


if __name__ == "__main__":
    from log_parser import parse_log_file
    df = parse_log_file("sample_logs/auth.log")
    alerts = run_all_detections(df)
    print(f"{len(alerts)} alert(s) generated:\n")
    print(alerts.to_string(index=False))
