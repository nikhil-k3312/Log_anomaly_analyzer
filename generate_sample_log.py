"""
generate_sample_log.py

Generates a synthetic SSH auth.log with realistic normal login traffic
PLUS three embedded attack patterns, so the analyzer has something to catch:

  1. Brute-force: one IP hammering a single user with failed logins.
  2. Password spray: one IP trying many different users with a few attempts each.
  3. Impossible travel: one legitimate user logging in successfully from
     two different IPs within a short time window.

Run:
    python generate_sample_log.py
Produces:
    sample_logs/auth.log
"""

import random
from datetime import datetime, timedelta

random.seed(42)

USERS = ["nikhil", "admin", "root", "deploy", "backup", "svc_api", "jsmith", "dbadmin"]
NORMAL_IPS = ["192.168.1.14", "192.168.1.22", "10.0.0.7", "10.0.0.19", "172.16.0.5"]
ATTACKER_IP_BF = "203.0.113.77"        # brute-force source
ATTACKER_IP_SPRAY = "198.51.100.23"    # password spray source
TRAVEL_USER = "nikhil"
TRAVEL_IP_A = "10.0.0.19"
TRAVEL_IP_B = "45.33.12.201"           # suspicious foreign-looking IP

MONTHS = ["Jan", "Feb", "Mar"]


def fmt(ts: datetime) -> str:
    return ts.strftime("%b %d %H:%M:%S")


# Each normal user logs in from a consistent "home" IP almost all the time —
# this is what makes a genuine impossible-travel event stand out later.
HOME_IP = {user: ip for user, ip in zip(USERS, NORMAL_IPS * 2)}


def normal_traffic(start: datetime, n=180):
    lines = []
    t = start
    for _ in range(n):
        t += timedelta(seconds=random.randint(20, 600))
        user = random.choice(USERS)
        # 97% of the time use the user's home IP; rare drift to another
        # trusted IP models e.g. VPN/office switch, but stays uncommon.
        ip = HOME_IP[user] if random.random() < 0.97 else random.choice(NORMAL_IPS)
        success = random.random() > 0.08  # occasional real typo/failed login
        if success:
            lines.append(f"{fmt(t)} server sshd[{random.randint(1000,9999)}]: Accepted password for {user} from {ip} port {random.randint(30000,60000)} ssh2")
        else:
            lines.append(f"{fmt(t)} server sshd[{random.randint(1000,9999)}]: Failed password for {user} from {ip} port {random.randint(30000,60000)} ssh2")
    return lines, t


def brute_force(start: datetime, n=60):
    """Many failed attempts against ONE user from ONE ip, fast."""
    lines = []
    t = start
    for _ in range(n):
        t += timedelta(seconds=random.randint(1, 4))
        lines.append(f"{fmt(t)} server sshd[{random.randint(1000,9999)}]: Failed password for root from {ATTACKER_IP_BF} port {random.randint(30000,60000)} ssh2")
    return lines, t


def password_spray(start: datetime, n=40):
    """Few attempts against MANY users from ONE ip."""
    lines = []
    t = start
    for _ in range(n):
        t += timedelta(seconds=random.randint(3, 10))
        user = random.choice(USERS)
        lines.append(f"{fmt(t)} server sshd[{random.randint(1000,9999)}]: Failed password for {user} from {ATTACKER_IP_SPRAY} port {random.randint(30000,60000)} ssh2")
    return lines, t


def impossible_travel(start: datetime):
    """Same user, successful logins from two far-apart IPs within minutes."""
    lines = []
    t = start
    lines.append(f"{fmt(t)} server sshd[{random.randint(1000,9999)}]: Accepted password for {TRAVEL_USER} from {TRAVEL_IP_A} port {random.randint(30000,60000)} ssh2")
    t += timedelta(minutes=3)
    lines.append(f"{fmt(t)} server sshd[{random.randint(1000,9999)}]: Accepted password for {TRAVEL_USER} from {TRAVEL_IP_B} port {random.randint(30000,60000)} ssh2")
    return lines, t


def build_log():
    start = datetime(2026, 3, 1, 8, 0, 0)
    all_lines = []

    part, t = normal_traffic(start, 90)
    all_lines += part

    part, t = brute_force(t + timedelta(minutes=5), 60)
    all_lines += part

    part, t = normal_traffic(t + timedelta(minutes=10), 60)
    all_lines += part

    part, t = password_spray(t + timedelta(minutes=7), 40)
    all_lines += part

    part, t = impossible_travel(t + timedelta(minutes=20))
    all_lines += part

    part, t = normal_traffic(t + timedelta(minutes=5), 60)
    all_lines += part

    return all_lines


if __name__ == "__main__":
    lines = build_log()
    with open("sample_logs/auth.log", "w") as f:
        f.write("\n".join(lines) + "\n")
    print(f"Wrote {len(lines)} log lines to sample_logs/auth.log")
