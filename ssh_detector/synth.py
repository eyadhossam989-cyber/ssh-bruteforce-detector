"""Synthetic SSH auth-log generator with ground-truth labels.

Only reserved documentation IP ranges (RFC 5737) are used, so no real host is
ever referenced:
    198.51.100.0/24, 192.0.2.0/24  -> benign users
    203.0.113.0/24                 -> attackers
Scenarios (label = malicious unless stated):
    benign_normal        normal logins, occasional 1-2 typos
    benign_clumsy        benign users with bursts of 3-4 typos (false-positive stress)
    benign_nat           two users behind one shared office IP
    fast_bruteforce      many attempts per minute from one IP
    password_spraying    one IP, many usernames, 1-2 tries each
    compromise           brute force followed by an accepted login
    slow_bruteforce      one attempt every 1-4 minutes for hours (evasion)
    distributed          many IPs, few tries each, all against 'root'
"""
from __future__ import annotations

import random
from datetime import datetime, timedelta

HOST = "srv01"
BENIGN_USERS = ["alice", "bob", "carol", "dave", "erin", "frank", "grace", "heidi",
                "ivan", "judy", "ops", "deploy", "mallory_admin", "nina", "oscar",
                "peggy", "quinn", "rupert", "sybil", "trent", "ursula", "victor",
                "wendy", "xavier", "yara", "zane", "backup", "dbadmin", "dev1", "dev2"]
ATTACK_USERS = ["root", "admin", "test", "oracle", "ubuntu", "postgres", "git", "guest",
                "user", "pi", "ftp", "mysql", "tomcat", "jenkins", "nagios", "support",
                "hadoop", "redis", "www", "info", "demo", "ec2-user", "vagrant", "bot", "dev"]
REAL_ACCOUNTS = {"root", "ubuntu", "deploy", "ops"}  # accounts that exist on srv01


def _fmt(dt: datetime) -> str:
    return f"{dt:%b} {dt.day:>2} {dt:%H:%M:%S}"


def generate(seed: int = 1, days: int = 14, start: datetime = datetime(2026, 11, 1)):
    """Return (log_lines, labels) where labels = list of (ip, label, scenario)."""
    rng = random.Random(seed)
    ev = []  # (datetime, message)
    labels = {}  # ip -> (label, scenario)
    pools = {"benign": [f"198.51.100.{i}" for i in range(2, 120)] + [f"192.0.2.{i}" for i in range(2, 120)],
             "attack": [f"203.0.113.{i}" for i in range(2, 250)]}
    rng.shuffle(pools["benign"])
    rng.shuffle(pools["attack"])

    def take(kind): return pools[kind].pop()
    def port(): return rng.randint(1024, 65535)
    def fail(t, user, ip):
        inv = "" if user in REAL_ACCOUNTS or user in BENIGN_USERS else "invalid user "
        ev.append((t, f"Failed password for {inv}{user} from {ip} port {port()} ssh2"))
        if inv:
            ev.append((t, f"Invalid user {user} from {ip} port {port()}"))
    def ok(t, user, ip, method=None):
        ev.append((t, f"Accepted {method or rng.choice(['password', 'publickey'])} for {user} from {ip} port {port()} ssh2"))
    def rand_time(): return start + timedelta(seconds=rng.randint(0, days * 86400 - 3600))

    # ---- benign population -------------------------------------------------------
    clumsy = set(rng.sample(BENIGN_USERS, 4))
    nat_ip = take("benign"); labels[nat_ip] = ("benign", "benign_nat")
    for i, user in enumerate(BENIGN_USERS):
        ip = nat_ip if i < 2 else take("benign")
        labels[ip] = ("benign", "benign_nat" if i < 2 else ("benign_clumsy" if user in clumsy else "benign_normal"))
        for day in range(days):
            for _ in range(rng.randint(1, 4)):
                t = start + timedelta(days=day, seconds=rng.randint(7 * 3600, 20 * 3600))
                if user in clumsy and rng.random() < 0.12:
                    typos = rng.randint(3, 4)
                elif rng.random() < 0.2:
                    typos = rng.randint(1, 2)
                else:
                    typos = 0
                for k in range(typos):
                    fail(t, user, ip); t += timedelta(seconds=rng.randint(3, 15))
                ok(t, user, ip)
    # ---- attackers ---------------------------------------------------------------
    for _ in range(6):  # fast brute force
        ip = take("attack"); labels[ip] = ("malicious", "fast_bruteforce")
        t = rand_time()
        for _ in range(rng.randint(40, 300)):
            fail(t, rng.choice(ATTACK_USERS[:8]), ip); t += timedelta(seconds=rng.randint(1, 5))
    for _ in range(3):  # password spraying
        ip = take("attack"); labels[ip] = ("malicious", "password_spraying")
        t = rand_time()
        for u in rng.sample(ATTACK_USERS, 25):
            for _ in range(rng.randint(1, 2)):
                fail(t, u, ip); t += timedelta(seconds=rng.randint(2, 8))
    for _ in range(2):  # compromise
        ip = take("attack"); labels[ip] = ("malicious", "compromise")
        t = rand_time()
        for _ in range(rng.randint(15, 40)):
            fail(t, "ops", ip); t += timedelta(seconds=rng.randint(1, 4))
        ok(t + timedelta(seconds=2), "ops", ip, "password")
    for gap in [(150, 240), (150, 240), (60, 75)]:  # slow brute force
        ip = take("attack"); labels[ip] = ("malicious", "slow_bruteforce")
        t = rand_time()
        for _ in range(rng.randint(25, 45)):
            fail(t, rng.choice(["root", "admin"]), ip); t += timedelta(seconds=rng.randint(*gap))
    for _ in range(2):  # distributed attack on root
        t0 = rand_time()
        for _ in range(8):
            ip = take("attack"); labels[ip] = ("malicious", "distributed")
            t = t0 + timedelta(seconds=rng.randint(0, 600))
            for _ in range(3):
                fail(t, "root", ip); t += timedelta(seconds=rng.randint(20, 90))
    # ---- noise: ignorable sshd lines ----------------------------------------------
    for _ in range(60):
        t = rand_time()
        ev.append((t, rng.choice(["Server listening on 0.0.0.0 port 22.",
                                  f"Received disconnect from 198.51.100.2 port {port()}:11: disconnected by user"])))
    ev.sort(key=lambda x: x[0])
    lines = [f"{_fmt(t)} {HOST} sshd[{rng.randint(1000, 40000)}]: {m}" for t, m in ev]
    # ---- sprinkle malformed lines (parser robustness) -----------------------------
    for pos in sorted(rng.sample(range(len(lines)), 8), reverse=True):
        lines.insert(pos, rng.choice([
            "##### corrupted entry #####",
            "Nov 31 12:00:00 srv01 sshd[1]: Failed password for root from 203.0.113.9 port 22 ssh2",
            "Nov  3 25:00:00 srv01 sshd[1]: Failed password for root from 203.0.113.9 port 22 ssh2",
            "Nov  3 10:00:00 srv01 sshd[1]: Failed password for root from 999.1.1.1 port 22 ssh2",
            "Nov  3 10:00:00 srv01 sshd[1]: Failed password for",
        ]))
    return lines, sorted((ip, lab, sc) for ip, (lab, sc) in labels.items())


def write_dataset(prefix: str, seed: int, **kw):
    lines, labels = generate(seed, **kw)
    with open(f"{prefix}_auth.log", "w", encoding="utf-8", newline="\n") as f:
        f.write("\n".join(lines) + "\n")
    with open(f"{prefix}_labels.csv", "w", encoding="utf-8", newline="\n") as f:
        f.write("ip,label,scenario\n")
        for ip, lab, sc in labels:
            f.write(f"{ip},{lab},{sc}\n")
    return len(lines), len(labels)
