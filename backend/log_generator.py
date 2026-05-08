"""
Synthetic log generator — produces realistic SSH auth logs and nginx access logs
including normal traffic, brute force attacks, port scans, and credential stuffing.
"""
import os
import random
import string
from datetime import datetime, timedelta

# ── directories ──────────────────────────────────────────────────────────────
LOG_DIR = os.path.join(os.path.dirname(__file__), "..", "logs")
AUTH_LOG = os.path.join(LOG_DIR, "auth.log")
ACCESS_LOG = os.path.join(LOG_DIR, "access.log")

# ── realistic pools ───────────────────────────────────────────────────────────
NORMAL_IPS = [
    "192.168.1.10", "192.168.1.25", "10.0.0.5", "10.0.0.12",
    "172.16.0.3", "172.16.0.8", "203.0.113.50", "198.51.100.22",
]
ATTACK_IPS = [
    "45.33.32.156", "198.20.69.74", "89.248.172.16", "162.142.125.0",
    "71.6.165.200", "185.220.101.47", "194.165.16.72", "91.240.118.172",
    "103.21.244.0", "185.180.143.49",
]
NORMAL_USERS = ["alice", "bob", "charlie", "deploy", "ubuntu", "admin", "john", "sara"]
ATTACK_USERS = [
    "root", "admin", "test", "guest", "user", "oracle", "postgres",
    "mysql", "nagios", "ftpuser", "backup", "pi", "ubnt", "support",
    "info", "webmaster", "mail", "daemon", "ftp",
]
URLS = [
    "/", "/index.html", "/about", "/contact", "/login", "/api/health",
    "/static/main.js", "/static/style.css", "/favicon.ico",
    "/robots.txt", "/sitemap.xml", "/api/users", "/dashboard",
]
ATTACK_URLS = [
    "/admin", "/.env", "/wp-admin/", "/phpmyadmin/", "/.git/config",
    "/etc/passwd", "/backup.zip", "/../../../etc/shadow",
    "/shell.php", "/cmd.php?cmd=id", "/xmlrpc.php",
]
USER_AGENTS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7)",
    "curl/7.68.0",
    "python-requests/2.28.0",
    "Wget/1.20.3 (linux-gnu)",
    "Masscan/1.3.2 (https://github.com/robertdavidgraham/masscan)",
    "Go-http-client/1.1",
    "zgrab/0.x",
    "Nikto/2.1.6",
]
HOSTNAMES = ["web-server-01", "prod-api", "auth-service", "bastion"]


def _random_hostname() -> str:
    return random.choice(HOSTNAMES)


def _fmt_auth(ts: datetime, hostname: str, pid: int, message: str) -> str:
    return ts.strftime(f"%b %d %H:%M:%S") + f" {hostname} sshd[{pid}]: {message}"


def _fmt_access(
    ts: datetime, ip: str, method: str, url: str,
    code: int, size: int, ua: str,
) -> str:
    time_str = ts.strftime("%d/%b/%Y:%H:%M:%S +0000")
    return f'{ip} - - [{time_str}] "{method} {url} HTTP/1.1" {code} {size} "-" "{ua}"'


# ── generators ────────────────────────────────────────────────────────────────

def gen_normal_ssh(lines: list, base_ts: datetime, count: int = 80) -> None:
    for _ in range(count):
        ts = base_ts + timedelta(seconds=random.randint(0, 3600))
        ip = random.choice(NORMAL_IPS)
        user = random.choice(NORMAL_USERS)
        host = _random_hostname()
        pid = random.randint(1000, 65000)
        port = random.randint(50000, 65535)
        if random.random() < 0.85:
            lines.append(_fmt_auth(ts, host, pid,
                f"Accepted password for {user} from {ip} port {port} ssh2"))
        else:
            lines.append(_fmt_auth(ts, host, pid,
                f"Failed password for {user} from {ip} port {port} ssh2"))


def gen_brute_force(lines: list, base_ts: datetime, count: int = 3) -> None:
    """50–80 failed logins from a single attack IP in a short window."""
    for _ in range(count):
        attack_ip = random.choice(ATTACK_IPS)
        user = random.choice(ATTACK_USERS)
        host = _random_hostname()
        pid = random.randint(1000, 65000)
        n_attempts = random.randint(50, 80)
        for i in range(n_attempts):
            ts = base_ts + timedelta(seconds=i * random.randint(1, 4))
            port = random.randint(50000, 65535)
            lines.append(_fmt_auth(ts, host, pid,
                f"Failed password for {user} from {attack_ip} port {port} ssh2"))
        # occasional success at end
        if random.random() < 0.2:
            ts = base_ts + timedelta(seconds=n_attempts * 3 + 5)
            lines.append(_fmt_auth(ts, host, pid,
                f"Accepted password for {user} from {attack_ip} port 22 ssh2"))


def gen_credential_stuffing(lines: list, base_ts: datetime, count: int = 2) -> None:
    """Many different usernames tried from one IP."""
    for _ in range(count):
        attack_ip = random.choice(ATTACK_IPS)
        host = _random_hostname()
        pid = random.randint(1000, 65000)
        random.shuffle(ATTACK_USERS)
        for i, user in enumerate(ATTACK_USERS):
            ts = base_ts + timedelta(seconds=i * random.randint(2, 8))
            port = random.randint(50000, 65535)
            lines.append(_fmt_auth(ts, host, pid,
                f"Failed password for {user} from {attack_ip} port {port} ssh2"))


def gen_port_scan_auth(lines: list, base_ts: datetime, count: int = 2) -> None:
    """Many connection attempts to different ports from one IP."""
    for _ in range(count):
        attack_ip = random.choice(ATTACK_IPS)
        host = _random_hostname()
        pid = random.randint(1000, 65000)
        for i in range(40):
            ts = base_ts + timedelta(seconds=i * random.randint(0, 2))
            port = random.randint(1, 65535)
            lines.append(_fmt_auth(ts, host, pid,
                f"Connection closed by {attack_ip} port {port} [preauth]"))


def gen_normal_nginx(lines: list, base_ts: datetime, count: int = 120) -> None:
    for _ in range(count):
        ts = base_ts + timedelta(seconds=random.randint(0, 3600))
        ip = random.choice(NORMAL_IPS)
        method = random.choices(["GET", "POST", "PUT", "DELETE"],
                                weights=[70, 20, 5, 5])[0]
        url = random.choice(URLS)
        code = random.choices([200, 301, 304, 404, 500],
                              weights=[70, 5, 10, 10, 5])[0]
        size = random.randint(200, 15000)
        ua = random.choice(USER_AGENTS[:3])
        lines.append(_fmt_access(ts, ip, method, url, code, size, ua))


def gen_attack_nginx(lines: list, base_ts: datetime, count: int = 60) -> None:
    for _ in range(count):
        ts = base_ts + timedelta(seconds=random.randint(0, 1800))
        ip = random.choice(ATTACK_IPS)
        method = random.choices(["GET", "POST"], weights=[60, 40])[0]
        url = random.choice(ATTACK_URLS)
        code = random.choices([200, 403, 404, 500], weights=[10, 50, 30, 10])[0]
        size = random.randint(0, 150000) if method == "POST" else random.randint(0, 5000)
        ua = random.choice(USER_AGENTS[3:])
        lines.append(_fmt_access(ts, ip, method, url, code, size, ua))


def gen_large_payload(lines: list, base_ts: datetime, count: int = 15) -> None:
    """Suspicious large POST requests."""
    for _ in range(count):
        ts = base_ts + timedelta(seconds=random.randint(0, 3600))
        ip = random.choice(ATTACK_IPS)
        url = random.choice(["/upload", "/api/submit", "/import", "/api/data"])
        size = random.randint(1_000_000, 50_000_000)
        ua = random.choice(USER_AGENTS)
        lines.append(_fmt_access(ts, ip, "POST", url, 200, size, ua))


# ── main ──────────────────────────────────────────────────────────────────────

def generate_logs() -> None:
    os.makedirs(LOG_DIR, exist_ok=True)

    base_ts = datetime.now() - timedelta(hours=6)
    auth_lines: list[str] = []
    access_lines: list[str] = []

    # auth log entries
    gen_normal_ssh(auth_lines, base_ts, count=120)
    gen_brute_force(auth_lines, base_ts + timedelta(minutes=30), count=4)
    gen_credential_stuffing(auth_lines, base_ts + timedelta(hours=1), count=3)
    gen_port_scan_auth(auth_lines, base_ts + timedelta(hours=2), count=3)
    gen_normal_ssh(auth_lines, base_ts + timedelta(hours=3), count=80)
    gen_brute_force(auth_lines, base_ts + timedelta(hours=4), count=2)

    # nginx access log entries
    gen_normal_nginx(access_lines, base_ts, count=200)
    gen_attack_nginx(access_lines, base_ts + timedelta(minutes=45), count=80)
    gen_large_payload(access_lines, base_ts + timedelta(hours=1, minutes=30), count=20)
    gen_normal_nginx(access_lines, base_ts + timedelta(hours=3), count=100)
    gen_attack_nginx(access_lines, base_ts + timedelta(hours=5), count=40)

    # sort by embedded timestamp (rough sort on string — good enough)
    auth_lines.sort()
    access_lines.sort()

    with open(AUTH_LOG, "w", encoding="utf-8") as f:
        f.write("\n".join(auth_lines) + "\n")

    with open(ACCESS_LOG, "w", encoding="utf-8") as f:
        f.write("\n".join(access_lines) + "\n")

    print(f"[log_generator] Wrote {len(auth_lines)} auth lines -> {AUTH_LOG}")
    print(f"[log_generator] Wrote {len(access_lines)} access lines -> {ACCESS_LOG}")


if __name__ == "__main__":
    generate_logs()
