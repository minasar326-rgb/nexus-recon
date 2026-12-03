"""Generates the SYNTHETIC log fixtures used by the accuracy tests (auth_sample.log, access_sample.log).
They are generated, not captured from a real server: every scenario is a known case with a known right answer
(documented in docs/accuracy.md). Run: python tests/fixtures/make_logs.py"""
import datetime as dt
import pathlib

OUT = pathlib.Path(__file__).parent
auth, web = [], []
pid = [1000]


def sysl(t, msg, host="srv"):
    return f"{t.strftime('%b')} {t.day:2d} {t:%H:%M:%S} {host} {msg}"


def attempt(t, ip, user, invalid):
    pid[0] += 1
    p = pid[0]
    if invalid:
        auth.append(sysl(t, f"sshd[{p}]: Invalid user {user} from {ip} port 4{p % 9999}"))
        auth.append(sysl(t, f"sshd[{p}]: Failed password for invalid user {user} from {ip} port 4{p % 9999} ssh2"))
    else:
        auth.append(sysl(t, f"sshd[{p}]: Failed password for {user} from {ip} port 4{p % 9999} ssh2"))


def ok(t, ip, user, method="password"):
    pid[0] += 1
    auth.append(sysl(t, f"sshd[{pid[0]}]: Accepted {method} for {user} from {ip} port 5{pid[0] % 9999} ssh2"))


T0 = dt.datetime(2026, 11, 20, 9, 0, 0)
# A: scan across invalid users (40 attempts / 80 log lines), then a login by an account that was NOT being guessed
for i, u in enumerate(["admin", "test", "oracle", "ubuntu"] * 10):
    attempt(T0 + dt.timedelta(seconds=2 * i), "203.0.113.50", u, True)
ok(T0 + dt.timedelta(minutes=5), "203.0.113.50", "deploy")
# B: legitimate login, THEN a burst from the same address later (success came first)
ok(T0 - dt.timedelta(hours=1), "198.51.100.7", "alice", "publickey")
for i in range(12):
    attempt(T0 + dt.timedelta(minutes=30, seconds=3 * i), "198.51.100.7", "alice", False)
# C: user mistypes once a day for 12 days
for d in range(12):
    attempt(T0 + dt.timedelta(days=d, hours=2), "192.0.2.10", "carol", False)
# D: real compromise: root guessed in a minute, then root password login
for i in range(15):
    attempt(T0 + dt.timedelta(hours=3, seconds=4 * i), "198.51.100.99", "root", False)
ok(T0 + dt.timedelta(hours=3, seconds=70), "198.51.100.99", "root")
# E: sudo
for i in range(30):
    auth.append(sysl(T0 + dt.timedelta(minutes=i), "sudo:    alice : TTY=pts/0 ; PWD=/home/alice ; USER=root ; COMMAND=/usr/bin/apt update"))
for i in range(4):
    auth.append(sysl(T0 + dt.timedelta(minutes=40 + i), "sudo:      bob : 3 incorrect password attempts ; TTY=pts/1 ; PWD=/home/bob ; USER=root ; COMMAND=/bin/bash"))
auth.sort(key=lambda s: dt.datetime.strptime("2026 " + s[:15], "%Y %b %d %H:%M:%S"))


def req(t, ip, method, path, status, size, ua="Mozilla/5.0"):
    web.append(f'{ip} - - [{t.strftime("%d/%b/%Y:%H:%M:%S")} +0000] "{method} {path} HTTP/1.1" {status} {size} "-" "{ua}"')


W = dt.datetime(2026, 11, 20, 10, 0, 0)
for i in range(60):
    req(W + dt.timedelta(seconds=i), "10.0.0.5", "GET", f"/page/{i}", 200, 2000 + i)
for i, p in enumerate(["/search?q=1%27%20or%20%271%27%3D%271", "/item?id=1%20union%20select%201,2,3", "/a?x=../../../etc/passwd", "/b?c=%252e%252e%252fetc/passwd"]):
    req(W + dt.timedelta(seconds=i), "203.0.113.50", "GET", p, 404 if i < 3 else 403, 150)
req(W + dt.timedelta(minutes=1), "198.51.100.20", "GET", "/search?q=1%27%20or%20%271%27%3D%271", 200, 5312)
req(W + dt.timedelta(minutes=2), "192.0.2.77", "GET", "/.env", 200, 512)
for i in range(50):
    req(W + dt.timedelta(seconds=30 * i), "192.0.2.88", "GET", "/actuator/health", 200, 15, "kube-probe/1.28")
for i, p in enumerate("/wp-login.php /phpmyadmin/ /.git/config /manager/html /server-status /admin.php /config.php /backup.sql /xmlrpc.php /cgi-bin/test.cgi /solr/ /jenkins/".split()):
    req(W + dt.timedelta(seconds=i), "203.0.113.9", "GET", p, 404, 150, "sqlmap/1.7")
for i in range(60):
    req(W + dt.timedelta(minutes=i * 10), "192.0.2.60", "GET", "/private/report.pdf", 403, 120)
req(W + dt.timedelta(minutes=3), "192.0.2.31", "GET", "/phpmyadmin/", 404, 150)
(OUT / "auth_sample.log").write_text("\n".join(auth) + "\n")
(OUT / "access_sample.log").write_text("\n".join(web) + "\n")
print(len(auth), "auth lines;", len(web), "web lines")
