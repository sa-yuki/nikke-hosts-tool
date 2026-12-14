# -*- coding: utf-8 -*-
"""多轮交错测速：同一批 IP 轮流测，消除"越测越慢/越测越快"的时间漂移。
输出每个 IP 的全部采样 + 中位数，用中位数比较。
"""
import socket
import ssl
import statistics
import time

HOST = "cloud.nikke-kr.com"
PATH = "/prdenv/153-b264a06854/StandaloneWindows64/pck/core/153.6.p12/catalog.ndb"
IPS = ["43.174.12.42", "108.156.144.16", "18.65.214.31", "18.155.202.10", "18.65.216.36"]
ROUNDS = 4
WANT = 4 * 1024 * 1024

ctx = ssl.create_default_context()
ctx.check_hostname = False
ctx.verify_mode = ssl.CERT_NONE


def one(ip):
    s = None
    try:
        t0 = time.perf_counter()
        raw = socket.create_connection((ip, 443), timeout=6)
        s = ctx.wrap_socket(raw, server_hostname=HOST)
        s.settimeout(8)
        tls_ms = int((time.perf_counter() - t0) * 1000)
        req = ("GET %s HTTP/1.1\r\nHost: %s\r\nRange: bytes=0-%d\r\n"
               "User-Agent: Mozilla/5.0\r\nAccept: */*\r\nConnection: close\r\n\r\n"
               % (PATH, HOST, WANT - 1))
        s.sendall(req.encode())
        buf = b""
        body = 0
        t1 = time.perf_counter()
        while body < WANT:
            chunk = s.recv(65536)
            if not chunk:
                break
            if b"\r\n\r\n" not in buf:
                buf += chunk
                if b"\r\n\r\n" in buf:
                    head, rest = buf.split(b"\r\n\r\n", 1)
                    line = head.split(b"\r\n")[0].decode("latin1", "replace")
                    if " 200" not in line and " 206" not in line:
                        return None, tls_ms, line
                    body += len(rest)
                continue
            body += len(chunk)
            if time.perf_counter() - t1 > 20:
                break
        dt = time.perf_counter() - t1
        return int(body / dt / 1024) if dt > 0 and body > 0 else None, tls_ms, "ok"
    except Exception as e:
        return None, None, "%s: %s" % (type(e).__name__, e)
    finally:
        if s:
            s.close()


samples = {ip: [] for ip in IPS}
lat = {ip: [] for ip in IPS}
WIDTH = max(16, max(len(ip) for ip in IPS) + 2)

for r in range(ROUNDS):
    print("第 %d 轮" % (r + 1))
    for ip in IPS:
        kbps, tls_ms, note = one(ip)
        if kbps:
            samples[ip].append(kbps)
            lat[ip].append(tls_ms)
            print("   %-*s %5d KB/s   (TLS %dms)" % (WIDTH, ip, kbps, tls_ms))
        else:
            print("   %-*s 失败: %s" % (WIDTH, ip, note))
        time.sleep(0.3)

print("\n%-*s %8s %8s %8s   %s" % (WIDTH, "IP", "中位数", "最小", "最大", "全部采样(KB/s)"))
print("-" * 78)
rows = []
for ip in IPS:
    xs = samples[ip]
    if not xs:
        print("%-*s %s" % (WIDTH, ip, "全部失败"))
        continue
    med = int(statistics.median(xs))
    rows.append((med, ip))
    print("%-*s %8d %8d %8d   %s" % (WIDTH, ip, med, min(xs), max(xs), xs))

rows.sort(reverse=True)
print("\n按中位数排序：")
for i, (med, ip) in enumerate(rows, 1):
    print("  %d) %-*s %d KB/s" % (i, WIDTH, ip, med))
