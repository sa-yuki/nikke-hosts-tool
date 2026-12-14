# -*- coding: utf-8 -*-
"""对 cloud.nikke-kr.com 的候选 IP 做真实下载吞吐测试。
做法：对同一个 catalog 文件发 Range 请求，抓 4MB，算 MB/s 与首字节时间。
"""
import socket
import ssl
import time

PATH = "/prdenv/153-b264a06854/StandaloneWindows64/pck/core/153.6.p12/catalog.ndb"
HOST = "cloud.nikke-kr.com"
IPS = [
    "18.65.214.31",   # 当前 hosts 用的
    "43.174.12.42",   # 主域名那个边缘，证书也覆盖 cloud
    "108.156.144.16",
    "18.65.216.36",
    "18.155.202.10",
]
WANT = 4 * 1024 * 1024
TMO = 8

ctx = ssl.create_default_context()
ctx.check_hostname = False
ctx.verify_mode = ssl.CERT_NONE


def speed(ip):
    t_conn = time.perf_counter()
    s = socket.create_connection((ip, 443), timeout=TMO)
    s.settimeout(TMO)
    w = ctx.wrap_socket(s, server_hostname=HOST)
    t_tls = time.perf_counter()
    req = (
        "GET %s HTTP/1.1\r\nHost: %s\r\nRange: bytes=0-%d\r\n"
        "User-Agent: Mozilla/5.0\r\nAccept: */*\r\nConnection: close\r\n\r\n"
        % (PATH, HOST, WANT - 1)
    )
    w.sendall(req.encode())
    buf = b""
    t_first = None
    got = 0
    t0 = time.perf_counter()
    while got < WANT:
        chunk = w.recv(65536)
        if not chunk:
            break
        if t_first is None and b"\r\n\r\n" in (buf + chunk):
            # 头部结束的时刻，作为首字节时间
            t_first = time.perf_counter() - t0
            body_start = (buf + chunk).split(b"\r\n\r\n", 1)[1]
            got += len(body_start)
            buf = b""
            continue
        if buf:
            buf = b""
        got += len(chunk)
        if time.perf_counter() - t0 > 20:
            break
    dt = time.perf_counter() - t0
    w.close()
    status = None
    return {
        "ip": ip,
        "conn_ms": int((t_tls - t_conn) * 1000),
        "first_byte_ms": int((t_first or 0) * 1000),
        "bytes": got,
        "sec": round(dt, 2),
        "kbps": int(got / dt / 1024) if dt > 0 else 0,
    }


WIDTH = max(16, max(len(ip) for ip in IPS) + 2)

print("%-*s %8s %8s %10s %8s %10s" % (WIDTH, "ip", "连接ms", "首字节ms", "下载bytes", "耗时s", "KB/s"))
results = []
for ip in IPS:
    try:
        r = speed(ip)
        results.append(r)
        print("%-*s %8d %8d %10d %8.2f %10d" % (
            WIDTH, r["ip"], r["conn_ms"], r["first_byte_ms"], r["bytes"], r["sec"], r["kbps"]))
    except Exception as e:
        print("%-*s  FAIL  %s: %s" % (WIDTH, ip, type(e).__name__, e))

ok = [r for r in results if r["kbps"] > 0]
if ok:
    ok.sort(key=lambda r: -r["kbps"])
    print("\n最快: %s  %d KB/s" % (ok[0]["ip"], ok[0]["kbps"]))
