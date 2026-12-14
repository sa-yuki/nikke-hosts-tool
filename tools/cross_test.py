# -*- coding: utf-8 -*-
"""交叉矩阵：每个域名 x 若干个已验证可用的边缘 IP，测 TCP 延迟 + 证书是否覆盖该域名。
目的：确认能不能把多个域名合并到同一个（最快的）边缘 IP 上。
支持 IPv4 / IPv6：IPv6 候选来自 ping-tool/ipv6-seeds.txt。
"""
import socket
import ssl
import time
import tempfile
import os
import json
import ipaddress

TIMEOUT = 1.5
ATTEMPTS = 3

DOMAINS = [
    "nikke-jp.com", "nikke-kr.com", "nikke-en.com",
    "cloud.nikke-kr.com", "cos-dev.nikke-kr.com",
    "jp-lobby.nikke-kr.com", "jp-match.nikke-kr.com",
    "kr-lobby.nikke-kr.com", "kr-match.nikke-kr.com",
    "global-lobby.nikke-kr.com", "global-match.nikke-kr.com",
    "us-lobby.nikke-kr.com", "us-match.nikke-kr.com",
]

IPS = [
    "43.174.250.69", "43.132.85.192", "43.174.12.42",
    "43.132.65.38", "43.152.186.225", "108.156.144.16",
    "18.65.214.31", "43.174.196.205",
]

V6_SEED_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..",
                            "ping-tool", "ipv6-seeds.txt")


def load_v6_ips():
    out = []
    try:
        with open(V6_SEED_FILE, "r", encoding="utf-8-sig") as f:
            for line in f:
                s = line.split("#", 1)[0].strip()
                if not s:
                    continue
                for sep in ("=", ",", "\t"):
                    s = s.replace(sep, " ")
                for token in s.split():
                    try:
                        addr = ipaddress.ip_address(token.strip("[]"))
                    except ValueError:
                        continue
                    if addr.version == 6 and addr.is_global and str(addr) not in out:
                        out.append(str(addr))
    except Exception:
        pass
    return out


IPS += load_v6_ips()
WIDTH = max(14, max(len(ip) for ip in IPS) + 2)

ctx = ssl.create_default_context()
ctx.check_hostname = False
ctx.verify_mode = ssl.CERT_NONE


def tcp_ms(ip):
    best = None
    for _ in range(ATTEMPTS):
        s = None
        t0 = time.perf_counter()
        try:
            s = socket.create_connection((ip, 443), timeout=TIMEOUT)
            dt = int((time.perf_counter() - t0) * 1000)
            best = dt if best is None else min(best, dt)
        except Exception:
            pass
        finally:
            if s:
                s.close()
    return best


def cert_names(ip, domain):
    s = None
    try:
        raw = socket.create_connection((ip, 443), timeout=3)
        s = ctx.wrap_socket(raw, server_hostname=domain)
        der = s.getpeercert(binary_form=True)
    except Exception:
        return None
    finally:
        if s:
            s.close()
    try:
        pem = ssl.DER_cert_to_PEM_cert(der)
        fd, path = tempfile.mkstemp(suffix=".pem")
        os.write(fd, pem.encode())
        os.close(fd)
        info = ssl._ssl._test_decode_cert(path)
        os.unlink(path)
        names = [v for k, v in info.get("subjectAltName", ()) if k == "DNS"]
        if not names:
            for rdn in info.get("subject", ()):
                for k, v in rdn:
                    if k == "commonName":
                        names.append(v)
        return names
    except Exception:
        return []


def covers(names, domain):
    if not names:
        return False
    for n in names:
        if n == domain:
            return True
        if n.startswith("*.") and "." in domain and domain.split(".", 1)[1] == n[2:]:
            return True
    return False


lat = {}
for ip in IPS:
    lat[ip] = tcp_ms(ip)

rows = []
print("%-26s" % "domain", end="")
for ip in IPS:
    print("%*s" % (WIDTH, ip), end="")
print()
for d in DOMAINS:
    line = "%-26s" % d
    for ip in IPS:
        if lat[ip] is None:
            cell = "fail"
        else:
            names = cert_names(ip, d)
            cell = ("%dms%s" % (lat[ip], "OK" if covers(names, d) else "--"))
        line += "%*s" % (WIDTH, cell)
        rows.append({"domain": d, "ip": ip, "ms": lat[ip], "match": cell.endswith("OK")})
    print(line)

print("\n== 每域名最优（证书匹配且延迟最低） ==")
best = {}
for d in DOMAINS:
    cand = [r for r in rows if r["domain"] == d and r["match"] and r["ms"] is not None]
    cand.sort(key=lambda r: r["ms"])
    if cand:
        b = cand[0]
        best[d] = b
        alts = ", ".join("%s(%dms)" % (c["ip"], c["ms"]) for c in cand[:3])
        print("  %-26s %-*s %4dms   候选: %s" % (d, WIDTH, b["ip"], b["ms"], alts))
    else:
        print("  %-26s 无匹配" % d)

out = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "results", "cross.json")
with open(out, "w", encoding="utf-8") as f:
    json.dump({"lat": lat, "best": best, "rows": rows}, f, ensure_ascii=False, indent=1)
