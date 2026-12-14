# -*- coding: utf-8 -*-
"""
NIKKE 国际服 hosts 辅助工具
==========================
双击「启动.bat」即可运行，不需要命令行知识。

它做的事：
  1. 给每个游戏域名找一批候选 IP（A / AAAA + hosts 现有记录 + 内置历史 IP + 手动种子）
  2. 测延迟（TCP 443 握手，多次取最好值）
  3. 查证书（确认这个 IP 真的是在提供该域名，避免选到别人的 IP）
  4. 对下载域名额外测真实下载速度
  5. 汇总成 hosts 清单，可选择直接写入系统（自动备份 + 自动提权）

IPv4 / IPv6 双栈：
  - 默认「自动」模式：每个域名在两种地址族里选实测最优的一个，只写一行
  - 也可强制「仅 IPv4」「仅 IPv6」或「双栈」（同时写 A + AAAA 两行）
  - 写入时会删掉同一域名下不再推荐的其它地址（含旧 IPv6 行），
    否则 Windows 会优先走残留的 AAAA，让刚选好的 IPv4 失效
"""
import ctypes
import hashlib
import http.client
import ipaddress
import json
import os
import re
import shutil
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import time
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from functools import cached_property

if getattr(sys, "frozen", False):
    # 单文件 exe：脚本被解压到临时目录，配置/日志必须落在 exe 旁边
    BASE = os.path.dirname(os.path.abspath(sys.executable))
else:
    BASE = os.path.dirname(os.path.abspath(__file__))
HOSTS = os.environ.get("NIKKE_TOOL_HOSTS") or r"C:\Windows\System32\drivers\etc\hosts"
HOSTS_BAK_DIR = os.path.join(BASE, "backup")
RECOMMENDED = os.path.join(BASE, "hosts-recommended.txt")
LATENCY_ROUNDS = 4        # 计入统计的测量次数
LATENCY_WARMUP = 1        # 预热次数（不计入结果，排除冷启动）
LATENCY_TIMEOUT = 1.5
SPEED_BYTES = 2 * 1024 * 1024
SPEED_SAMPLES = 2
SPEED_TIME_CAP = 6
SPEED_TOP_PER_FAMILY = 5
SPEED_FULL_TOP_N = 8
SPEED_THREADS = 4
SPEED_THREAD_BYTES = 512 * 1024
LATENCY_TOP_N = 6
MAX_CHECK_PER_FAMILY = 8
QUICK_SPEED_BYTES = 256 * 1024

# ---- IP 版本 / IPv6 ----
CONFIG_FILE = os.path.join(BASE, "config.json")
IPV6_SEEDS_FILE = os.path.join(BASE, "ipv6-seeds.txt")

# 内置公共 DNS（UDP 53），用于在系统解析被污染 / 缺记录时聚合更多 A、AAAA。
# 国内优先，海外补足；实际查询会并行进行，失败的服务器会被临时跳过。
IPV4_DNS_SERVERS = (
    "223.5.5.5", "223.6.6.6",            # AliDNS
    "119.29.29.29",                      # DNSPod / 腾讯
    "114.114.114.114", "114.114.115.115",  # 114DNS
    "180.76.76.76", "1.2.4.8", "210.2.4.8",  # 百度 / CNNIC
    "8.8.8.8", "8.8.4.4",                # Google
    "1.1.1.1", "1.0.0.1",                # Cloudflare
    "9.9.9.9", "149.112.112.112",        # Quad9
    "208.67.222.222", "208.67.220.220",  # OpenDNS
    "94.140.14.14", "94.140.15.15",      # AdGuard
    "76.76.2.0",                         # ControlD
    "185.222.222.222",                   # DNS.SB
    "45.90.28.0",                        # NextDNS anycast
    "101.101.101.101", "101.102.103.104",  # Quad101
)
IPV6_DNS_SERVERS = (
    "2400:3200::1", "2400:3200:baba::1",      # AliDNS
    "2402:4e00::", "2402:4e00:1::",           # DNSPod / 腾讯
    "240c::6666", "240c::6644",               # CFIEC IPv6 DNS
    "2606:4700:4700::1111", "2606:4700:4700::1001",  # Cloudflare
    "2001:4860:4860::8888", "2001:4860:4860::8844",  # Google
    "2620:fe::fe", "2620:fe::9",              # Quad9
    "2620:119:35::35", "2620:119:53::53",     # OpenDNS
    "2a10:50c0::ad1:ff", "2a10:50c0::ad2:ff",  # AdGuard
    "2606:1a40::", "2606:1a40:1::",           # ControlD
    "2a09::", "2a11::",                       # DNS.SB
    "2a00:1098:2b::1", "2a00:1098:2c::1",     # UncensoredDNS
)
DNS_SERVERS = tuple(dict.fromkeys(IPV4_DNS_SERVERS + IPV6_DNS_SERVERS))
DNS_TIMEOUT = 1.0
MAX_RESOLVE_PER_FAMILY = 20
# 腾讯云 DNSPod 的公共 DoH；AWS 没有公开递归 DNS，COS 也不是 DNS。
DOH_SERVERS = (
    "https://doh.pub/dns-query",
)
DOH_TIMEOUT = 4.0

IP_MODES = ("auto", "ipv4", "ipv6", "both")
IP_MODE_LABELS = {
    "auto": "自动（每个域名在 IPv4 / IPv6 里选实测最优）",
    "ipv4": "仅 IPv4",
    "ipv6": "仅 IPv6",
    "both": "双栈（同时写 A 和 AAAA 两行）",
}
IP_MODE_SHORT = {"auto": "自动", "ipv4": "仅 IPv4", "ipv6": "仅 IPv6", "both": "双栈"}
IP_MODE = "auto"

# 用来判断本机有没有 IPv6 出口。只做提示，不因为探测失败就丢弃 IPv6 候选：
# 少数网络只对特定目标放行 IPv6，手动填的地址仍然值得试。
IPV6_EGRESS_PROBES = (
    "2400:3200::1",           # AliDNS（国内通常可达）
    "2606:4700:4700::1111",   # Cloudflare DNS
    "2001:4860:4860::8888",   # Google DNS
)

# 域名, 用途, 是否测吞吐
DOMAINS = [
    ("nikke-jp.com", "主域名", False),
    ("nikke-kr.com", "主域名", False),
    ("nikke-en.com", "主域名", False),
    ("cloud.nikke-kr.com", "资源下载", True),
    ("cos-dev.nikke-kr.com", "资源下载", True),
    ("jp-lobby.nikke-kr.com", "日服网关", False),
    ("jp-match.nikke-kr.com", "日服网关", False),
    ("kr-lobby.nikke-kr.com", "韩服网关", False),
    ("kr-match.nikke-kr.com", "韩服网关", False),
    ("global-lobby.nikke-kr.com", "国际服网关", False),
    ("global-match.nikke-kr.com", "国际服网关", False),
    ("sea-lobby.nikke-kr.com", "东南亚网关", False),
    ("sea-match.nikke-kr.com", "东南亚网关", False),
    ("hmt-lobby.nikke-kr.com", "港澳台网关", False),
    ("hmt-match.nikke-kr.com", "港澳台网关", False),
    ("us-lobby.nikke-kr.com", "北美网关", False),
    ("us-match.nikke-kr.com", "北美网关", False),
]

# 内置历史 IP（视频简介 / 评论区 / 之前验证过的），作为额外候选
SEEDS = {
    "nikke-jp.com": ["43.174.12.42", "43.132.85.192", "43.174.75.53", "175.99.198.179", "43.152.182.96"],
    "nikke-kr.com": ["43.174.12.42", "43.132.85.192", "43.174.12.42", "175.99.198.179", "43.152.182.96"],
    "nikke-en.com": ["43.174.12.42", "43.132.65.38", "43.132.85.192", "175.99.198.179"],
    "cloud.nikke-kr.com": ["108.156.144.16", "43.174.12.42", "18.65.214.31", "18.155.202.10", "18.65.216.36"],
    "cos-dev.nikke-kr.com": ["43.174.196.205", "43.152.186.225"],
    "jp-lobby.nikke-kr.com": ["43.174.250.69", "43.174.196.205", "18.65.214.31", "43.152.186.163"],
    "jp-match.nikke-kr.com": ["43.174.250.69", "43.174.196.205", "43.152.43.101"],
    "us-lobby.nikke-kr.com": ["43.174.196.205", "43.152.186.225", "43.174.250.69"],
    "us-match.nikke-kr.com": ["43.174.196.205", "43.152.186.225", "43.174.250.69"],
}
for _d, _, _ in DOMAINS:
    SEEDS.setdefault(_d, []).append("43.174.250.69")

# 内置 IPv6 兜底候选：
# - CloudFront 边缘（2026-12-13 从 UsbEAm 的 NIKKE 规则取出，实测证书有效）
# - EdgeOne 边缘（2026-12-14 用境外 DNS 查 EdgeOne 探针域名得到，逐个过证书）
# 只收已经验证过证书的「域名 -> 地址」组合；主域名 nikke-jp/kr/en 目前没有找到
# 证书匹配的 IPv6 边缘，所以不在表里。地址会漂移，菜单 1/2 会自动动态复测。
BUILTIN_V6_SEEDS = {
    "cloud.nikke-kr.com": [
        "2600:9000:20ef:e200:b:7be6:e1c0:93a1",
        "2600:9000:20ef:f200:b:7be6:e1c0:93a1",
        "2600:9000:20ef:fc00:b:7be6:e1c0:93a1",
        "2600:9000:20ea:3c00:1b:ef38:3680:21",
        "2600:9000:20ea:4000:1b:ef38:3680:21",
        "2600:9000:20ea:8c00:1b:ef38:3680:21",
        "2600:9000:201d:1200:18:a6f3:c0:21",
        "2600:9000:201d:2200:18:a6f3:c0:21",
        "2600:9000:201d:5400:18:a6f3:c0:21",
        "2600:9000:28ac:2600:1d:4618:5c80:21",
    ],
    "cos-dev.nikke-kr.com": ["240d:c010:15c:1::158"],
    "us-lobby.nikke-kr.com": ["240d:c010:15c:1::158"],
    "us-match.nikke-kr.com": ["240d:c010:15c:1::158"],
}
for _d in (
        "jp-lobby.nikke-kr.com", "jp-match.nikke-kr.com",
        "kr-lobby.nikke-kr.com", "kr-match.nikke-kr.com",
        "global-lobby.nikke-kr.com", "global-match.nikke-kr.com",
        "sea-lobby.nikke-kr.com", "sea-match.nikke-kr.com",
        "hmt-lobby.nikke-kr.com", "hmt-match.nikke-kr.com"):
    BUILTIN_V6_SEEDS[_d] = [
        "240d:c010:81:2:2c00::3c",
        "240d:c010:81:2:2c00::59",
    ]

# 用仍在 CloudFront 上的 AWS 域名做“探针”：查它们的 AAAA 就能拿到当前
# CloudFront IPv6 边缘地址，再逐个用目标域名证书验证。这样地址会随 AWS 更新，
# 不依赖 UsbEAm 里那份可能过期的硬编码列表。证书验证不过的地址不会进入候选。
CLOUDFRONT_V6_DONORS = (
    "d1.awsstatic.com",
    "aws.amazon.com",
    "docs.aws.amazon.com",
)
CLOUDFRONT_V4_DONORS = CLOUDFRONT_V6_DONORS

# 用仍然启用 IPv6 的 EdgeOne（腾讯）域名做探针。注意必须通过境外/公共 DNS 查，
# 本地 DNS 会返回 240e: 段的国内节点，那些节点对游戏证书不匹配。
EDGEONE_V6_DONORS = (
    "www.qq.com",
    "edgeone.ai",
    "www.tencent.com",
    "cloud.tencent.com",
    "dnspod.cn",
)
EDGEONE_DNS_SERVERS = (
    "2606:4700:4700::1111",    # Cloudflare
    "2606:4700:4700::1001",
    "2001:4860:4860::8888",    # Google
    "2620:fe::fe",             # Quad9
)

ctx = ssl.create_default_context()
ctx.check_hostname = False
ctx.verify_mode = ssl.CERT_NONE


# ---------- 基础工具 ----------

def hr(ch="─", n=64):
    print(ch * n)


def title(t):
    print()
    hr("═")
    print(" " + t)
    hr("═")


def ask(prompt, default=""):
    try:
        s = input(prompt).strip()
    except (EOFError, KeyboardInterrupt):
        print()
        raise SystemExit(0)
    return s or default


def is_admin():
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


# ---------- IP / 配置 ----------

def ip_version(ip):
    """返回 4 / 6；不是合法 IP 字面量返回 0。"""
    try:
        return ipaddress.ip_address(str(ip).strip().strip("[]").split("%", 1)[0]).version
    except ValueError:
        return 0


def norm_ip(ip):
    """规范化 IP 字面量：IPv6 压成最短形式，IPv4-mapped 还原成 IPv4。"""
    a = ipaddress.ip_address(str(ip).strip().strip("[]").split("%", 1)[0])
    if a.version == 6 and a.ipv4_mapped:
        return str(a.ipv4_mapped)
    return str(a)


_BAD_NETWORKS = tuple(ipaddress.ip_network(net) for net in (
    # IPv4：私网 / CGNAT / 回环 / 链路本地 / 文档与保留段
    "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8",
    "169.254.0.0/16", "172.16.0.0/12", "192.0.0.0/24", "192.0.2.0/24",
    "192.168.0.0/16", "198.18.0.0/15", "198.51.100.0/24",
    "203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4",
    # IPv6：未指定 / 回环 / ULA / 链路本地 / 组播 / 文档段
    "::/128", "::1/128", "fc00::/7", "fe80::/10", "ff00::/8",
    "2001:db8::/32",
))


def ip_is_usable(ip):
    """hosts 里值得写的地址：只接受全局单播。

    先用固定网段拒绝私网 / 回环 / 链路本地 / ULA / 组播 / 文档保留段，
    最后再用 is_global 兜底。固定列表是为了让 Python 3.8 和 3.13 下行为一致
    （is_global 的具体定义在版本间有调整）。
    """
    try:
        a = ipaddress.ip_address(str(ip).strip().strip("[]").split("%", 1)[0])
        if a.version == 6 and a.ipv4_mapped:
            a = a.ipv4_mapped
        for net in _BAD_NETWORKS:
            if a.version == net.version and a in net:
                return False
        return bool(a.is_global)
    except ValueError:
        return False


def ip_label(ip):
    """给终端显示用：v4 43.174.12.42 / v6 240e:...。"""
    return "v%d %s" % (ip_version(ip), ip)


def ip_col_width(ips, minimum=16):
    return max([minimum] + [len(ip_label(ip)) for ip in ips])


HOSTS_BOM = b"\xef\xbb\xbf"
HOSTNAME_RE = re.compile(
    r"^(?=.{1,253}$)[A-Za-z0-9_]"
    r"(?:[A-Za-z0-9_-]{0,62})"
    r"(?:\.[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,62}))*\.?$"
)


def norm_domain(name):
    return (name or "").strip().lower().rstrip(".")


def is_valid_domain(name):
    """保守地校验主机名，避免把映射里多写的 IP / 乱码当成域名写进 hosts。"""
    domain = norm_domain(name)
    if not domain or ip_version(domain) != 0:
        return False
    return bool(HOSTNAME_RE.match(domain))


def read_hosts_file(path):
    """按原始字节读 hosts，保留 BOM 和无法按 UTF-8 解码的注释字节。

    返回 (文本, 是否有 BOM)。文本用 surrogateescape 解码，写回时能逐字节还原
    GBK / ANSI 等非 UTF-8 注释，不会像 errors="replace" 那样把整份 hosts 弄坏。
    """
    with open(path, "rb") as f:
        raw = f.read()
    bom = raw.startswith(HOSTS_BOM)
    if bom:
        raw = raw[len(HOSTS_BOM):]
    return raw.decode("utf-8", "surrogateescape"), bom


def write_hosts_file(path, lines, bom=False):
    """先写同目录临时文件再 os.replace，避免写一半崩溃把 hosts 截断。"""
    text = "\r\n".join(lines).rstrip("\r\n") + "\r\n"
    data = text.encode("utf-8", "surrogateescape")
    if bom:
        data = HOSTS_BOM + data
    tmp = path + ".tmp-%d" % os.getpid()
    try:
        with open(tmp, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
    finally:
        if os.path.exists(tmp):
            try:
                os.remove(tmp)
            except OSError:
                pass


def _dns_encode_name(domain):
    """把域名编码成 DNS QNAME（不压缩）。"""
    out = b""
    for label in domain.rstrip(".").split("."):
        raw = label.encode("ascii")
        if not 0 < len(raw) < 64:
            raise ValueError("bad DNS label")
        out += bytes([len(raw)]) + raw
    return out + b"\x00"


def _dns_read_name(data, offset):
    """读 DNS 名称，支持压缩指针；返回 (名称, 下一个字段偏移)。"""
    labels = []
    jumped = False
    next_offset = offset
    hops = 0
    while True:
        if offset >= len(data):
            raise ValueError("DNS name out of range")
        length = data[offset]
        if length == 0:
            offset += 1
            if not jumped:
                next_offset = offset
            break
        if length & 0xC0 == 0xC0:
            if offset + 1 >= len(data):
                raise ValueError("DNS pointer out of range")
            pointer = ((length & 0x3F) << 8) | data[offset + 1]
            if not jumped:
                next_offset = offset + 2
            jumped = True
            offset = pointer
            hops += 1
            if hops > 32:
                raise ValueError("DNS compression loop")
            continue
        if length & 0xC0:
            raise ValueError("bad DNS label length")
        offset += 1
        if offset + length > len(data):
            raise ValueError("DNS label out of range")
        labels.append(data[offset:offset + length].decode("ascii", "replace"))
        offset += length
        if not jumped:
            next_offset = offset
    return ".".join(labels), next_offset


def parse_dns_response(data, query_id, qtype):
    """解析 DNS 响应，返回全局 A/AAAA 列表；响应无效返回 None。

    rcode=3（NXDOMAIN）视为有效响应，返回空列表。
    """
    if len(data) < 12:
        return None
    try:
        rid, flags, qdcount, ancount, _, _ = struct.unpack("!HHHHHH", data[:12])
    except struct.error:
        return None
    if rid != query_id or flags & 0x0200:       # ID 不符或响应被截断
        return None
    rcode = flags & 0x000F
    if rcode not in (0, 3):
        return None

    offset = 12
    out = []
    try:
        for _ in range(qdcount):
            _, offset = _dns_read_name(data, offset)
            offset += 4                         # QTYPE + QCLASS
        for _ in range(ancount):
            _, offset = _dns_read_name(data, offset)
            if offset + 10 > len(data):
                break
            rtype, rclass, _, rdlen = struct.unpack(
                "!HHIH", data[offset:offset + 10])
            offset += 10
            if offset + rdlen > len(data):
                break
            rdata = data[offset:offset + rdlen]
            offset += rdlen
            if rclass != 1:
                continue
            if rtype == 1 and qtype == 1 and rdlen == 4:
                ip = str(ipaddress.IPv4Address(rdata))
            elif rtype == 28 and qtype == 28 and rdlen == 16:
                ip = str(ipaddress.IPv6Address(rdata))
            else:
                continue
            if ip_is_usable(ip) and ip not in out:
                out.append(ip)
    except (ValueError, struct.error):
        return None
    return out


def dns_query(server, domain, qtype, timeout=DNS_TIMEOUT):
    """向指定 DNS 服务器发一次 UDP 查询；失败返回 None，成功返回列表。

    server 可以是 IPv4 或 IPv6 字面量，自动选择地址族。
    """
    try:
        qname = _dns_encode_name(domain)
    except (ValueError, UnicodeEncodeError):
        return None
    family = socket.AF_INET6 if ip_version(server) == 6 else socket.AF_INET
    query_id = int.from_bytes(os.urandom(2), "big")
    packet = (struct.pack("!HHHHHH", query_id, 0x0100, 1, 0, 0, 0)
              + qname + struct.pack("!HH", qtype, 1))
    s = None
    try:
        s = socket.socket(family, socket.SOCK_DGRAM)
        s.settimeout(timeout)
        s.connect((server, 53))
        s.send(packet)
        data = s.recv(4096)
    except Exception:
        return None
    finally:
        if s:
            s.close()
    return parse_dns_response(data, query_id, qtype)


_DNS_CACHE = {}
_DNS_ALL_CACHE = {}
_DNS_DEAD = set()
_DNS_WORKING = None
_DOH_CACHE = {}
_DOH_DEAD = set()
DNS_MAX_WORKERS = 8


def doh_query(server, domain, qtype, timeout=DOH_TIMEOUT):
    """通过 DoH（腾讯云 DNSPod doh.pub）查 A/AAAA。"""
    try:
        qname = _dns_encode_name(domain)
    except (ValueError, UnicodeEncodeError):
        return None
    query_id = int.from_bytes(os.urandom(2), "big")
    packet = (struct.pack("!HHHHHH", query_id, 0x0100, 1, 0, 0, 0)
              + qname + struct.pack("!HH", qtype, 1))
    try:
        req = urllib.request.Request(
            server, data=packet, method="POST",
            headers={"Content-Type": "application/dns-message",
                     "Accept": "application/dns-message",
                     "User-Agent": "nikke-hosts-tool/0.6.0"})
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = resp.read()
    except Exception:
        return None
    return parse_dns_response(data, query_id, qtype)


def doh_lookup_all(domain, qtype):
    """查所有 DoH 源并合并；结果按进程缓存。"""
    domain = norm_domain(domain)
    key = (domain, qtype)
    if key in _DOH_CACHE:
        return list(_DOH_CACHE[key])
    out = []
    for server in DOH_SERVERS:
        if server in _DOH_DEAD:
            continue
        result = doh_query(server, domain, qtype)
        if result is None:
            _DOH_DEAD.add(server)
            continue
        for ip in result:
            if ip not in out:
                out.append(ip)
    _DOH_CACHE[key] = out
    return list(out)


def dns_lookup(domain, qtype):
    """用内置公共 IPv6 DNS 查 A(1) / AAAA(28)，单服务器兜底（旧接口）。"""
    global _DNS_WORKING
    domain = norm_domain(domain)
    key = (domain, qtype)
    if key in _DNS_CACHE:
        return list(_DNS_CACHE[key])
    if not IPV6_DNS_SERVERS or not ipv6_egress_ok():
        _DNS_CACHE[key] = []
        return []

    servers = []
    if _DNS_WORKING:
        servers.append(_DNS_WORKING)
    for server in IPV6_DNS_SERVERS:
        if server not in _DNS_DEAD and server not in servers:
            servers.append(server)

    for server in servers:
        result = dns_query(server, domain, qtype)
        if result is None:
            _DNS_DEAD.add(server)
            if _DNS_WORKING == server:
                _DNS_WORKING = None
            continue
        _DNS_WORKING = server
        _DNS_CACHE[key] = list(result)
        return list(result)
    _DNS_CACHE[key] = []
    return []


def dns_lookup_all(domain, qtype):
    """同时向所有可用的内置 IPv4 / IPv6 DNS 查询，合并去重。

    - IPv4 服务器始终参与；IPv6 服务器需要本机有 IPv6 出口
    - 并行查询，单台失败只标记这一台，不影响其它服务器
    - 结果按进程缓存，同一个域名/类型只查一次
    """
    domain = norm_domain(domain)
    key = (domain, qtype)
    if key in _DNS_ALL_CACHE:
        return list(_DNS_ALL_CACHE[key])

    servers = list(IPV4_DNS_SERVERS)
    if ipv6_egress_ok():
        servers.extend(IPV6_DNS_SERVERS)
    servers = [s for s in dict.fromkeys(servers) if s not in _DNS_DEAD]
    out = []

    def query(server):
        return server, dns_query(server, domain, qtype)

    if servers:
        with ThreadPoolExecutor(max_workers=DNS_MAX_WORKERS) as ex:
            for server, result in ex.map(query, servers):
                if result is None:
                    _DNS_DEAD.add(server)
                    continue
                for ip in result:
                    if ip not in out:
                        out.append(ip)
    for ip in doh_lookup_all(domain, qtype):
        if ip not in out:
            out.append(ip)
    _DNS_ALL_CACHE[key] = out
    return list(out)


def system_ips(domain, family=socket.AF_UNSPEC):
    """只走系统解析（含 hosts），不查内置公共 DNS。"""
    domain = norm_domain(domain)
    out = []
    try:
        infos = socket.getaddrinfo(domain, 443, family, socket.SOCK_STREAM)
    except Exception:
        infos = []
    for ai in infos:
        try:
            ip = norm_ip(ai[4][0])
        except ValueError:
            continue
        if ip_is_usable(ip) and ip not in out:
            out.append(ip)
    return out


def resolve_ips(domain, family=socket.AF_UNSPEC):
    """解析域名的全局地址（默认 A + AAAA，去重、按 v4 在前排序）。

    系统解析（含 hosts）先跑，然后把内置的 IPv4 / IPv6 公共 DNS **全部**查一遍，
    合并所有 A / AAAA。这样能发现不同 DNS 视角下的多个 CDN 边缘，也能绕过
    本地 DNS 返回 127.0.0.1 / 0.0.0.1 的污染。
    """
    domain = norm_domain(domain)
    out = system_ips(domain, family)
    want4 = family in (socket.AF_UNSPEC, socket.AF_INET)
    want6 = family in (socket.AF_UNSPEC, socket.AF_INET6)
    if want4:
        for ip in dns_lookup_all(domain, 1):
            if ip not in out:
                out.append(ip)
    if want6:
        for ip in dns_lookup_all(domain, 28):
            if ip not in out:
                out.append(ip)
    v4 = [ip for ip in out if ip_version(ip) == 4]
    v6 = [ip for ip in out if ip_version(ip) == 6]
    # 所有 DNS 都查了，但候选太多会让延迟/证书检测变得很慢；
    # 每个地址族只取前 MAX_RESOLVE_PER_FAMILY 个（系统解析/国内 DNS 在前）。
    return v4[:MAX_RESOLVE_PER_FAMILY] + v6[:MAX_RESOLVE_PER_FAMILY]


def prefer_ipv4(ips):
    """解析出的地址里优先试 IPv4，避免本机 IPv6 不通时每个请求都先卡一次。"""
    return sorted(ips, key=lambda x: (0 if ip_version(x) == 4 else 1, x))


_IPV6_EGRESS = None


def ipv6_egress_ok():
    """探测本机 IPv6 出口。只用于提示，不用于丢弃候选地址。"""
    global _IPV6_EGRESS
    if _IPV6_EGRESS is not None:
        return _IPV6_EGRESS
    for ip in IPV6_EGRESS_PROBES:
        s = None
        try:
            s = socket.create_connection((ip, 443), timeout=1.0)
            _IPV6_EGRESS = True
            return True
        except Exception:
            pass
        finally:
            if s:
                s.close()
    _IPV6_EGRESS = False
    return False


def load_ip_mode():
    """读取写入模式：config.json < 环境变量 NIKKE_TOOL_IP_MODE。"""
    mode = "auto"
    try:
        with open(CONFIG_FILE, "r", encoding="utf-8-sig") as f:
            cfg = json.load(f)
        if cfg.get("ip_mode") in IP_MODES:
            mode = cfg["ip_mode"]
    except Exception:
        pass
    env = os.environ.get("NIKKE_TOOL_IP_MODE", "").strip().lower()
    if env in IP_MODES:
        mode = env
    return mode


def save_ip_mode(mode):
    """保存写入模式到 config.json，成功返回 True。"""
    global IP_MODE
    if mode not in IP_MODES:
        return False
    IP_MODE = mode
    cfg = {}
    try:
        with open(CONFIG_FILE, "r", encoding="utf-8-sig") as f:
            cfg = json.load(f)
        if not isinstance(cfg, dict):
            cfg = {}
    except Exception:
        pass
    cfg["ip_mode"] = mode
    try:
        with open(CONFIG_FILE, "w", encoding="utf-8") as f:
            json.dump(cfg, f, ensure_ascii=False, indent=2)
            f.write("\n")
        return True
    except Exception:
        return False


def parse_seed_line(line):
    """解析手工种子行，支持 `IP 域名` / `域名 IP` / `域名 = IP`。"""
    s = line.split("#", 1)[0].strip()
    if not s:
        return None
    for sep in ("=", ",", "\t"):
        s = s.replace(sep, " ")
    parts = s.split()
    if len(parts) < 2:
        return None
    for ip, domain in ((parts[0], parts[1]), (parts[1], parts[0])):
        ip = ip.strip("[]")
        if ip_version(ip) == 6:
            domain = norm_domain(domain)
            if not is_valid_domain(domain):
                return None
            return domain, norm_ip(ip)
    return None


def load_v6_seeds(include_builtin=False):
    """读取手填的 IPv6 候选；include_builtin=True 时合并内置 CloudFront 地址。

    文件不存在时，include_builtin=False 返回空，True 仍返回内置候选。
    """
    seeds = {}
    if include_builtin:
        for domain, ips in BUILTIN_V6_SEEDS.items():
            for ip in ips:
                if not ip_is_usable(ip):
                    continue
                ip = norm_ip(ip)
                seeds.setdefault(domain, [])
                if ip not in seeds[domain]:
                    seeds[domain].append(ip)
    if not os.path.exists(IPV6_SEEDS_FILE):
        return seeds
    try:
        with open(IPV6_SEEDS_FILE, "r", encoding="utf-8-sig") as f:
            for line in f:
                parsed = parse_seed_line(line)
                if not parsed:
                    continue
                domain, ip = parsed
                if not ip_is_usable(ip):
                    continue
                seeds.setdefault(domain, [])
                if ip not in seeds[domain]:
                    seeds[domain].append(ip)
    except Exception:
        return seeds
    return seeds


def reload_v6_seeds():
    global V6_SEEDS
    V6_SEEDS = load_v6_seeds()
    return V6_SEEDS


V6_SEEDS = load_v6_seeds()


# ---------- hosts 解析 ----------

def parse_hosts_line(line):
    """解析一行 hosts，返回 dict 或 None。

    支持 IPv4 / IPv6、每行多个域名、行尾 `#` 注释；注释行返回 None。
    `sep` 保留 IP 与域名之间的空白，改写单域名行时不会破坏原有对齐。
    `bracketed` 标记 `[IPv6]` 这种 URL 写法（hosts 不允许方括号，写入时会改回裸地址）。
    """
    if not line:
        return None
    line = line.rstrip("\r\n")
    if not line or line.lstrip().startswith("#"):
        return None
    body, hash_mark, comment = line.partition("#")
    m = re.match(r"^(\s*)(\S+)(\s+)(.+?)\s*$", body)
    if not m:
        return None
    raw_token = m.group(2)
    bracketed = raw_token.startswith("[") and raw_token.endswith("]")
    raw_ip = raw_token.strip("[]")
    if ip_version(raw_ip) == 0:
        return None
    hostnames = m.group(4).split()
    if not hostnames:
        return None
    return {
        "indent": m.group(1),
        "ip": norm_ip(raw_ip),
        "sep": m.group(3),
        "hosts": hostnames,
        "comment": ("#" + comment) if hash_mark else "",
        "bracketed": bracketed,
    }


def hosts_ips(domain):
    """hosts 里当前给该域名写的地址（A + AAAA），只保留可用的全局地址。"""
    out = []
    if not os.path.exists(HOSTS):
        return out
    wanted = norm_domain(domain)
    try:
        text, _ = read_hosts_file(HOSTS)
        for line in text.splitlines():
            rec = parse_hosts_line(line)
            if not rec:
                continue
            if wanted not in [norm_domain(h) for h in rec["hosts"]]:
                continue
            if ip_is_usable(rec["ip"]) and rec["ip"] not in out:
                out.append(rec["ip"])
    except Exception:
        pass
    return out


def hosts_records():
    """读 hosts 里所有 NIKKE 记录，返回 [(域名, IP)]；忽略不可用地址。"""
    out = []
    if not os.path.exists(HOSTS):
        return out
    try:
        text, _ = read_hosts_file(HOSTS)
        for line in text.splitlines():
            rec = parse_hosts_line(line)
            if not rec:
                continue
            if not ip_is_usable(rec["ip"]):
                continue
            for host in rec["hosts"]:
                domain = norm_domain(host)
                if "nikke" in domain:
                    out.append((domain, rec["ip"]))
    except Exception:
        pass
    return out


# ---------- 网络测量 ----------

def tcp_ms(ip, port=443, rounds=LATENCY_ROUNDS, warmup=LATENCY_WARMUP):
    """测 TCP 443 建连耗时，返回最小值（毫秒）。

    先做 warmup 次预热并丢弃，再测 rounds 次取最优。
    预热的意义：第一次建连往往包含 DNS/路由缓存未命中的额外开销，
    实测会虚高 50%~100%，不排除会误导选 IP。
    """
    best = None
    total = warmup + rounds
    for i in range(total):
        s = None
        t0 = time.perf_counter()
        try:
            s = socket.create_connection((ip, port), timeout=LATENCY_TIMEOUT)
            dt = int((time.perf_counter() - t0) * 1000)
            if i >= warmup:                       # 预热轮不计入
                best = dt if best is None else min(best, dt)
        except Exception:
            pass
        finally:
            if s:
                s.close()
    return best


def cert_sans(ip, domain, attempts=2):
    """取证书里的域名。失败返回 None（表示没取到，不等于证书不符）。"""
    for i in range(attempts):
        s = None
        try:
            raw = socket.create_connection((ip, 443), timeout=5)
            s = ctx.wrap_socket(raw, server_hostname=domain)
            der = s.getpeercert(binary_form=True)
        except Exception:
            if i + 1 < attempts:
                time.sleep(0.25)
            continue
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
    return None


def cert_covers(names, domain):
    if not names:
        return False
    for n in names:
        if n == domain:
            return True
        if n.startswith("*.") and "." in domain and domain.split(".", 1)[1] == n[2:]:
            return True
    return False


def _read_http_range(sock, start, length, timeout_cap=SPEED_TIME_CAP):
    """严格验证 HTTP Range 响应，返回 (实际字节数, 耗时)。"""
    expected_end = start + length - 1
    data = b""
    headers = None
    body = b""
    t0 = time.perf_counter()
    deadline = t0 + timeout_cap
    while time.perf_counter() < deadline:
        sock.settimeout(max(0.2, min(2.0, deadline - time.perf_counter())))
        try:
            chunk = sock.recv(65536)
        except socket.timeout:
            break
        if not chunk:
            break
        if headers is None:
            data += chunk
            marker = data.find(b"\r\n\r\n")
            if marker < 0:
                if len(data) > 65536:
                    return 0, time.perf_counter() - t0
                continue
            raw_head, body = data[:marker], data[marker + 4:]
            lines = raw_head.decode("latin1", "replace").split("\r\n")
            status = lines[0].split()
            headers = {}
            for line in lines[1:]:
                if ":" in line:
                    key, value = line.split(":", 1)
                    headers[key.strip().lower()] = value.strip()
            if len(status) < 2 or status[1] != "206":
                return 0, time.perf_counter() - t0
            expected = "bytes %d-%d/" % (start, expected_end)
            if not headers.get("content-range", "").lower().startswith(expected):
                return 0, time.perf_counter() - t0
            try:
                if int(headers.get("content-length", "-1")) != length:
                    return 0, time.perf_counter() - t0
            except ValueError:
                return 0, time.perf_counter() - t0
        else:
            body += chunk
        if headers is not None and len(body) >= length:
            break
    elapsed = max(time.perf_counter() - t0, 0.000001)
    return (len(body), elapsed) if headers is not None and len(body) == length else (0, elapsed)


def _download_range(ip, domain, path, max_bytes=SPEED_BYTES, start=0):
    """返回实际完整下载字节数和耗时；不完整响应一律失败。"""
    sock = None
    try:
        raw = socket.create_connection((ip, 443), timeout=6)
        sock = ctx.wrap_socket(raw, server_hostname=domain)
        req = ("GET %s HTTP/1.1\r\nHost: %s\r\nRange: bytes=%d-%d\r\n"
               "User-Agent: Mozilla/5.0\r\nAccept: */*\r\nConnection: close\r\n\r\n"
               % (path, domain, start, start + max_bytes - 1))
        sock.sendall(req.encode("ascii"))
        return _read_http_range(sock, start, max_bytes)
    except Exception:
        return 0, 0.0
    finally:
        if sock:
            sock.close()


def download_once(ip, domain, path, max_bytes=SPEED_BYTES, start=0):
    """完整 Range 下载的 KB/s；部分响应或服务器忽略 Range 时返回 None。"""
    received, elapsed = _download_range(ip, domain, path, max_bytes, start)
    if received != max_bytes or elapsed <= 0:
        return None
    return int(received / elapsed / 1024)

def download_kbps(ip, domain, path):
    """多次采样取最好值，避免一次瞬时卡顿把好 IP 判死。
    返回 (最好KB/s, 全部采样列表)。拿不到路径返回 (None, [])。"""
    if not path:
        return None, []
    samples = []
    for i in range(SPEED_SAMPLES):
        v = download_once(ip, domain, path)
        if v:
            samples.append(v)
        if i + 1 < SPEED_SAMPLES:
            time.sleep(0.25)
    return (max(samples) if samples else None), samples


def download_multi(ip, domain, path, threads=SPEED_THREADS,
                   bytes_each=SPEED_THREAD_BYTES):
    """多连接并发测速，只聚合完整 Range 实际收到的字节数。"""
    if not path or threads <= 0:
        return None, 0
    t0 = time.perf_counter()
    def one(i):
        return _download_range(ip, domain, path, bytes_each, i * bytes_each)
    with ThreadPoolExecutor(max_workers=threads) as ex:
        results = list(ex.map(one, range(threads)))
    elapsed = max(time.perf_counter() - t0, 0.001)
    received = sum(n for n, _ in results if n == bytes_each)
    ok = sum(1 for n, _ in results if n == bytes_each)
    if not ok:
        return None, 0
    return int(received / elapsed / 1024), ok


SPEED_CACHE = os.path.join(BASE, "speed_path.txt")
SPEED_META = os.path.join(BASE, "speed_path_meta.json")
CLOUD_ORIGIN = "https://cloud.nikke-kr.com"
LAUNCHER_VERSION_URL = "https://www.jupiterlauncher.com/api/v1/fleet.repo.game.RepoSVC/GetVersion"
EPINELPS_GAMECONFIG_RAW = (
    "https://raw.githubusercontent.com/EpinelPS/EpinelPS/main/EpinelPS/gameconfig.json"
)
# GitHub 加速镜像；按顺序尝试，第一个成功即可。gh-proxy 综合最稳，放最前。
GITHUB_MIRRORS = (
    "https://gh-proxy.com/",
    "https://xsadwsd.kdns.fr/",
    "https://github.ednovas.xyz/",
    "https://tvv.tw/",
    "https://ghproxy.imciel.com/",
    "https://fastgit.cc/",
)
SPEED_META_TTL = 12 * 3600

BUNDLED_GAME_VERSION = "154.8.6"
CURRENT_CLOUD_PATHS = (
    "/prdenv/154-c1495893d5/staticdata/data/qa-261203-12b/588579/mpk/StaticData.pack",
)
# 2026-12-14 从实际补包连接抓到的当前分片；优先拿它测速，才能真正反映补包吞吐。
CURRENT_CHUNK_BASE = (
    "/prdenv/154-b81bacd0d4/StandaloneWindows64/pck/core/154.8.b19"
)
CURRENT_PATCH_ROOT = "/prdenv/154-b81bacd0d4/StandaloneWindows64/pck"
CURRENT_CHUNK_PATHS = (
    CURRENT_CHUNK_BASE + "/chunk/e96082245d6be914db81c23967d2fdbf.pak",
)
CURRENT_CATALOG_TARGETS = (
    (27623175, CURRENT_CHUNK_BASE + "/catalog.ndb"),
    (24772472, CURRENT_PATCH_ROOT + "/dp/5730e6f/catalog.ndb"),
    (4949186, CURRENT_PATCH_ROOT + "/en/a567828/catalog.ndb"),
    (5062562, CURRENT_PATCH_ROOT + "/ja/a567828/catalog.ndb"),
    (31074, CURRENT_PATCH_ROOT + "/saus/75e3adc/catalog.ndb"),
    (4902088, CURRENT_PATCH_ROOT + "/ko/a567828/catalog.ndb"),
    (5592398, CURRENT_PATCH_ROOT + "/fd/5771db3/catalog.ndb"),
)
DEFAULT_CLOUD_PATHS = CURRENT_CLOUD_PATHS + (
    "/prdenv/153-b264a06854/StandaloneWindows64/pck/core/153.6.p12/catalog.ndb",
)


def download_host(host, path):
    """在 host 解析出的所有地址里找一个能下载的（IPv4 优先），返回 (ip, KB/s)。"""
    for ip in prefer_ipv4(resolve_ips(host)):
        kbps = download_once(ip, host, path)
        if kbps:
            return ip, kbps
    return None, None


def path_works(path, host="cloud.nikke-kr.com"):
    """验证资源路径支持 Range，且返回精确的 1KB 分段。"""
    for ip in prefer_ipv4(resolve_ips(host)):
        sock = None
        try:
            raw = socket.create_connection((ip, 443), timeout=6)
            sock = ctx.wrap_socket(raw, server_hostname=host)
            req = ("GET %s HTTP/1.1\r\nHost: %s\r\nRange: bytes=0-1023\r\n"
                   "User-Agent: Mozilla/5.0\r\nAccept: */*\r\nConnection: close\r\n\r\n"
                   % (path, host))
            sock.sendall(req.encode("ascii"))
            received, _ = _read_http_range(sock, 0, 1024, timeout_cap=6)
            if received == 1024:
                return True
        except Exception:
            pass
        finally:
            if sock:
                sock.close()
    return False

def read_cache():
    try:
        with open(SPEED_CACHE, "r", encoding="utf-8-sig") as f:
            p = f.read().strip()
        return p or None
    except Exception:
        return None


def write_cache(path):
    """缓存资源路径。只缓存「像大文件」的路径 —— 版本号 txt 之类写进去
    下次必然测速失败，反而污染缓存。"""
    if not is_big_file(path):
        return False
    try:
        with open(SPEED_CACHE, "w", encoding="utf-8") as f:
            f.write(path + "\n")
        return True
    except Exception:
        return False


def read_speed_meta():
    try:
        with open(SPEED_META, "r", encoding="utf-8") as f:
            data = json.load(f)
        return data if isinstance(data, dict) else None
    except Exception:
        return None


def write_speed_meta(path, version, source):
    try:
        with open(SPEED_META, "w", encoding="utf-8") as f:
            json.dump({"path": path, "version": version, "source": source,
                       "time": time.time()}, f, ensure_ascii=False)
        return True
    except Exception:
        return False


def read_version_json(response):
    """只解析完整的版本配置，超限时不能把截断的前缀当作有效响应。"""
    limit = 256 * 1024
    body = response.read(limit + 1)
    if len(body) > limit:
        return None
    try:
        data = json.loads(body)
    except (ValueError, RecursionError):
        return None
    return data if isinstance(data, dict) else None


def fetch_official_game_version(timeout=4):
    """读取国际服 PC 正式分支的游戏版本，忽略预下载和启动器版本。"""
    request = urllib.request.Request(
        LAUNCHER_VERSION_URL, data=json.dumps({"game_id": 16601, "branch_id": 1}).encode(),
        headers={"Content-Type": "application/json", "User-Agent": "nikke-hosts-tool",
                 "Referer": "https://nikke-en.com/"})
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            if response.status != 200 or response.geturl() != LAUNCHER_VERSION_URL:
                return None
            data = read_version_json(response)
    except (OSError, http.client.HTTPException, ValueError):
        return None
    result = data and data.get("result")
    info = data and data.get("version_info")
    if (not isinstance(result, dict) or result.get("error_code") != 0
            or not isinstance(info, dict) or str(info.get("game_id")) != "16601"
            or str(info.get("branch_id")) != "1" or not isinstance(info.get("version_name"), str)):
        return None
    # 官方返回的名称中 Official 也可能拼作 Offcial。
    match = re.fullmatch(r"NIKKE\.PC_Offi?cial_GL_([0-9]+\.[0-9]+\.[0-9]+)", info["version_name"])
    return match.group(1) if match else None


def repository_game_version(config):
    version = config.get("TargetVersion")
    return version if isinstance(version, str) and re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", version) else None


class GameVersionLookup:
    """一次测速内复用启动器版本、日志和备用配置，避免跨次沿用旧版本。"""

    def __init__(self, timeout):
        self.timeout = timeout
        self.configs = {}

    @cached_property
    def official(self):
        version = fetch_official_game_version(self.timeout)
        if version:
            print("  官方启动器游戏版本 %s" % version)
        return version

    @cached_property
    def log_paths(self):
        install = game_install_dir()
        extra = []
        if install:
            for sub in ("Launcher\\log", "Launcher\\Cache", "Launcher\\intl_service"):
                directory = os.path.join(install, sub)
                if os.path.isdir(directory):
                    extra.append(directory)
        return scan_logs_for_all(r"https://cloud\.nikke-kr\.com(/[^\s'\"<>]+)", extra)

    def epinel_configs(self, mirrors_first=False):
        mirrors = [mirror + EPINELPS_GAMECONFIG_RAW for mirror in GITHUB_MIRRORS]
        urls = mirrors + [EPINELPS_GAMECONFIG_RAW] if mirrors_first else [EPINELPS_GAMECONFIG_RAW] + mirrors
        for url in urls:
            if url not in self.configs:
                try:
                    request = urllib.request.Request(url, headers={"User-Agent": "nikke-hosts-tool"})
                    with urllib.request.urlopen(request, timeout=self.timeout) as response:
                        self.configs[url] = read_version_json(response)
                except (OSError, http.client.HTTPException, ValueError):
                    self.configs[url] = None
            if self.configs[url]:
                yield self.configs[url]

    def patch_roots(self):
        """先用客户端记录的官方目录，缺失时再用匹配版本的内置目录和仓库。"""
        pattern = r"(/prdenv/[0-9]+-[a-f0-9]+/StandaloneWindows64/pck)/"
        release = self.official
        for path in self.log_paths:
            match = re.match(pattern, path)
            if match:
                yield match.group(1), "客户端日志", release
        if release == BUNDLED_GAME_VERSION:
            yield CURRENT_PATCH_ROOT, "内置目录", release
        for config in self.epinel_configs():
            base = config.get("ResourceBaseURL")
            if not isinstance(base, str):
                continue
            match = re.fullmatch(r"https://cloud\.nikke-kr\.com(/prdenv/[0-9]+-[a-f0-9]+)/\{Platform\}", base)
            if match:
                yield match.group(1) + "/StandaloneWindows64/pck", "EpinelPS", release or repository_game_version(config)


def fetch_latest_cloud_path(timeout=4, *, lookup=None):
    """返回已验证的 StaticData 路径和版本来源报告的游戏版本。"""
    lookup = lookup or GameVersionLookup(timeout)
    version = lookup.official
    pattern = r"/prdenv/([0-9]+)-[a-f0-9]+/staticdata/(?:[a-zA-Z0-9_-][a-zA-Z0-9_.-]*/)*StaticData\.pack"
    paths = {path: "客户端日志" for path in lookup.log_paths if re.fullmatch(pattern, path)}
    if version == BUNDLED_GAME_VERSION:
        for path in CURRENT_CLOUD_PATHS:
            paths.setdefault(path, "内置配置")
    for path, source in paths.items():
        if version and not path.startswith("/prdenv/" + version.split(".")[0] + "-"):
            continue
        if path_works(path):
            print("  使用%s中的 StaticData 地址" % source)
            write_speed_meta(path, version or "", "official" if version else "log")
            return path, version or ""
    for config in lookup.epinel_configs(mirrors_first=True):
        static = config.get("StaticDataMpk")
        url = static.get("Url") if isinstance(static, dict) else None
        if not isinstance(url, str) or not url.startswith(CLOUD_ORIGIN + "/"):
            continue
        path = url[len(CLOUD_ORIGIN):]
        if not re.fullmatch(pattern, path) or not path_works(path):
            continue
        sample_version = repository_game_version(config)
        if sample_version and not path.startswith("/prdenv/" + sample_version.split(".")[0] + "-"):
            sample_version = None
        print("  使用 EpinelPS 备用 StaticData 地址")
        if sample_version:
            print("  EpinelPS 配置中的游戏版本 %s" % sample_version)
        write_speed_meta(path, sample_version or "", "epinelps")
        return path, sample_version or ""
    return None, None


def game_install_dir():
    """从启动器配置里读出游戏安装目录（用于扫它的日志）。"""
    cfg = os.path.join(os.environ.get("LOCALAPPDATA", ""), "nikke_Miniloader", "Local.xml")
    try:
        with open(cfg, "r", encoding="utf-8", errors="replace") as f:
            m = re.search(r"<SelectPath>([^<]+)</SelectPath>", f.read())
        if m and os.path.isdir(m.group(1)):
            return m.group(1)
    except Exception:
        pass
    return None


def scan_logs_for(pattern, extra_dirs=()):
    """在游戏日志里找形如 pattern 的链接，返回最后一个匹配。"""
    files = []
    logdir = os.path.join(os.environ.get("USERPROFILE", ""), "AppData", "LocalLow", "com.proximabeta", "NIKKE")
    for name in ("Player.log", "Player-prev.log"):
        p = os.path.join(logdir, name)
        if os.path.exists(p):
            files.append(p)
    for d in extra_dirs:
        for dp, _, fn in os.walk(d):
            for f in fn:
                if f.lower().endswith(".log"):
                    files.append(os.path.join(dp, f))
    found = None
    for p in files:
        try:
            if os.path.getsize(p) > 30 * 1024 * 1024:
                continue
            with open(p, "r", encoding="utf-8", errors="replace") as f:
                text = f.read()
            hits = re.findall(pattern, text)
            if hits:
                found = hits[-1]
        except Exception:
            pass
    return found


def find_resource_assets(logdir=None, limit=10):
    """从 Player 日志里找资源正文的 CDN 域名 + 样本路径。

    返回 [(size, host, path), ...]，按样本大小从大到小；只保留 myqcloud 资源域名。
    """
    logdir = logdir or os.path.join(os.environ.get("USERPROFILE", ""), "AppData",
                                    "LocalLow", "com.proximabeta", "NIKKE")
    best = {}
    pat = r'\\?"size\\?":\s*(\d+)\s*,\s*\\?"url\\?":\s*\\?"(https?://[^"\\]+)'
    for name in ("Player.log", "Player-prev.log"):
        p = os.path.join(logdir, name)
        if not os.path.exists(p):
            continue
        try:
            with open(p, "r", encoding="utf-8", errors="replace") as f:
                text = f.read()
        except Exception:
            continue
        for m in re.finditer(pat, text):
            size, url = int(m.group(1)), m.group(2).replace("\\/", "/")
            mm = re.match(r"https://([^/]+)(/.+)$", url)
            if not mm:
                continue
            host, path = mm.group(1), mm.group(2)
            if "myqcloud.com" not in host or "gamenative" not in host:
                continue
            key = host
            if key not in best or size > best[key][0]:
                best[key] = (size, path)
    items = [(size, host, path) for host, (size, path) in best.items()]
    items.sort(reverse=True)
    return items[:limit]


def find_asset_url():
    """从日志里找当前正在使用的最大资源文件（判断资源走哪个 CDN）。
    返回 (size, host, path) 或 None。"""
    logdir = os.path.join(os.environ.get("USERPROFILE", ""), "AppData", "LocalLow", "com.proximabeta", "NIKKE")
    best = None
    for name in ("Player.log", "Player-prev.log"):
        p = os.path.join(logdir, name)
        if not os.path.exists(p):
            continue
        try:
            with open(p, "r", encoding="utf-8", errors="replace") as f:
                text = f.read()
        except Exception:
            continue
        for m in re.finditer(r'\\?"size\\?":\s*(\d+)\s*,\s*\\?"url\\?":\s*\\?"(https?://[^"\\]+)', text):
            size, url = int(m.group(1)), m.group(2)
            mm = re.match(r"https://([^/]+)(/.+)$", url)
            if mm and (best is None or size > best[0]):
                best = (size, mm.group(1), mm.group(2))
    return best


def speed_target_asset():
    """测速目标：游戏当前真实的资源 CDN。
    返回 {"host","path","size","kind":"asset"} 或 None。
    这是首选 —— 游戏下什么，就测什么，永远是真实下载通道。"""
    asset = find_asset_url()
    if not asset:
        return None
    size, host, path = asset
    ip, _ = download_host(host, path)
    if not ip:
        return None
    return {"host": host, "path": path, "size": size, "kind": "asset"}


def speed_target_cloud():
    """测速目标：cloud.nikke-kr.com 的资源路径（缓存或日志）。
    返回 {"host","path","kind":"cloud"} 或 None。"""
    p = find_catalog_path()
    if p:
        return {"host": "cloud.nikke-kr.com", "path": p, "kind": "cloud"}
    return None


def show_target_info(kind, host, size=None, kbps=None):
    """打印当前测速通道的说明，让用户一眼知道程序在测什么。"""
    if kind == "asset":
        extra = ""
        if size:
            extra = "（样本 %.1f MB" % (size / 1048576)
            if kbps:
                extra += "，实测 %d KB/s，整包约 %d 秒" % (kbps, int(size / 1024 / max(kbps, 1)))
            extra += "）"
        print("  测速通道: 游戏实际 CDN  [%s]%s" % (host, extra))
        print("            ↑ 从游戏日志抓到的真实下载地址，最贴近你实际更新时的速度")
    else:
        print("  测速通道: cloud.nikke-kr.com  (备用通道)")
        print("            ↑ 游戏主通道抓不到时使用，路径: %s" % (host[:60] if len(host) > 60 else host))


def report_asset_speed():
    """没有 cloud 路径时，至少报一下游戏真实资源 CDN 现在有多快。"""
    asset = find_asset_url()
    if not asset:
        return
    size, host, path = asset
    ip, kbps = download_host(host, path)
    if kbps:
        show_target_info("asset", host, size, kbps)
    else:
        print("  测速通道: 游戏实际 CDN  [%s]（速度没测出来）" % host)


def valid_catalog_header(header, total):
    if len(header) < 36 or header[:8] != b"NKDB\x00\x00\x00\x01":
        return False
    block_size, count = struct.unpack_from(">II", header, 24)
    end = 36 + count * 4
    if block_size != 65536 or not count or end > len(header):
        return False
    offsets = struct.unpack_from(">%dI" % (count + 1), header, 32)
    return (offsets[0] == end and offsets[-1] == total
            and all(start < stop for start, stop in zip(offsets, offsets[1:])))


def manifest_ids(root, log_paths=None):
    override = os.environ.get("NIKKE_TOOL_MANIFEST_ID")
    if override is not None:
        return [int(override)] if re.fullmatch(r"[0-9]{1,9}", override) else []
    seed = 659
    try:
        with open(os.path.join(BASE, "manifest_id.txt"), encoding="ascii") as cache:
            saved = cache.read(32).strip()
        if re.fullmatch(r"[0-9]{1,9}", saved):
            seed = max(seed, int(saved))
    except (OSError, ValueError):
        pass
    pattern = re.escape(root) + r"/latest-([0-9]{1,9})\.txt"
    if log_paths is None:
        hints = [int(value) for value in scan_logs_for_all(r"cloud\.nikke-kr\.com" + pattern)]
    else:
        hints = [int(match.group(1)) for path in log_paths if (match := re.match(pattern, path))]
    return sorted(set(range(seed, seed + 4)) | set(sorted(hints, reverse=True)[:2]) | {659}, reverse=True)


def fetch_core_version(url, timeout):
    try:
        with urllib.request.urlopen(url, timeout=timeout) as response:
            if response.status != 200 or response.geturl() != url:
                return None
            body = response.read(16385)
            if len(body) > 16384:
                return None
            lines = body.decode("ascii").splitlines()
        if not lines or not re.fullmatch(r"[a-f0-9]{7,64}", lines[0]):
            return None
        core = [line for line in lines[1:] if line.startswith("core:")]
        if len(core) != 1:
            return None
        version = re.fullmatch(r"core:([0-9]+(?:\.[a-z0-9]+)+),[0-9]+", core[0])
        return version.group(1) if version else None
    except (OSError, http.client.HTTPException, ValueError):
        return None


def catalog_header(url, timeout):
    size = 4096
    for attempt in range(2):
        request = urllib.request.Request(url, headers={"Range": "bytes=0-%d" % (size - 1)})
        with urllib.request.urlopen(request, timeout=timeout) as response:
            span = re.fullmatch(r"bytes 0-([0-9]+)/([0-9]+)", response.headers.get("Content-Range", ""))
            if (response.geturl() != url or response.status != 206 or not span
                    or int(span.group(1)) != size - 1):
                return None
            total = int(span.group(2))
            header = response.read(size + 1)
        if len(header) != size or total < max(SPEED_BYTES, SPEED_THREADS * SPEED_THREAD_BYTES):
            return None
        if valid_catalog_header(header, total):
            return header, total
        required = 36 + 4 * struct.unpack_from(">I", header, 28)[0]
        if header[:4] != b"NKDB" or not size < required <= 65536:
            return None
        size = required
    return None


def core_matches_game_release(game_release, core_version):
    """只比较主、次版本。补丁修订号有 b19、p12 等格式，不能用客户端末位推算。"""
    core = re.fullmatch(r"([0-9]+\.[0-9]+)\.[bp][0-9]+", core_version or "")
    return bool(core and (not game_release or game_release.rsplit(".", 1)[0] == core.group(1)))


def verified_catalog(lookup):
    """官方目录、备用目录依次尝试，只接受清单与 NKDB 索引均有效的版本。"""
    seen = set()
    for root, source, release in lookup.patch_roots():
        # 仓库与镜像可能共用目录，但 TargetVersion 所属的主、次版本不同。
        key = (root, release.rsplit(".", 1)[0] if release else None)
        if key in seen or (release and not root.startswith("/prdenv/" + release.split(".")[0] + "-")):
            continue
        seen.add(key)
        ids = manifest_ids(root, lookup.log_paths)
        if not ids:
            return None
        with ThreadPoolExecutor(max_workers=4) as pool:
            requests = [(serial, pool.submit(fetch_core_version, CLOUD_ORIGIN + root + "/latest-%d.txt" % serial,
                                             lookup.timeout)) for serial in ids]
        tried = set()
        for serial, future in requests:
            version = future.result()
            if (version in tried or not core_matches_game_release(release, version)
                    or not root.startswith("/prdenv/" + version.split(".")[0] + "-")):
                continue
            tried.add(version)
            path = root + "/core/" + version + "/catalog.ndb"
            try:
                result = catalog_header(CLOUD_ORIGIN + path, lookup.timeout)
            except (OSError, http.client.HTTPException, ValueError):
                continue
            if not result:
                continue
            header, total = result
            if "NIKKE_TOOL_MANIFEST_ID" not in os.environ:
                try:
                    with open(os.path.join(BASE, "manifest_id.txt"), "w", encoding="ascii") as cache:
                        cache.write(str(serial))
                except OSError:
                    pass
            if release and not lookup.official:
                print("  EpinelPS 备用游戏版本 %s" % release)
            print("  官方 CDN 清单 latest-%d.txt，core %s（目录来自%s）" % (serial, version, source))
            return path, header, total
    return None


def fetch_official_sample(timeout=3, *, lookup=None):
    """优先使用官方客户端和 CDN 信息，按已校验的目录与指纹选择测速样本。"""
    result = verified_catalog(lookup or GameVersionLookup(timeout))
    if not result:
        return None
    path, header, total = result
    fingerprint = hashlib.sha256(header[:4096]).hexdigest()
    if (path == CURRENT_CHUNK_BASE + "/catalog.ndb" and total == 27623175
            and fingerprint == "d4c487b0939572ab78b8b51b891d06dc0b1df7290f565c7ff1e190aedc17b489"):
        return CURRENT_CHUNK_PATHS[0], True
    return path, False


def find_catalog_path(*, lookup=None):
    """寻找可测速的大文件路径。

    优先当前运行日志，其次在线 StaticData 作为吞吐参考，最后才尝试历史路径。
    缓存不再作为优先来源：旧版本文件即使仍返回 206，也不能证明它属于当前补丁。
    """
    lookup = lookup or GameVersionLookup(4)
    candidates = [path for path in lookup.log_paths if not path.endswith("/StaticData.pack")]
    candidates.sort(key=lambda p: (0 if is_big_file(p) else 1, -len(p)))
    fallback = None
    for path in candidates:
        if not path_works(path):
            continue
        if is_big_file(path):
            write_cache(path)
            print("  已从当前日志找到资源路径：%s" % path[:70])
            return path
        if fallback is None:
            fallback = path

    latest, _ = fetch_latest_cloud_path(lookup=lookup)
    if latest:
        write_cache(latest)
        print("  已获取 StaticData 备用测速地址：%s" % latest[:70])
        return latest

    # 仅作 CDN 连通性/吞吐参考，不可标记为当前版本补丁路径。
    for path in DEFAULT_CLOUD_PATHS:
        if path_works(path) and is_big_file(path):
            print("  使用历史路径作 CDN 吞吐参考：%s" % path[:70])
            return path
    if fallback:
        print("  日志只找到小型版本文件，不用于吞吐测速：%s" % fallback[:60])
    return fallback


def local_chunk_hashes():
    install = game_install_dir()
    if not install:
        return None
    ranges = os.path.join(install, "Unity", "com_proximabeta_NIKKE",
                          "com.shiftup.patch", "core", "chunk", "ranges")
    try:
        hashes = {}
        with os.scandir(ranges) as entries:
            for entry in entries:
                match = re.fullmatch(r"([0-9a-f]{32})\.pak_\d+_\d+\.tmp", entry.name.lower())
                if match:
                    digest = match.group(1)
                    hashes[digest] = max(hashes.get(digest, 0), entry.stat().st_mtime)
        return sorted(hashes, key=hashes.get, reverse=True)
    except OSError:
        return None


def find_current_chunk_path():
    """优先验证日志完整地址，可读取 ranges 时交叉核对哈希。"""
    pattern = r"cloud\.nikke-kr\.com(/[^\s'\"<>]+/chunk/[0-9a-fA-F]{32}\.pak)"
    candidates = scan_logs_for_all(pattern)
    hashes = local_chunk_hashes()
    if hashes is not None:
        available = set(hashes)
        candidates = [path for path in candidates if path[-36:-4].lower() in available]
    for path in candidates:
        if is_big_file(path) and path_works(path):
            return path
    return None

def is_big_file(path):
    """判断路径看起来是不是一个能用来测速的大文件。"""
    low = path.lower()
    for ext in (".ndb", ".bundle", ".pak", ".pack", ".assetbundle", ".zip", ".bin", ".dat", ".pck"):
        if ext in low:
            return True
    # txt / json / xml 这类多半是清单或版本号，别用
    for ext in (".txt", ".json", ".xml", ".ini"):
        if low.endswith(ext):
            return False
    return False


def scan_logs_for_all(pattern, extra_dirs=()):
    """优先读取 Player.log，每份日志中优先采用最近出现的路径。"""
    files = []
    logdir = os.path.join(os.environ.get("USERPROFILE", ""), "AppData", "LocalLow", "com.proximabeta", "NIKKE")
    for name in ("Player.log", "Player-prev.log"):
        p = os.path.join(logdir, name)
        if os.path.exists(p):
            files.append(p)
    for d in extra_dirs:
        for dp, _, fn in os.walk(d):
            for f in fn:
                if f.lower().endswith(".log"):
                    files.append(os.path.join(dp, f))
    found = []
    for p in files:
        try:
            if os.path.getsize(p) > 30 * 1024 * 1024:
                continue
            with open(p, "r", encoding="utf-8", errors="replace") as f:
                text = f.read()
            found.extend(reversed(re.findall(pattern, text)))
        except Exception:
            pass
    return list(dict.fromkeys(found))


def verify_online_chunk(path, timeout=3):
    url = "https://cloud.nikke-kr.com" + path
    request = urllib.request.Request(url, headers={"Range": "bytes=0-1023"})
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            span = re.fullmatch(r"bytes 0-1023/([0-9]+)", response.headers.get("Content-Range", ""))
            return (response.geturl() == url and response.status == 206 and span is not None
                    and int(span.group(1)) >= max(SPEED_BYTES, SPEED_THREADS * SPEED_THREAD_BYTES)
                    and len(response.read(1025)) == 1024)
    except (OSError, http.client.HTTPException, ValueError):
        return False


def _catalog_ndb_paths():
    """候选的加密 catalog.ndb（NKDB 清单）位置，去重后逐个产出。"""
    roots = [BASE]
    install = game_install_dir()
    if install:
        roots.append(os.path.join(install, "Unity", "com_proximabeta_NIKKE",
                                  "com.shiftup.patch"))
    seen = []
    for root in roots:
        for cand in (os.path.join(root, "catalog.ndb"),
                     os.path.join(root, "core", "catalog.ndb"),
                     os.path.join(root, "..", "catalog.ndb")):
            cand = os.path.normpath(cand)
            if cand not in seen:
                seen.append(cand)
                yield cand


def latest_catalog_url(timeout=4):
    """与测速共用官方清单与 NKDB 索引校验。"""
    result = verified_catalog(GameVersionLookup(timeout))
    return CLOUD_ORIGIN + result[0] if result else None


def download_latest_catalog(dest, timeout=60, *, catalog_path=None):
    """下载最新 catalog.ndb 到 dest（原子写入），成功返回 True，失败返回 False。"""
    url = CLOUD_ORIGIN + catalog_path if catalog_path else latest_catalog_url()
    if not url:
        return False
    try:
        request = urllib.request.Request(url, headers={"User-Agent": "nikke-hosts-tool"})
        with urllib.request.urlopen(request, timeout=timeout) as response:
            if response.geturl() != url:
                return False
            data = response.read()
    except (OSError, http.client.HTTPException, ValueError):
        return False
    if not valid_catalog_header(data, len(data)):
        return False
    try:
        tmp = dest + ".part"
        with open(tmp, "wb") as f:
            f.write(data)
        os.replace(tmp, dest)
        print("  已下载最新 catalog.ndb：%s（%.1f MB）" % (url, len(data) / 1048576))
        return True
    except OSError:
        return False


def catalog_pak_names(catalog_path=None):
    """返回核心桶资源分片名（chunk 文件名，<32hex>.pak），最多三个。

    只从加密的 catalog.ndb（NKDB）就地解密提取；本地没有 catalog.ndb 时，
    自动定位并下载最新的 catalog.ndb 到 BASE 后再解密。
    """
    try:
        import nkdb as _nkdb
    except ImportError:
        return []
    for path in _catalog_ndb_paths():
        if not os.path.isfile(path):
            continue
        try:
            names = _nkdb.pak_names_file(path)
        except (OSError, ValueError, _nkdb.zlib.error):
            continue
        if names:
            return names[:3]
    # 本地没有 NKDB：自动下载最新 catalog.ndb 到 BASE，再解密。
    local = os.path.join(BASE, "catalog.ndb")
    if download_latest_catalog(local, catalog_path=catalog_path):
        try:
            names = _nkdb.pak_names_file(local)
        except (OSError, ValueError, _nkdb.zlib.error):
            return []
        if names:
            return names[:3]
    return []


def cloud_speed_candidates():
    chunk = find_current_chunk_path()
    if chunk:
        yield chunk, "local"
    lookup = GameVersionLookup(timeout=3)
    sample = fetch_official_sample(lookup=lookup)
    if sample:
        path, known = sample
        base = path.split("/chunk/")[0] if known else path.rsplit("/", 1)[0]
        tried = {chunk}
        for digest in (local_chunk_hashes() or [])[:3]:
            candidate = base + "/chunk/" + digest + ".pak"
            if candidate not in tried and verify_online_chunk(candidate):
                tried.add(candidate)
                yield candidate, "ranges"
        for name in catalog_pak_names(base + "/catalog.ndb"):
            candidate = base + "/chunk/" + name
            if candidate not in tried and verify_online_chunk(candidate):
                tried.add(candidate)
                yield candidate, "ndb"
        if path not in tried:
            yield path, "known" if known else "catalog"
    fallback = find_catalog_path(lookup=lookup)
    if fallback and is_big_file(fallback):
        yield fallback, "fallback"


def pick_speed_target():
    """决定下载测速怎么测。返回 {"cloud": {...}|None, "asset_info": {...}|None}

    重要背景（2026-12-12 实测确认）：
      - cloud.nikke-kr.com 是【启动必需】的。游戏第 4/7 步
        "Catalogue resources path upgrade" 要靠它拿资源清单，
        这条被注释掉就会卡 4/7 并弹「系统错误」。
      - 优先保留本机实际补包证据，缺失时可独立使用官方清单样本。
      - 资源本体（assetbundle）走的是 myqcloud 等 CDN，
        那部分由游戏自己解析，不在 hosts 里，改不动。

    所以：
      - cloud 优先用实际补包分片测吞吐；分片不可用时才按延迟 + 证书选
      - 清单不可用时沿用日志、StaticData 和历史路径兜底
      - 顺便报告游戏实际 CDN 是什么（纯参考）
    """
    result = {"cloud": None, "asset_info": None}
    print()

    # ---- 先自动找 cloud 路径（能拿到就用，拿不到不影响）----
    for cloud_path, source in cloud_speed_candidates():
        _, k = download_host("cloud.nikke-kr.com", cloud_path)
        if k:
            meta = read_speed_meta()
            is_current = source in ("local", "ranges")
            print("  测速路径: cloud.nikke-kr.com  [%s]" % cloud_path[:60])
            if is_current:
                print("            实测 %d KB/s —— 当前实际补包分片，用它给 cloud 候选排速度" % k)
            elif source == "ndb":
                print("            实测 %d KB/s —— catalog.ndb 清单分片，仅作 CDN 参考" % k)
            elif source in ("known", "catalog"):
                label = "匹配清单指纹的已知分片" if source == "known" else "官方资源清单"
                print("            实测 %d KB/s —— %s，未确认本机补丁版本，仅作 CDN 参考" % (k, label))
            elif meta and meta.get("path") == cloud_path and cloud_path.endswith("/StaticData.pack"):
                print("            实测 %d KB/s —— StaticData 备用样本，仅作 CDN 参考，不代表当前补丁" % k)
            else:
                print("            实测 %d KB/s —— 仅作 CDN 边缘吞吐参考，不参与最终排序" % k)
                print("            不代表本次更新包的实际速度；最终按延迟 + 证书选。")
            result["cloud"] = {"host": "cloud.nikke-kr.com", "path": cloud_path,
                               "kind": "cloud", "reliable": is_current}
            break
    else:
        print("  cloud.nikke-kr.com 未找到可下载的测速样本")

    # ---- 报告游戏实际 CDN（纯参考）----
    asset = find_asset_url()
    if asset:
        size, host, path = asset
        _, k = download_host(host, path)
        if k:
            print()
            print("  参考信息: 游戏资源实际走 [%s]" % host)
            print("            实测 %d KB/s（样本 %.1f MB）—— 这条由游戏自己解析，改 hosts 影响不到"
                  % (k, size / 1048576))
            result["asset_info"] = {"host": host, "kbps": k, "size": size}

    print()
    print("  说明: cloud.nikke-kr.com 是启动必需（第 4/7 步要靠它拿资源清单）。")
    print("        程序会自动找可用的资源大文件测吞吐；找不到就自动按延迟 + 证书选。")

    if result["cloud"]:
        return result

    print("  → 没有可自动验证的大文件，cloud 按延迟 + 证书选择（不需要输入）")
    return result


_CLOUDFRONT_DISCOVERY = {}
CLOUDFRONT_DISCOVERY_TTL = 300


def discover_cloudfront_v6(target_domain, limit=4):
    """动态发现 CloudFront 当前的 IPv6 边缘地址。

    做法：查 CLOUDFRONT_V6_DONORS 这些仍在 CloudFront 上的 AWS 域名的 AAAA，
    得到当前边缘 IP；再逐个用 target_domain 做严格 TLS 校验（链 + 域名 + 有效期），
    通过的按 TCP 443 延迟排序取前 limit 个。没有 IPv6 出口或全部失败返回 []。
    结果缓存 5 分钟，避免菜单 1 连跑两次时重复发现。
    """
    target_domain = norm_domain(target_domain)
    key = (target_domain, limit)
    now = time.time()
    cached = _CLOUDFRONT_DISCOVERY.get(key)
    if cached and now - cached[0] < CLOUDFRONT_DISCOVERY_TTL:
        return list(cached[1])
    if not ipv6_egress_ok():
        return []

    candidates = []
    for donor in CLOUDFRONT_V6_DONORS:
        for ip in resolve_ips(donor, socket.AF_INET6)[:3]:
            if ip not in candidates:
                candidates.append(ip)

    def check(ip):
        ms = quick_tcp(ip)
        if ms is None:
            return None
        chain, _ = strict_tls_check(ip, target_domain, timeout=3)
        if chain != "OK":
            return None
        return ms, ip

    good = []
    with ThreadPoolExecutor(max_workers=12) as ex:
        for item in ex.map(check, candidates):
            if item:
                good.append(item)
    good.sort(key=lambda item: (item[0], item[1]))
    result = [ip for _, ip in good[:limit]]
    _CLOUDFRONT_DISCOVERY[key] = (now, result)
    return list(result)


_CLOUDFRONT_V4_DISCOVERY = {}
CLOUDFRONT_V4_TTL = 300


def discover_cloudfront_v4(target_domain, limit=6):
    """用 AWS 域名的 A 记录补充 CloudFront IPv4 候选。"""
    target_domain = norm_domain(target_domain)
    key = (target_domain, limit)
    now = time.time()
    cached = _CLOUDFRONT_V4_DISCOVERY.get(key)
    if cached and now - cached[0] < CLOUDFRONT_V4_TTL:
        return list(cached[1])

    candidates = []
    for donor in CLOUDFRONT_V4_DONORS:
        for ip in resolve_ips(donor, socket.AF_INET)[:4]:
            if ip not in candidates:
                candidates.append(ip)

    def check(ip):
        ms = quick_tcp(ip)
        if ms is None:
            return None
        chain, _ = strict_tls_check(ip, target_domain, timeout=3)
        if chain != "OK":
            return None
        return ms, ip

    good = []
    with ThreadPoolExecutor(max_workers=12) as ex:
        for item in ex.map(check, candidates):
            if item:
                good.append(item)
    good.sort(key=lambda item: (item[0], item[1]))
    result = [ip for _, ip in good[:limit]]
    _CLOUDFRONT_V4_DISCOVERY[key] = (now, result)
    return list(result)


_EDGEONE_DISCOVERY = {}
_EDGEONE_POOL = (0.0, [])
EDGEONE_DISCOVERY_TTL = 300


def edgeone_v6_pool():
    """查 EdgeOne 探针域名的 AAAA，返回当前 IPv6 边缘地址池。

    必须用境外/公共 DNS（Cloudflare/Google/Quad9）查：本地 DNS 会返回
    `240e:` 段的国内节点，那些节点对 NIKKE 的证书不匹配。
    """
    global _EDGEONE_POOL
    now = time.time()
    ts, cached = _EDGEONE_POOL
    if ts and now - ts < EDGEONE_DISCOVERY_TTL:
        return list(cached)
    if not ipv6_egress_ok():
        return []

    out = []
    for donor in EDGEONE_V6_DONORS:
        ips = []
        for server in EDGEONE_DNS_SERVERS:
            ips = dns_query(server, donor, 28)
            if ips:
                break
        for ip in ips[:3]:
            if ip_is_usable(ip) and ip not in out:
                out.append(norm_ip(ip))
    _EDGEONE_POOL = (now, out)
    return list(out)


def discover_edgeone_v6(target_domain, limit=4):
    """在 EdgeOne IPv6 地址池里找能通过目标域名证书校验的地址。"""
    target_domain = norm_domain(target_domain)
    key = (target_domain, limit)
    now = time.time()
    cached = _EDGEONE_DISCOVERY.get(key)
    if cached and now - cached[0] < EDGEONE_DISCOVERY_TTL:
        return list(cached[1])
    if not ipv6_egress_ok():
        return []

    candidates = edgeone_v6_pool()

    def check(ip):
        ms = quick_tcp(ip)
        if ms is None:
            return None
        chain, _ = strict_tls_check(ip, target_domain, timeout=3)
        if chain != "OK":
            return None
        return ms, ip

    good = []
    with ThreadPoolExecutor(max_workers=12) as ex:
        for item in ex.map(check, candidates):
            if item:
                good.append(item)
    good.sort(key=lambda item: (item[0], item[1]))
    result = [ip for _, ip in good[:limit]]
    _EDGEONE_DISCOVERY[key] = (now, result)
    return list(result)


# ---------- 检测流程 ----------

_QUICK_CACHE = {}
_LAT_CACHE = {}
_CERT_CACHE = {}
DETECT_CACHE_TTL = 180


def quick_tcp(ip, timeout=0.8):
    """一次短超时 TCP 预检，用于快速筛掉死地址。"""
    now = time.time()
    cached = _QUICK_CACHE.get(ip)
    if cached and now - cached[0] < DETECT_CACHE_TTL:
        return cached[1]
    s = None
    ms = None
    t0 = time.perf_counter()
    try:
        s = socket.create_connection((ip, 443), timeout=timeout)
        ms = int((time.perf_counter() - t0) * 1000)
    except Exception:
        ms = None
    finally:
        if s:
            s.close()
    _QUICK_CACHE[ip] = (now, ms)
    return ms


def tcp_ms_cached(ip):
    """完整延迟测量按 IP 缓存，多个域名共用同一批边缘时只测一次。"""
    now = time.time()
    cached = _LAT_CACHE.get(ip)
    if cached and now - cached[0] < DETECT_CACHE_TTL:
        return cached[1]
    ms = tcp_ms(ip)
    _LAT_CACHE[ip] = (now, ms)
    return ms


def cert_check(ip, domain):
    """严格 TLS 校验并缓存；返回 (显示文本, 状态, 说明, 是否可用)。

    只做一次严格握手（strict_tls_check 已包含链、域名、有效期），
    不再额外用 cert_sans 做一次握手。
    """
    domain = norm_domain(domain)
    key = (ip, domain)
    now = time.time()
    cached = _CERT_CACHE.get(key)
    if cached and now - cached[0] < DETECT_CACHE_TTL:
        return cached[1]
    chain, note = strict_tls_check(ip, domain, timeout=3)
    if chain == "OK":
        result = ("OK", "ok", "", True)
    elif chain == "过期":
        result = ("过期", "invalid", ("  ← %s" % note) if note else "", False)
    elif chain == "域名不符":
        result = ("不符", "mismatch", "", False)
    elif chain == "不受信":
        result = ("不受信", "invalid", "", False)
    else:
        result = ("失败", "fail", ("  ← %s" % note) if note else "", False)
    _CERT_CACHE[key] = (now, result)
    return result


def speed_precheck_rows(rows, seed_ips):
    """下载粗测候选：每个地址族各取延迟最低的几条，再补已知种子。"""
    out = []
    for fam in (4, 6):
        fam_rows = [r for r in rows if r["family"] == fam]
        fam_rows.sort(key=lambda r: r["ms"])
        out.extend(fam_rows[:SPEED_TOP_PER_FAMILY])
    for row in rows:
        if row["ip"] in seed_ips and row not in out:
            out.append(row)
    return out


def rank_good_rows(rows):
    """有测速结果时：多线程优先，单线程次之，最后按延迟。"""
    return sorted(rows, key=lambda r: (
        0 if r.get("multi_kbps") else 1,
        -(r.get("multi_kbps") or r.get("kbps") or 0),
        -(r.get("kbps") or 0),
        r.get("ms") or 999999,
    ))


def scan(domains, do_speed=False, targets=None):
    """targets: pick_speed_target() 的返回值。

    测速规则：
      - 只有 cloud.nikke-kr.com 这条适合按速度排（如果有可用路径）
      - 其它域名（主域名/网关/cos-dev）按延迟 + 证书选，
        因为资源的实际 CDN 由游戏自己解析，改 hosts 只能影响「连哪台边缘节点」，
        延迟才是可靠依据。

    候选地址同时包含 A 和 AAAA：
      - 系统解析
      - 动态 CloudFront（cloud） / EdgeOne（其它域名）IPv6 边缘，按目标证书筛选
      - hosts 里现有记录（方便复测手动写进去的 IPv6）
      - 内置 IPv4 历史种子
      - 内置 IPv6 兜底 + ipv6-seeds.txt 里手填的 IPv6 种子
    """
    if targets is None:
        targets = {"cloud": None, "asset_info": None}
    domain_list = list(domains)
    detail = {}

    # 先把所有域名的 DNS / IPv6 动态发现并行做完；后面只做本机候选测速
    edgeone_v6_pool()

    def prepare(item):
        domain = item[0]
        dns4 = resolve_ips(domain, socket.AF_INET)
        dns6 = resolve_ips(domain, socket.AF_INET6)
        if domain.lower() == "cloud.nikke-kr.com":
            dynamic = discover_cloudfront_v6(domain)
            dynamic_v4 = discover_cloudfront_v4(domain)
        else:
            dynamic = discover_edgeone_v6(domain)
            dynamic_v4 = []
        return domain, (dns4, dns6, dynamic, dynamic_v4)

    prep = {}
    with ThreadPoolExecutor(max_workers=4) as ex:
        for domain, data in ex.map(prepare, domain_list):
            prep[domain] = data

    for idx, (domain, role, need_speed) in enumerate(domain_list, 1):
        print("\n[%d/%d] %s  (%s)" % (idx, len(domain_list), domain, role))

        # 只有 cloud 用测速；且必须用的是它自己的路径
        chan = None
        if do_speed and need_speed and domain.lower() == "cloud.nikke-kr.com":
            chan = targets.get("cloud")
            if not chan:
                print("      （没有 cloud 大文件路径，按延迟 + 证书选）")

        dns4, dns6, dynamic_v6, dynamic_v4 = prep[domain]
        system_all = set(system_ips(domain, socket.AF_INET)
                         + system_ips(domain, socket.AF_INET6))
        hosts = set(hosts_ips(domain))
        family = "CloudFront" if domain.lower() == "cloud.nikke-kr.com" else "EdgeOne"
        if dynamic_v6:
            print("      动态发现 %d 条 %s IPv6（已过证书校验）"
                  % (len(dynamic_v6), family))
        else:
            dynamic_v6 = [norm_ip(x) for x in
                          BUILTIN_V6_SEEDS.get(domain, [])
                          if ip_is_usable(x)]
            if dynamic_v6:
                print("      动态发现失败，改用内置 %d 条 %s IPv6"
                      % (len(dynamic_v6), family))
            elif family == "EdgeOne":
                print("      没有匹配该域名的 EdgeOne IPv6 候选，仍按 IPv4 检测")
        if dynamic_v4:
            print("      动态发现 %d 条 AWS CloudFront IPv4（已过证书校验）"
                  % len(dynamic_v4))
        raw_cands = (dns4 + dns6 + list(hosts)
                     + SEEDS.get(domain, []) + V6_SEEDS.get(domain, [])
                     + dynamic_v6 + dynamic_v4)
        cands = []
        for ip in raw_cands:
            if not ip_is_usable(ip):
                continue
            ip = norm_ip(ip)
            if ip not in cands:
                cands.append(ip)
        cands.sort(key=lambda x: (ip_version(x), x))
        width = ip_col_width(cands)

        rows = []
        # 并发做一次短超时预检，先把死地址筛掉，避免每个都等满 5 次超时
        quick = {}
        with ThreadPoolExecutor(max_workers=12) as ex:
            for ip, ms in zip(cands, ex.map(quick_tcp, cands)):
                quick[ip] = ms

        alive = [ip for ip in cands if quick.get(ip) is not None]
        # 每个地址族只对预检最快的前 N 条做证书/完整延迟，避免几十条候选全测
        check_ips = []
        for fam in (4, 6):
            fam_ips = [ip for ip in alive if ip_version(ip) == fam]
            fam_ips.sort(key=lambda ip: quick[ip])
            check_ips.extend(fam_ips[:MAX_CHECK_PER_FAMILY])
        check_set = set(check_ips)
        if len(check_ips) < len(alive):
            print("      预检通过 %d 条，按族取最快 %d 条做详细检测"
                  % (len(alive), len(check_ips)))

        cert_map = {}
        lat_map = {}
        if check_ips:
            # 证书校验是最容易卡住的一步（对端不响应 TLS 会等满 timeout），并发做
            with ThreadPoolExecutor(max_workers=12) as ex:
                for ip, result in zip(check_ips, ex.map(lambda x: cert_check(x, domain), check_ips)):
                    cert_map[ip] = result

            # 先用快速预检结果占位；只对证书通过、预检最快的前几条做完整 5 次测量
            lat_map = {ip: quick[ip] for ip in check_ips}
            ok_alive = [ip for ip in check_ips if cert_map[ip][3]]
            ranked = sorted(ok_alive, key=lambda ip: quick[ip])
            full_ips = set(ranked[:LATENCY_TOP_N])
            if full_ips:
                with ThreadPoolExecutor(max_workers=4) as ex:
                    for ip, ms in zip(full_ips, ex.map(tcp_ms_cached, full_ips)):
                        lat_map[ip] = ms

        for ip in cands:
            if ip in hosts:
                marker = " ← hosts"
            elif ip in system_all:
                marker = " ← 系统 DNS"
            else:
                marker = ""
            if quick.get(ip) is None:
                print("      %-*s 连接失败%s" % (width, ip_label(ip), marker))
                continue
            if ip not in check_set:
                continue
            ms = lat_map.get(ip)
            if ms is None:
                print("      %-*s 连接失败%s" % (width, ip_label(ip), marker))
                continue
            cert_txt, cert_state, cert_note, ok = cert_map.get(
                ip, ("失败", "fail", "", False))
            print("      %-*s %4dms  证书%s%s%s"
                  % (width, ip_label(ip), ms, cert_txt, cert_note, marker))
            rows.append({"ip": ip, "family": ip_version(ip), "ms": ms,
                         "cert": cert_state, "kbps": None, "samples": [],
                         "multi_kbps": None, "multi_threads": 0})

        # 下载测速两段式：先 256KB 粗测筛掉慢节点，再对最快的几条做完整 2MB×2
        if chan:
            good_rows = [r for r in rows if r["cert"] == "ok" and r["ms"] is not None]
            seed_ips = set(SEEDS.get(domain, [])[:1])
            speed_rows = speed_precheck_rows(good_rows, seed_ips)

            quick_speed = []
            for row in speed_rows:
                kbps = download_once(row["ip"], chan["host"], chan["path"],
                                     QUICK_SPEED_BYTES)
                if kbps:
                    row["kbps"] = kbps
                    quick_speed.append((kbps, row))
            quick_speed.sort(key=lambda item: item[0], reverse=True)

            # 完整测速：总榜前 8 + 每个地址族各 1 条 + 已知种子，样本更多，避免只测 3 个
            final_rows = [row for _, row in quick_speed[:SPEED_FULL_TOP_N]]
            for fam in (4, 6):
                fam_rows = [row for _, row in quick_speed if row["family"] == fam]
                if fam_rows and fam_rows[0] not in final_rows:
                    final_rows.append(fam_rows[0])
            for _, row in quick_speed:
                if row["ip"] in seed_ips and row not in final_rows:
                    final_rows.append(row)

            for row in final_rows:
                kbps, samples = download_kbps(row["ip"], chan["host"], chan["path"])
                row["kbps"] = kbps
                row["samples"] = samples
                multi, ok = download_multi(row["ip"], chan["host"], chan["path"])
                row["multi_kbps"] = multi
                row["multi_threads"] = ok
                if kbps or multi:
                    extra = "  单线程 %s KB/s / %d线程 %s KB/s" % (
                        kbps if kbps else "失败", ok,
                        multi if multi else "失败")
                    if len(samples) > 1:
                        extra += " (单线程采样 %s)" % "/".join(str(x) for x in samples)
                    print("      %-*s%s" % (width, ip_label(row["ip"]), extra))
            if not chan.get("reliable", True):
                print("      （参考样本不参与排序，最终按延迟 + 证书排序）")

        # 选：证书对得上优先；有吞吐时按多线程排名，单线程作次关键字
        good = [r for r in rows if r["cert"] == "ok" and r["ms"] is not None]
        use_speed = (chan and chan.get("reliable", True)
                     and any(r["multi_kbps"] or r["kbps"] for r in good))
        if do_speed and use_speed:
            good = rank_good_rows(good)
        else:
            good.sort(key=lambda r: r["ms"])
        best_v4 = next((r["ip"] for r in good if r["family"] == 4), None)
        best_v6 = next((r["ip"] for r in good if r["family"] == 6), None)
        info = {"role": role, "best": good[0]["ip"] if good else None,
                "best_v4": best_v4, "best_v6": best_v6, "rows": rows}
        detail[domain] = info
        chosen = selected_ips(info)
        if chosen:
            print("      → 选中 %s" % " + ".join(ip_label(x) for x in chosen))
            if do_speed and use_speed and any(r["multi_kbps"] for r in good):
                print("        （按多线程聚合吞吐排序，单线程作次关键字）")
            if IP_MODE == "auto" and best_v4 and best_v6:
                print("        （v4 / v6 都有可用节点，按实测结果选了其中一个；"
                      "想同时写两行用菜单 9）")
        elif good:
            print("      → 当前模式（%s）下没有可用地址；已找到：%s"
                  % (IP_MODE_LABELS.get(IP_MODE, IP_MODE),
                     " / ".join(ip_label(r["ip"]) for r in good[:2])))
        else:
            print("      → 没有可用 IP（证书全不符或连不上）")
    return detail


def selected_ips(info):
    """按当前写入模式，从检测结果里挑出要写进 hosts 的地址。"""
    mode = IP_MODE
    if mode == "ipv4":
        ips = [info.get("best_v4")]
    elif mode == "ipv6":
        ips = [info.get("best_v6")]
    elif mode == "both":
        ips = [info.get("best_v4"), info.get("best_v6")]
    else:
        ips = [info.get("best")]
    out = []
    for ip in ips:
        if ip and ip not in out:
            out.append(ip)
    return out


def show_summary(detail):
    title("结果汇总")
    print("  IPv4/IPv6 写入模式: %s" % IP_MODE_LABELS.get(IP_MODE, IP_MODE))
    print()
    print("%-28s %-12s %s" % ("域名", "用途", "推荐 IP / 延迟 / 速度"))
    hr()
    for domain, info in detail.items():
        ips = selected_ips(info)
        if not ips:
            row_ok = [r for r in info["rows"] if r["cert"] == "ok"]
            why = "无可用" if not row_ok else "当前模式跳过"
            print("%-28s %-12s %s" % (domain, info["role"], why))
            continue
        parts = []
        for ip in ips:
            row = next((r for r in info["rows"] if r["ip"] == ip), {})
            s = ip_label(ip)
            if row.get("ms") is not None:
                s += " %dms" % row["ms"]
            if row.get("kbps"):
                s += " / 单%dKB/s" % row["kbps"]
            if row.get("multi_kbps"):
                s += " / %d线程%dKB/s" % (row.get("multi_threads") or SPEED_THREADS,
                                         row["multi_kbps"])
            parts.append(s)
        print("%-28s %-12s %s" % (domain, info["role"], "；".join(parts)))


def recommended_entries(detail):
    """按当前模式展开成 [(域名, IP)]，双栈模式一个域名两条。"""
    entries = []
    for domain, info in detail.items():
        for ip in selected_ips(info):
            entries.append((domain, ip))
    return entries


def write_recommended(detail):
    entries = recommended_entries(detail)
    skipped = [d for d, info in detail.items() if not selected_ips(info)]
    if not entries:
        title("推荐 hosts 清单")
        print("本次没有可写入的地址（模式：%s）。"
              % IP_MODE_LABELS.get(IP_MODE, IP_MODE))
        print("已保留上次的推荐文件，没有覆盖它。")
        if skipped:
            print("没有可用地址的域名（%d 个）：%s"
                  % (len(skipped), ", ".join(skipped)))
        return None

    n_domains = len({d for d, _ in entries})
    lines = ["# NIKKE hosts 推荐配置  (生成于 %s)" % time.strftime("%Y-%m-%d %H:%M:%S"),
             "# 由 ping-tool 自动生成；写入时只改动本文件列出的域名",
             "# IP 版本模式: %s" % IP_MODE_LABELS.get(IP_MODE, IP_MODE),
             "# 双栈模式下同一域名会有一行 IPv4、一行 IPv6；Windows 通常优先走 IPv6",
             "# 本次共 %d 个域名 / %d 条地址（没列出的域名不会被改动）"
             % (n_domains, len(entries)), ""]
    width = max([16] + [len(ip) for _, ip in entries])
    for domain, ip in entries:
        lines.append("%-*s %s" % (width, ip, domain))
    text = "\n".join(lines) + "\n"
    with open(RECOMMENDED, "w", encoding="utf-8") as f:
        f.write(text)
    title("推荐 hosts 清单")
    print(text)
    if skipped:
        print("注意: %d 个域名在「%s」下没有可用地址，已跳过（保留原记录）："
              % (len(skipped), IP_MODE_LABELS.get(IP_MODE, IP_MODE)))
        print("  " + ", ".join(skipped))
    print("已保存到: %s" % RECOMMENDED)
    return RECOMMENDED


# ---------- 写入 hosts ----------

def parse_mapping(path):
    """读映射文件，返回 [(域名, IP)]；支持 IPv4 / IPv6 和同一域名多行。

    标准格式是 hosts 写法 `IP 域名`；也接受 `域名 IP`、`域名1 域名2 IP`、
    行尾 `#` 注释。双栈模式下同一域名会出现两行。
    只接受全局单播地址和合法主机名，脏数据会被跳过并打印提示。
    """
    out = []
    with open(path, "r", encoding="utf-8-sig") as f:
        for line in f:
            s = line.split("#", 1)[0].strip()
            if not s:
                continue
            parts = s.split()
            if len(parts) < 2:
                continue
            if ip_version(parts[0]):
                ip_token, domains = parts[0], parts[1:]
            elif ip_version(parts[-1]):
                ip_token, domains = parts[-1], parts[:-1]
            else:
                continue
            if not ip_is_usable(ip_token):
                print("  ! 忽略映射里的非全局地址: %s" % s[:80])
                continue
            ip = norm_ip(ip_token)
            for domain in domains:
                if not is_valid_domain(domain):
                    print("  ! 忽略映射里的无效域名: %s" % domain[:80])
                    continue
                out.append((norm_domain(domain), ip))
    return out


def apply_hosts(mapping):
    """在管理员实例里执行：备份 -> 按映射替换/清理/追加 -> 刷 DNS。

    mapping 是 [(域名, IP)]，同一域名可以有多条（双栈模式）。
    对映射里出现的每个域名：
      - 保留地址在目标集合里的行（必要时改写 IP，保留行尾注释）
      - 删除地址不在目标集合里的行，包括另一地址族的旧行
    否则会出现「旧的 AAAA 还留着，Windows 优先走它，新写的 A 白改」。
    映射里没有的域名一律不碰。
    """
    msgs = []

    def emit(s=""):
        print(s)
        msgs.append(s)

    def flush_log():
        try:
            with open(os.path.join(BASE, "apply-log.txt"), "a", encoding="utf-8") as f:
                f.write("\n=== %s ===\n" % time.strftime("%Y-%m-%d %H:%M:%S"))
                f.write("\n".join(msgs) + "\n")
        except Exception:
            pass

    desired = {}
    for domain, ip in mapping:
        domain = norm_domain(domain)
        if not is_valid_domain(domain):
            emit("  跳过无效域名: %s" % (domain or "(空)"))
            continue
        if ip is None or ip_version(ip) == 0:
            emit("  跳过无效地址: %s -> %s" % (domain, ip))
            continue
        ip = norm_ip(ip)
        if not ip_is_usable(ip):
            emit("  跳过非全局地址: %s -> %s" % (domain, ip))
            continue
        desired.setdefault(domain, [])
        if ip not in desired[domain]:
            desired[domain].append(ip)
    if not desired:
        emit("映射为空，未做任何修改")
        flush_log()
        return

    if not os.path.exists(HOSTS):
        emit("找不到 hosts 文件")
        flush_log()
        return
    os.makedirs(HOSTS_BAK_DIR, exist_ok=True)
    stamp = time.strftime("%Y%m%d-%H%M%S")
    stamp += "-%06d" % (time.time_ns() // 1000 % 1000000)
    bak = os.path.join(HOSTS_BAK_DIR, "hosts-" + stamp + ".bak")
    shutil.copy2(HOSTS, bak)
    emit("已备份: %s" % bak)

    text, bom = read_hosts_file(HOSTS)
    lines = text.splitlines()

    out_lines = []
    satisfied = set()
    changed, added, dropped, normalized = [], [], [], []

    for line in lines:
        rec = parse_hosts_line(line)
        if not rec:
            out_lines.append(line)
            continue
        hostnames = rec["hosts"]
        if not any(norm_domain(h) in desired for h in hostnames):
            out_lines.append(line)
            continue

        # 单域名行：直接替换 IP，保留缩进、分隔符和行尾注释
        if len(hostnames) == 1:
            domain = norm_domain(hostnames[0])
            old = rec["ip"]
            if old in desired[domain] and (domain, old) not in satisfied:
                satisfied.add((domain, old))
                if rec["bracketed"]:
                    # [IPv6] 是 URL 写法，hosts 里必须是裸地址
                    normalized.append((domain, old))
                    out_lines.append("%s%s%s%s%s" % (
                        rec["indent"], old, rec["sep"], hostnames[0],
                        (" " + rec["comment"]) if rec["comment"] else ""))
                else:
                    out_lines.append(line)
                continue
            new_ip = next((x for x in desired[domain]
                           if (domain, x) not in satisfied), None)
            if new_ip is None:
                dropped.append((domain, old))       # 重复行 / 不再需要
                continue
            satisfied.add((domain, new_ip))
            if new_ip != old:
                changed.append((domain, old, new_ip))
            out_lines.append("%s%s%s%s%s" % (
                rec["indent"], new_ip, rec["sep"], hostnames[0],
                (" " + rec["comment"]) if rec["comment"] else ""))
            continue

        # 多域名行：只摘掉需要改写的域名，其它域名保持原样
        keep = []
        for host in hostnames:
            domain = norm_domain(host)
            if domain not in desired:
                keep.append(host)
                continue
            old = rec["ip"]
            if old in desired[domain] and (domain, old) not in satisfied:
                satisfied.add((domain, old))
                keep.append(host)
            else:
                dropped.append((domain, old))
        if keep:
            if rec["bracketed"]:
                normalized.append((keep[0] if keep else "", rec["ip"]))
            out_lines.append("%s%s%s%s%s" % (
                rec["indent"], rec["ip"], rec["sep"], " ".join(keep),
                (" " + rec["comment"]) if rec["comment"] else ""))

    for domain, ips in desired.items():
        for ip in ips:
            if (domain, ip) not in satisfied:
                out_lines.append("%s %s #UHE_" % (ip, domain))
                added.append((domain, ip))

    dropped = list(dict.fromkeys(dropped))
    if not changed and not added and not dropped and not normalized:
        emit("没有需要修改的条目（当前 hosts 已与推荐一致）")
        flush_log()
        return

    write_hosts_file(HOSTS, out_lines, bom)

    emit("完成：替换 %d 条，删除 %d 条，新增 %d 条，规范 %d 条"
         % (len(changed), len(dropped), len(added), len(normalized)))
    width = ip_col_width([x for t in changed for x in (t[1], t[2])]
                         + [t[1] for t in dropped] + [t[1] for t in added])
    for d, old, new in changed:
        emit("  改 %-28s %-*s -> %s" % (d, width, old, new))
    for d, old in dropped:
        emit("  删 %-28s %-*s" % (d, width, old))
    for d, ip in added:
        emit("  加 %-28s %-*s" % (d, width, ip))
    for d, ip in normalized:
        emit("  规范 %-27s %s（去掉方括号）" % (d, ip))

    subprocess.run(["ipconfig", "/flushdns"], capture_output=True)
    emit("已刷新 DNS 缓存")
    emit("--- 复核（按 hosts 解析）---")
    for domain, ips in desired.items():
        try:
            got = {norm_ip(ai[4][0]) for ai in
                   socket.getaddrinfo(domain, 443, socket.AF_UNSPEC)
                   if ip_version(ai[4][0])}
            missing = [ip for ip in ips if norm_ip(ip) not in got]
            emit("  %-28s -> %s  %s" % (
                domain, ", ".join(sorted(got)) or "-",
                "OK" if not missing else "缺少 " + ", ".join(missing)))
        except Exception as e:
            emit("  %-28s 解析失败 %s" % (domain, e))
    flush_log()


LOG_FILE = os.path.join(BASE, "apply-log.txt")


def run_elevated(args):
    """以管理员身份重新启动本程序执行 args，返回 ShellExecuteW 的返回码。
    >32 成功发起；5 = 被拒绝；1223 = 用户取消。"""
    cmdline = subprocess.list2cmdline([os.path.abspath(__file__)] + list(args))
    return ctypes.windll.shell32.ShellExecuteW(None, "runas", sys.executable, cmdline, None, 1)


def wait_for_log(prev_size, seconds=25):
    end = time.time() + seconds
    while time.time() < end:
        if os.path.exists(LOG_FILE) and os.path.getsize(LOG_FILE) > prev_size:
            return True
        time.sleep(0.4)
    return False


def tail_log(n=20):
    if not os.path.exists(LOG_FILE):
        return ""
    with open(LOG_FILE, "r", encoding="utf-8", errors="replace") as f:
        return "\n".join(f.read().splitlines()[-n:])


# 内置默认地址：别的电脑 hosts 里可能是空的，用它兜底。
# 顺序就是显示顺序；IP 是 2026-11-20 验证可用的值，只作起点，跑菜单 1 可以换更快的。
DEFAULT_TARGETS = [
    ("cloud.nikke-kr.com", "108.156.144.16"),
    ("nikke-en.com", "43.174.12.42"),
    ("nikke-jp.com", "43.174.12.42"),
    ("nikke-kr.com", "43.174.12.42"),
    ("jp-lobby.nikke-kr.com", "43.174.250.69"),
    ("jp-match.nikke-kr.com", "43.174.250.69"),
    ("kr-lobby.nikke-kr.com", "43.174.250.69"),
    ("kr-match.nikke-kr.com", "43.174.250.69"),
    ("global-lobby.nikke-kr.com", "43.174.250.69"),
    ("global-match.nikke-kr.com", "43.174.250.69"),
    ("sea-lobby.nikke-kr.com", "43.174.250.69"),
    ("sea-match.nikke-kr.com", "43.174.250.69"),
    ("hmt-lobby.nikke-kr.com", "43.174.250.69"),
    ("hmt-match.nikke-kr.com", "43.174.250.69"),
    ("us-match.nikke-kr.com", "43.174.196.205"),
    ("us-lobby.nikke-kr.com", "43.174.196.205"),
    ("cos-dev.nikke-kr.com", "43.174.196.205"),
]


def strict_tls_check(ip, domain, timeout=6):
    """严格校验证书链 + 域名 + 有效期。返回 (状态, 说明)。
    状态：'OK' / '过期' / '不受信' / '域名不符' / '失败'
    这是游戏实际会做的检查——只看 SAN 不够，证书过期了游戏照样拒绝。"""
    strict = ssl.create_default_context()
    strict.check_hostname = True
    strict.verify_mode = ssl.CERT_REQUIRED
    s = None
    try:
        raw = socket.create_connection((ip, 443), timeout=timeout)
        s = strict.wrap_socket(raw, server_hostname=domain)
        return "OK", ""
    except ssl.SSLCertVerificationError as e:
        msg = (getattr(e, "verify_message", "") or str(e)).lower()
        if "expired" in msg:
            return "过期", _cert_dates(ip, domain)
        if "hostname" in msg or "mismatch" in msg:
            return "域名不符", ""
        if "self" in msg or "unable to get" in msg or "not trusted" in msg:
            return "不受信", ""
        return "失败", str(e)[:40]
    except Exception as e:
        return "失败", type(e).__name__
    finally:
        if s:
            s.close()


def _cert_dates(ip, domain):
    """取证书的生效/过期时间，用于报错说明。"""
    ctx2 = ssl.create_default_context()
    ctx2.check_hostname = False
    ctx2.verify_mode = ssl.CERT_NONE
    s = None
    try:
        raw = socket.create_connection((ip, 443), timeout=6)
        s = ctx2.wrap_socket(raw, server_hostname=domain)
        pem = ssl.DER_cert_to_PEM_cert(s.getpeercert(binary_form=True))
        fd, p = tempfile.mkstemp(suffix=".pem")
        os.write(fd, pem.encode())
        os.close(fd)
        info = ssl._ssl._test_decode_cert(p)
        os.unlink(p)
        return "有效期 %s ~ %s" % (info.get("notBefore", "?"), info.get("notAfter", "?"))
    except Exception:
        return ""
    finally:
        if s:
            s.close()


def load_default_targets():
    """默认目标清单 = hosts 里现有的记录（A + AAAA）+ 内置默认（缺的补上）。
    返回 [(域名, IP, 来源)]，来源是 'hosts' 或 '内置'。"""
    in_hosts = {}
    for domain, ip in hosts_records():
        in_hosts.setdefault(domain, [])
        if ip not in in_hosts[domain]:
            in_hosts[domain].append(ip)

    targets = []
    for domain, ip in DEFAULT_TARGETS:
        if domain in in_hosts:
            for host_ip in in_hosts.pop(domain):
                targets.append((domain, host_ip, "hosts"))
        else:
            targets.append((domain, ip, "内置"))
    # hosts 里还有内置清单没收录的域名，也一并带上
    for domain, ips in in_hosts.items():
        for ip in ips:
            targets.append((domain, ip, "hosts"))
    return targets


def check_defaults(targets, speed_path=None):
    """逐条体检：延迟 + 证书 +（下载域名）速度。不依赖游戏日志。"""
    if not targets:
        print("\n没有可测的目标。")
        return
    n_builtin = sum(1 for _, _, src in targets if src == "内置")
    title("按默认地址检测（hosts 现有记录 + 内置默认，不读日志）")
    if n_builtin:
        print("其中 %d 条用的是内置默认地址（hosts 里没有）" % n_builtin)
    width = ip_col_width([ip for _, ip, _ in targets])
    print("%-28s %-*s %6s %7s %7s %12s"
          % ("域名", width, "IP", "来源", "延迟", "证书", "下载速度"))
    hr()
    rows = []
    n_ok = n_bad = n_dead = n_timeout = 0
    for domain, ip, src in targets:
        ms = tcp_ms(ip)
        if ms is None:
            print("%-28s %-*s %6s %7s %7s %12s"
                  % (domain, width, ip_label(ip), src, "不通", "-", "-"))
            rows.append((domain, ip, src, None, "不通", None))
            n_dead += 1
            continue
        names = cert_sans(ip, domain)
        cert_note = ""
        if names is None:
            cert_txt = "超时"
        elif not cert_covers(names, domain):
            cert_txt = "不符"
        else:
            chain, note = strict_tls_check(ip, domain)
            if chain == "OK":
                cert_txt = "OK"
            else:
                cert_txt = chain
                cert_note = ("  ← %s" % note) if note else ""
        kbps = None
        # 体检语义：测这条记录自己 IP 上、对应该域名的速度
        # 下载类域名（cloud / cos-dev / 实际 CDN）才测，其它只测延迟
        is_download = (domain in ("cloud.nikke-kr.com", "cos-dev.nikke-kr.com")
                       or "myqcloud.com" in domain or "gamenative" in domain)
        if is_download and cert_txt == "OK" and speed_path:
            kbps = download_once(ip, domain, speed_path)
        print("%-28s %-*s %6s %7s %7s %12s%s"
              % (domain, width, ip_label(ip), src, "%dms" % ms, cert_txt,
                 ("%d KB/s" % kbps) if kbps else "-", cert_note))
        rows.append((domain, ip, src, ms, cert_txt, kbps))
        if cert_txt == "OK":
            n_ok += 1
        elif cert_txt == "超时":
            n_timeout += 1
        else:
            n_bad += 1

    print()
    print("结论：可用 %d 条，证书有问题 %d 条，连不上 %d 条，取证书超时 %d 条"
          % (n_ok, n_bad, n_dead, n_timeout))

    missing = [r for r in rows if r[2] == "内置" and r[4] == "OK"]
    if n_bad or n_dead:
        print("建议：跑菜单 1 重新检测并写入，这些记录该换了。")
    elif not missing:
        print("这套默认地址目前都正常。")
    else:
        print("其中 %d 条 hosts 里没有（用内置默认测的），可以写入 hosts 后长期生效。" % len(missing))

    report = os.path.join(BASE, "default-check.txt")
    try:
        with open(report, "w", encoding="utf-8") as f:
            f.write("# 默认地址体检  %s\n" % time.strftime("%Y-%m-%d %H:%M:%S"))
            f.write("# 写入模式: %s\n" % IP_MODE_LABELS.get(IP_MODE, IP_MODE))
            f.write("# 域名, IP, 来源, 延迟, 证书, 下载速度\n")
            for domain, ip, src, ms, cert, kbps in rows:
                f.write("%s, %s, %s, %s, %s, %s\n" % (
                    domain, ip, src, ("%dms" % ms) if ms is not None else "不通", cert,
                    ("%dKB/s" % kbps) if kbps else "-"))
        print("报告已写入: %s" % report)
    except Exception:
        pass

    if missing:
        ans = ask("\n把上面这些「内置」记录写入 hosts 吗？(y/N): ").lower()
        if ans == "y":
            tmp = os.path.join(BASE, "_default_map.txt")
            with open(tmp, "w", encoding="utf-8") as f:
                for domain, ip, src, *_ in missing:
                    f.write("%s %s\n" % (ip, domain))
            do_apply(tmp)


def do_apply(file_path):
    """请求提权去写入 hosts，然后回读日志报告结果。"""
    payload = os.path.join(BASE, "_pending.json")
    with open(payload, "w", encoding="utf-8") as f:
        json.dump({"file": file_path}, f, ensure_ascii=False)
    prev = os.path.getsize(LOG_FILE) if os.path.exists(LOG_FILE) else 0
    print("\n即将弹出 Windows 的『用户账户控制』窗口，请点【是】。")
    ret = run_elevated(["--apply", payload])
    if ret == 1223:
        print("你取消了授权，没有写入。")
        return
    if ret == 5:
        print("系统拒绝了提权请求，没有写入。可以在 UAC 窗口出现时选择『是』后重试。")
        return
    if ret <= 32:
        print("发起提权失败（返回码 %s），没有写入。" % ret)
        return
    print("已发起提权，等待写入结果（最多 25 秒）...")
    if wait_for_log(prev):
        print("\n--- 写入结果 ---")
        print(tail_log())
    else:
        print("\n没等到写入结果，可能 UAC 窗口被取消或还没点确认。")
        print("可以用菜单 5 看看当前 hosts 有没有变化。")


def show_current_hosts():
    title("当前 hosts 里的 NIKKE 记录")
    if not os.path.exists(HOSTS):
        print("找不到 hosts")
        return
    with open(HOSTS, "r", encoding="utf-8", errors="replace") as f:
        rows = [l for l in f if "nikke" in l.lower()]
    if not rows:
        print("还没有任何 NIKKE 记录")
        return
    n4 = n6 = active = 0
    for line in rows:
        rec = parse_hosts_line(line)
        if rec:
            active += 1
            if ip_version(rec["ip"]) == 4:
                n4 += 1
            elif ip_version(rec["ip"]) == 6:
                n6 += 1
        print("  " + line.rstrip())
    print("\n共 %d 行（生效 %d 行：IPv4 %d 条 / IPv6 %d 条）"
          % (len(rows), active, n4, n6))


def restore_backup():
    title("从备份恢复 hosts")
    if not os.path.isdir(HOSTS_BAK_DIR):
        print("没有备份目录")
        return
    baks = sorted([f for f in os.listdir(HOSTS_BAK_DIR) if f.endswith(".bak")])
    if not baks:
        print("没有可用备份")
        return
    for i, b in enumerate(baks[-10:], 1):
        p = os.path.join(HOSTS_BAK_DIR, b)
        print("  %d) %s  (%s)" % (i, b, time.strftime("%Y-%m-%d %H:%M",
                                                     time.localtime(os.path.getmtime(p)))))
    print("  0) 取消")
    sel = ask("\n选一个编号: ")
    if not sel.isdigit() or not (1 <= int(sel) <= min(10, len(baks))):
        print("已取消")
        return
    src = os.path.join(HOSTS_BAK_DIR, baks[-10:][int(sel) - 1])
    payload = os.path.join(BASE, "_restore.json")
    with open(payload, "w", encoding="utf-8") as f:
        json.dump({"restore": src}, f, ensure_ascii=False)
    prev = os.path.getsize(LOG_FILE) if os.path.exists(LOG_FILE) else 0
    print("\n即将弹出『用户账户控制』窗口，请点【是】。")
    ok = True
    ret = run_elevated(["--restore", payload])
    if ret in (5, 1223):
        print("提权被拒绝或取消，没有恢复。")
        return
    if ret <= 32:
        print("发起提权失败（返回码 %s）。" % ret)
        return
    print("已发起提权，等待恢复结果（最多 25 秒）...")
    if wait_for_log(prev):
        print("\n--- 恢复结果 ---")
        print(tail_log())
    else:
        print("\n没等到结果，可能 UAC 被取消了。")


def do_restore(payload):
    with open(payload, "r", encoding="utf-8-sig") as f:
        src = json.load(f)["restore"]
    shutil.copy2(src, HOSTS)
    subprocess.run(["ipconfig", "/flushdns"], capture_output=True)
    msg = "已恢复: %s\n已刷新 DNS 缓存" % src
    print(msg)
    try:
        with open(LOG_FILE, "a", encoding="utf-8") as f:
            f.write("\n=== %s ===\n%s\n" % (time.strftime("%Y-%m-%d %H:%M:%S"), msg))
    except Exception:
        pass


# ---------- IPv6 / IP 版本 ----------

def choose_ip_mode():
    title("选择 IP 版本写入模式")
    print("  1) 自动    每个域名在 IPv4 / IPv6 里选实测最优的一个（默认）")
    print("  2) 仅 IPv4")
    print("  3) 仅 IPv6")
    print("  4) 双栈    同时写 A 和 AAAA 两行，两个地址都保留")
    print()
    print("  提示：A 和 AAAA 同时存在时 Windows 通常优先走 IPv6。")
    print("        如果你的 IPv6 实际上更慢，选 1 或 2。")
    sel = ask("\n请选择 [1]: ", "1").strip() or "1"
    idx = int(sel) if sel.isdigit() else 0
    if not 1 <= idx <= len(IP_MODES):
        print("没有这个选项")
        return
    mode = IP_MODES[idx - 1]
    if save_ip_mode(mode):
        print("\n已保存: %s" % IP_MODE_LABELS[mode])
        print("配置文件: %s" % CONFIG_FILE)
    else:
        print("\n保存失败（程序目录不可写？），本次运行使用: %s"
              % IP_MODE_LABELS[mode])
    if mode in ("ipv6", "both"):
        if ipv6_egress_ok():
            print("IPv6 出口探测: 可用")
        else:
            print("! IPv6 出口探测失败（网络/防火墙原因），IPv6 候选大概率连不上。")
            print("  自动模式会跳过连不上的 IPv6，不影响 IPv4 结果。")


def add_v6_candidate():
    title("添加 IPv6 候选")
    print("  只支持下面这些游戏域名：")
    for i, (domain, role, _) in enumerate(DOMAINS, 1):
        print("  %2d) %-28s %s" % (i, domain, role))
    sel = ask("\n域名编号（0 取消）: ").strip()
    if not sel.isdigit() or not 1 <= int(sel) <= len(DOMAINS):
        print("已取消")
        return
    domain = DOMAINS[int(sel) - 1][0]
    print()
    print("  要填的是这台机器能连到、且为该域名提供服务的全局 IPv6 地址。")
    print("  不支持 fe80:: 链路本地 / fc00:: 内网 / ::1 回环。")
    raw = ask("IPv6 地址（可带方括号）: ").strip()
    raw = raw.strip("[]")
    if ip_version(raw) != 6:
        print("不是合法的 IPv6 地址")
        return
    ip = norm_ip(raw)
    if not ip_is_usable(ip):
        print("这个地址不是全局单播（回环/链路本地/内网/保留段），不写入。")
        return

    builtin = [norm_ip(x) for x in BUILTIN_V6_SEEDS.get(domain, [])]
    if ip in V6_SEEDS.get(domain, []) or ip in builtin:
        print("这个候选已经在内置列表/文件里了，直接测试。")
    else:
        try:
            with open(IPV6_SEEDS_FILE, "a", encoding="utf-8") as f:
                f.write("%s %s\n" % (ip, domain))
        except Exception as e:
            print("写入失败: %s" % e)
            return
        reload_v6_seeds()
        print("已追加到: %s" % IPV6_SEEDS_FILE)

    print("\n测试 %s ..." % ip_label(ip))
    ms = tcp_ms(ip)
    if ms is None:
        print("  TCP 443 连不上（本机 IPv6 不通 / 地址失效 / 对端没开）")
        return
    print("  延迟: %dms" % ms)
    names = cert_sans(ip, domain)
    if names is None:
        print("  证书: 超时")
    elif not cert_covers(names, domain):
        print("  证书: 不符（SAN 示例: %s）" % ", ".join(names[:3]))
    else:
        chain, note = strict_tls_check(ip, domain)
        print("  证书: %s%s" % (chain, (" ← %s" % note) if note else ""))
        if chain == "OK":
            print("  这条地址可用，下次跑菜单 1 / 2 / 3 会自动带上它。")
        else:
            print("  游戏会拒绝这个地址，建议换一个。")


def set_speed_path():
    title("设置 cloud 测速路径（可选）")
    cached = read_cache()
    if cached:
        print("当前缓存: %s" % cached)
    else:
        print("当前没有缓存路径；程序会自动从日志和内置历史路径里找。")
    print()
    print("一般不用设置。只有在自动测速找不到大文件时，才需要手动贴一个")
    print("cloud.nikke-kr.com 上的资源文件路径（例如 catalog.ndb）。")
    raw = ask("路径或完整URL（0 清除缓存，留空取消）: ").strip()
    if not raw:
        print("已取消")
        return
    if raw == "0":
        try:
            os.remove(SPEED_CACHE)
            print("已清除测速路径缓存")
        except Exception:
            print("没有可清除的缓存")
        return
    m = re.search(r"cloud\.nikke-kr\.com(/[^\s\"']+)|^(/[^\s\"']+)$", raw)
    if not m:
        print("没认出格式：需要以 / 开头的路径，或含 cloud.nikke-kr.com 的完整 URL")
        return
    path = m.group(1) or m.group(2)
    _, kbps = download_host("cloud.nikke-kr.com", path)
    if not kbps:
        print("路径能访问但没有数据返回（可能是很小的文件，或地址都连不上）")
        return
    print("有效！实测 %d KB/s。" % kbps)
    if write_cache(path):
        print("已缓存，下次测速会自动使用。")
    else:
        print("路径有效，但不像大文件，未写入缓存。")


def show_v6_seeds():
    title("IPv6 候选")
    print("手填文件: %s" % IPV6_SEEDS_FILE)
    print("动态发现: cloud.nikke-kr.com 查 CloudFront；其它域名查 EdgeOne")
    print("内置兜底: %d 个域名" % len(BUILTIN_V6_SEEDS))
    if not V6_SEEDS:
        print("\n还没有手填的 IPv6 候选。")
    else:
        print("\n手填候选：")
        width = ip_col_width([ip for ips in V6_SEEDS.values() for ip in ips])
        for domain, ips in V6_SEEDS.items():
            for ip in ips:
                print("  %-*s %s" % (width, ip_label(ip), domain))
    print("\n内置兜底地址（动态发现失败时使用）：")
    all_builtin = [ip for ips in BUILTIN_V6_SEEDS.values() for ip in ips]
    width = ip_col_width(all_builtin)
    for domain, ips in BUILTIN_V6_SEEDS.items():
        for ip in ips:
            print("  %-*s %s" % (width, ip_label(ip), domain))
    print()
    print("主域名 nikke-jp.com / nikke-kr.com / nikke-en.com 目前没有找到")
    print("证书匹配的 IPv6 边缘，仍按 IPv4 检测；有地址可手填进 ipv6-seeds.txt。")
    print("手填格式（每行一条，域名在前在后都行）：")
    print("  240e:xxxx::1            nikke-jp.com")
    print("  nikke-jp.com            240e:xxxx::1")


def test_ipv6_dns():
    title("内置 IPv6 DNS 测试")
    print("  用内置 IPv6 DNS 查 dns.alidns.com 的 AAAA（它本身有 AAAA，方便验证）")
    if not ipv6_egress_ok():
        print("  本机 IPv6 出口探测失败，已跳过（不影响 IPv4 检测）。")
        return
    print()
    for server in IPV6_DNS_SERVERS:
        t0 = time.perf_counter()
        ips = dns_query(server, "dns.alidns.com", 28)
        ms = int((time.perf_counter() - t0) * 1000)
        if ips is None:
            print("  %-30s 不通/超时" % server)
        elif ips:
            print("  %-30s OK %4dms  %s" % (server, ms, ", ".join(ips[:2])))
        else:
            print("  %-30s 响应 %4dms（无 AAAA）" % (server, ms))
    print()
    print("  说明: 这些服务器只在系统解析拿不到可用地址时做兜底，")
    print("        不会凭空生成游戏域名的 AAAA。")


def test_ipv4_dns():
    title("内置 IPv4 DNS 测试")
    print("  用内置 IPv4 DNS 查 dns.alidns.com 的 A")
    print()
    for server in IPV4_DNS_SERVERS:
        t0 = time.perf_counter()
        ips = dns_query(server, "dns.alidns.com", 1)
        ms = int((time.perf_counter() - t0) * 1000)
        if ips is None:
            print("  %-16s 不通/超时" % server)
        elif ips:
            print("  %-16s OK %4dms  %s" % (server, ms, ", ".join(ips[:2])))
        else:
            print("  %-16s 响应 %4dms（无 A）" % (server, ms))


def ipv6_menu():
    while True:
        title("IP 版本 / IPv6")
        print("  当前写入模式: %s" % IP_MODE_LABELS.get(IP_MODE, IP_MODE))
        print("  配置文件: %s" % CONFIG_FILE)
        print("  候选文件: %s" % IPV6_SEEDS_FILE)
        print("  内置 DNS: IPv4 %d 台 / IPv6 %d 台 / DoH %d 个（查询时全部并行）"
              % (len(IPV4_DNS_SERVERS), len(IPV6_DNS_SERVERS), len(DOH_SERVERS)))
        print()
        print("  自动模式会同时测 IPv4 / IPv6，每个域名只写实测最优的一行；")
        print("  双栈模式同时写 A + AAAA，Windows 一般优先走 IPv6。")
        print()
        print("  1) 切换写入模式")
        print("  2) 添加 IPv6 候选（写入 ipv6-seeds.txt）")
        print("  3) 查看 IPv6 候选")
        print("  4) 测试内置 IPv6 DNS")
        print("  5) 设置 cloud 测速路径（可选，一般不用）")
        print("  6) 测试内置 IPv4 DNS")
        print("  0) 返回")
        sel = ask("\n请选择 [0]: ", "0").strip() or "0"
        if sel == "0":
            return
        if sel == "1":
            choose_ip_mode()
        elif sel == "2":
            add_v6_candidate()
        elif sel == "3":
            show_v6_seeds()
        elif sel == "4":
            test_ipv6_dns()
        elif sel == "5":
            set_speed_path()
        elif sel == "6":
            test_ipv4_dns()
        else:
            print("没有这个选项。")


# ---------- 入口 ----------


def handle_choice(choice):
    if choice in ("1", "2", "3"):
        # 允许在程序运行期间手工编辑 ipv6-seeds.txt
        reload_v6_seeds()
    if choice == "1":
        target = pick_speed_target()
        detail = scan(DOMAINS, do_speed=True, targets=target)
        show_summary(detail)
        path = write_recommended(detail)
        if path and ask("\n现在写入 hosts 吗？(y/N): ").lower() == "y":
            do_apply(path)
    elif choice == "2":
        detail = scan(DOMAINS, do_speed=False)
        show_summary(detail)
        path = write_recommended(detail)
        if path and ask("\n现在写入 hosts 吗？(y/N): ").lower() == "y":
            do_apply(path)
    elif choice == "3":
        print("\n可选域名：")
        for i, (d, role, sp) in enumerate(DOMAINS, 1):
            print("  %2d) %-28s %s%s" % (i, d, role, "  [会测下载速度]" if sp else ""))
        sel = ask("\n输入编号，多个用逗号隔开（如 1,4）: ")
        idxs = []
        for part in re.split(r"[,，\s]+", sel):
            if part.isdigit() and 1 <= int(part) <= len(DOMAINS):
                idxs.append(int(part) - 1)
        if not idxs:
            print("没有选中任何域名")
            return
        chosen = [DOMAINS[i] for i in idxs]
        target = pick_speed_target() if any(c[2] for c in chosen) else None
        detail = scan(chosen, do_speed=bool(target and target.get("cloud")), targets=target)
        show_summary(detail)
        path = write_recommended(detail)
        if path and ask("\n现在写入 hosts 吗？(y/N): ").lower() == "y":
            do_apply(path)
    elif choice == "4":
        if not os.path.exists(RECOMMENDED):
            print("还没有生成过推荐配置，先跑一次 1 或 2。")
        else:
            print("\n将写入：")
            with open(RECOMMENDED, "r", encoding="utf-8") as f:
                print(f.read())
            if ask("确认写入？(y/N): ").lower() == "y":
                do_apply(RECOMMENDED)
    elif choice == "5":
        show_current_hosts()
    elif choice == "6":
        restore_backup()
    elif choice == "7":
        targets = load_default_targets()
        speed_path = None
        if any(d in ("cloud.nikke-kr.com", "cos-dev.nikke-kr.com") for d, _, _ in targets):
            # 体检模式下，测的是「记录自身 IP」上的下载速度，需要一个资源路径
            cached = read_cache()
            if cached and path_works(cached):
                speed_path = cached
                print("\n  下载域名会用缓存路径测速：%s" % cached[:60])
            else:
                print("\n  没有可用的资源路径，下载域名只测延迟（不影响其它结论）")
        check_defaults(targets, speed_path)
    elif choice == "9":
        ipv6_menu()
    elif choice == "10":
        diagnose_resource_cdn()
    else:
        print("没有这个选项。")


def diagnose_resource_cdn():
    """只读诊断：当前补包分片 + 资源正文 CDN 的 IP 是否有明显更快的选择。"""
    title("资源包 CDN 诊断（只读）")
    print("  先测当前实际补包分片（cloud.nikke），再测 Player.log 里的资源正文域名。")
    print("  这里只比较同一域名的多个 A 记录，不写入 hosts。")
    print()

    targets = []
    chunk = find_current_chunk_path()
    if chunk:
        targets.append((1073712256, "cloud.nikke-kr.com", chunk, "当前补包分片"))
    for size, catalog in CURRENT_CATALOG_TARGETS:
        if path_works(catalog):
            targets.append((size, "cloud.nikke-kr.com", catalog, "当前资源清单"))
    for size, host, path in find_resource_assets(limit=10):
        if not any(h == host and p == path for _, h, p, _ in targets):
            targets.append((size, host, path, "日志资源"))
    if not targets:
        print("  没找到补包分片，也没从 Player.log 找到资源 URL。")
        print("  先启动游戏、让它下载/加载一次，再回来诊断。")
        return

    for idx, (size, host, path, label) in enumerate(targets, 1):
        print("[%d] %s  (%s)" % (idx, host, label))
        print("    样本: %.2f MB  %s" % (size / 1048576.0, path[:70]))
        sys_ips = set(system_ips(host, socket.AF_INET))
        cur_hosts = set(hosts_ips(host))
        cands = resolve_ips(host, socket.AF_INET)
        if not cands:
            print("    解析失败，跳过")
            continue

        quick = {}
        with ThreadPoolExecutor(max_workers=8) as ex:
            for ip, ms in zip(cands, ex.map(quick_tcp, cands)):
                quick[ip] = ms
        alive = [ip for ip in cands if quick.get(ip) is not None]
        if not alive:
            print("    所有候选都连不上，跳过")
            continue

        rows = []

        def test(ip):
            return ip, download_once(ip, host, path, 512 * 1024)

        with ThreadPoolExecutor(max_workers=6) as ex:
            for ip, kbps in ex.map(test, alive):
                rows.append((ip, quick.get(ip), kbps))
        rows.sort(key=lambda r: (-(r[2] or 0), r[1] or 999999))
        width = ip_col_width([r[0] for r in rows])
        for ip, ms, kbps in rows:
            marks = []
            if ip in sys_ips:
                marks.append("系统 DNS")
            if ip in cur_hosts:
                marks.append("hosts")
            print("    %-*s %4sms  %7s KB/s%s"
                  % (width, ip_label(ip), ms if ms is not None else "-",
                     kbps if kbps else "失败",
                     ("  ← " + " / ".join(marks)) if marks else ""))

        current = cur_hosts or sys_ips
        current_rows = [r for r in rows if r[0] in current and r[2]]
        best = max((r[2] for r in rows if r[2]), default=0)
        current_best = max((r[2] for r in current_rows), default=0)
        if best and current_best and best > current_best * 1.2:
            print("    → 发现比当前快 %.0f%% 的 IP；可手动写 hosts 试，工具不自动写。"
                  % ((best / current_best - 1) * 100))
        elif current_best:
            print("    → 当前 DNS/hosts 已经是最快或差距不到 20%，不建议改。")
        else:
            print("    → 没有可用的当前 IP 对照，仅列出候选。")
        print()

    print("  说明: 这是 512KB 抽样，不代表 29.8GB 补包/28GB 正文全程；")
    print("        当前补包分片走 cloud.nikke，hosts 优选有效；正文 sg-gamenative 仍只作诊断。")


def main():
    global IP_MODE, V6_SEEDS
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

    IP_MODE = load_ip_mode()
    reload_v6_seeds()

    # 提权后的子进程分支
    if "--apply" in sys.argv:
        with open(sys.argv[sys.argv.index("--apply") + 1], "r", encoding="utf-8-sig") as f:
            p = json.load(f)
        apply_hosts(parse_mapping(p["file"]))
        return
    if "--restore" in sys.argv:
        do_restore(sys.argv[sys.argv.index("--restore") + 1])
        return

    print("=" * 64)
    print(" NIKKE 国际服 hosts 辅助工具")
    print(" 测延迟 / 验证书 / 测下载速度 → 生成并写入 hosts")
    print(" IP 版本: %s" % IP_MODE_SHORT.get(IP_MODE, IP_MODE))
    print("=" * 64)
    if getattr(sys, "frozen", False):
        print(" 运行方式: 打包 exe（内置运行环境，无需安装 Python）")
    else:
        bundled = os.path.dirname(sys.executable)
        tag = "自带" if os.path.basename(bundled).lower() == "python" else "系统"
        print(" 解释器: %s (%s Python %s)" % (sys.executable, tag, sys.version.split()[0]))

    while True:
        print("""
  1) 完整检测（延迟 + 证书 + 下载速度）   推荐，约 1 分钟
  2) 快速检测（只测延迟 + 证书）          约 30 秒
  3) 只测几个域名（自选，速度检测用）
  4) 写入上次生成的推荐配置（会弹 UAC）
  5) 查看当前 hosts 里的 NIKKE 记录
  6) 从备份恢复 hosts
  7) 按默认地址检测（hosts 现有 + 内置默认，不依赖日志）
  9) IP 版本 / IPv6 设置（当前：%s）
 10) 资源包 CDN 诊断（只读，看看 hosts 有没有优化空间）
  0) 退出
""" % IP_MODE_SHORT.get(IP_MODE, IP_MODE))
        choice = ask("请选择: ").strip()
        if choice == "0":
            print("再见")
            break
        try:
            handle_choice(choice)
        except SystemExit:
            print("已退出。")
            break
        print()
        ans = ask("按 8 返回菜单，直接回车退出: ").strip()
        if ans != "8":
            break


if __name__ == "__main__":
    try:
        main()
    except SystemExit:
        pass
    except KeyboardInterrupt:
        print("\n已中断")
    except Exception as e:
        print("\n出错了: %s: %s" % (type(e).__name__, e))
    finally:
        try:
            input("\n按回车关闭... ")
        except Exception:
            pass
