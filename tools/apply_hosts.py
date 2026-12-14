# -*- coding: utf-8 -*-
"""按选定的 IP 更新系统 hosts 中的 NIKKE 记录。
- 自动请求管理员权限（UAC）
- 先备份到 hosts.bak-<时间戳>
- 支持 IPv4 / IPv6：同一域名可同时写 A 和 AAAA 两行
- 只替换/保留映射里的地址，删除同一域名下不再需要的其它地址
  （包括另一地址族的旧行，防止旧 AAAA 抢在 IPv4 前面生效）
- 保留行尾注释（如 #UHE_），缺失的记录追加到末尾
- 刷新 DNS 缓存
"""
import ctypes
import ipaddress
import os
import re
import shutil
import socket
import subprocess
import sys
import time

HOSTS = os.environ.get("NIKKE_TOOL_HOSTS") or r"C:\Windows\System32\drivers\etc\hosts"
BASE = os.path.dirname(os.path.abspath(__file__))
LOG = os.path.join(BASE, "apply-hosts.log")
HOSTS_BOM = b"\xef\xbb\xbf"

# 域名 -> 新 IP（均为实测证书匹配 + 延迟最低的选项）
# 双栈示例：("nikke-jp.com", "240e:xxxx::1")
# 注意：这里默认只列 IPv4。本脚本会按映射清理同一域名的其它地址，
# 包括旧的 IPv6 行（和主程序一致）。要保留 IPv6，就把 IPv6 也加进 MAPPING。
MAPPING = [
    ("nikke-jp.com",            "43.174.12.42"),
    ("nikke-kr.com",            "43.174.12.42"),
    ("nikke-en.com",            "43.174.12.42"),
    ("cloud.nikke-kr.com",      "108.156.144.16"),
    ("cos-dev.nikke-kr.com",    "43.174.196.205"),
    ("jp-lobby.nikke-kr.com",   "43.174.250.69"),
    ("jp-match.nikke-kr.com",   "43.174.250.69"),
    ("kr-lobby.nikke-kr.com",   "43.174.250.69"),
    ("kr-match.nikke-kr.com",   "43.174.250.69"),
    ("global-lobby.nikke-kr.com", "43.174.250.69"),
    ("global-match.nikke-kr.com", "43.174.250.69"),
    ("sea-lobby.nikke-kr.com",  "43.174.250.69"),
    ("sea-match.nikke-kr.com",  "43.174.250.69"),
    ("hmt-lobby.nikke-kr.com",  "43.174.250.69"),
    ("hmt-match.nikke-kr.com",  "43.174.250.69"),
    ("us-lobby.nikke-kr.com",   "43.174.196.205"),
    ("us-match.nikke-kr.com",   "43.174.196.205"),
]

logs = []


def log(msg):
    logs.append(msg)
    print(msg)


def ip_obj(value):
    """把 hosts 里的地址字面量解析成 ipaddress 对象；非法返回 None。"""
    try:
        addr = ipaddress.ip_address(
            str(value).strip().strip("[]").split("%", 1)[0])
    except ValueError:
        return None
    if addr.version == 6 and addr.ipv4_mapped:
        return addr.ipv4_mapped
    return addr


def ip_is_usable(value):
    addr = ip_obj(value)
    return bool(addr and addr.is_global)


def norm_domain(value):
    return (value or "").strip().lower().rstrip(".")


def read_hosts_file(path):
    """按原始字节读 hosts，保留 BOM 和非 UTF-8 注释字节。"""
    with open(path, "rb") as f:
        raw = f.read()
    bom = raw.startswith(HOSTS_BOM)
    if bom:
        raw = raw[len(HOSTS_BOM):]
    return raw.decode("utf-8", "surrogateescape"), bom


def write_hosts_file(path, lines, bom=False):
    """先写临时文件再替换，避免写到一半把 hosts 截断。"""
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


def parse_hosts_line(line):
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
    addr = ip_obj(raw_token)
    if addr is None:
        return None
    hosts = m.group(4).split()
    if not hosts:
        return None
    return {
        "indent": m.group(1),
        "ip": str(addr),
        "sep": m.group(3),
        "hosts": hosts,
        "comment": ("#" + comment) if hash_mark else "",
        "bracketed": bracketed,
    }


def is_admin():
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def elevate():
    """以管理员身份重新运行自己，等待结束后返回。"""
    if getattr(sys, "frozen", False):
        exe, args = sys.executable, []
    else:
        exe = sys.executable
        args = [os.path.abspath(__file__)]
    r = ctypes.windll.shell32.ShellExecuteW(None, "runas", exe, subprocess.list2cmdline(args), None, 1)
    if r == 1223:  # 用户在 UAC 点了取消
        return False
    return r > 32


def main():
    log("admin: %s" % is_admin())
    if not os.path.exists(HOSTS):
        log("hosts 不存在")
        return

    desired = {}
    for domain, ip in MAPPING:
        domain = norm_domain(domain)
        addr = ip_obj(ip)
        if addr is None or not ip_is_usable(addr):
            log("跳过非法/非全局地址: %s %s" % (domain, ip))
            continue
        desired.setdefault(domain, [])
        if str(addr) not in desired[domain]:
            desired[domain].append(str(addr))

    text, bom = read_hosts_file(HOSTS)

    bak = HOSTS + ".bak-" + time.strftime("%Y%m%d-%H%M%S")
    bak += "-%06d" % (time.time_ns() // 1000 % 1000000)
    shutil.copy2(HOSTS, bak)
    log("备份: %s" % bak)

    out_lines = []
    satisfied = set()
    changed, added, dropped, normalized = [], [], [], []

    for line in text.splitlines():
        rec = parse_hosts_line(line)
        if not rec or not any(norm_domain(h) in desired for h in rec["hosts"]):
            out_lines.append(line)
            continue

        # 单域名行：原地换 IP，保留缩进/分隔符/注释
        if len(rec["hosts"]) == 1:
            domain = norm_domain(rec["hosts"][0])
            old = rec["ip"]
            if old in desired[domain] and (domain, old) not in satisfied:
                satisfied.add((domain, old))
                if rec["bracketed"]:
                    normalized.append((domain, old))
                    out_lines.append("%s%s%s%s%s" % (
                        rec["indent"], old, rec["sep"], rec["hosts"][0],
                        (" " + rec["comment"]) if rec["comment"] else ""))
                else:
                    out_lines.append(line)
                continue
            new_ip = next((x for x in desired[domain]
                           if (domain, x) not in satisfied), None)
            if new_ip is None:
                dropped.append((domain, old))
                continue
            satisfied.add((domain, new_ip))
            if new_ip != old:
                changed.append((domain, old, new_ip))
            out_lines.append("%s%s%s%s%s" % (
                rec["indent"], new_ip, rec["sep"], rec["hosts"][0],
                (" " + rec["comment"]) if rec["comment"] else ""))
            continue

        # 多域名行：只摘掉需要改写的域名
        keep = []
        for host in rec["hosts"]:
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
                normalized.append((keep[0], rec["ip"]))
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
        log("没有需要改的条目")
        return

    write_hosts_file(HOSTS, out_lines, bom)
    log("写入成功：替换 %d 条，删除 %d 条，新增 %d 条，规范 %d 条"
        % (len(changed), len(dropped), len(added), len(normalized)))
    width = max([16] + [len(x) for _, o, n in changed for x in (o, n)]
                + [len(o) for _, o in dropped] + [len(n) for _, n in added])
    for d, o, n in changed:
        log("  改 %-26s %-*s -> %s" % (d, width, o, n))
    for d, o in dropped:
        log("  删 %-26s %-*s" % (d, width, o))
    for d, n in added:
        log("  加 %-26s %-*s" % (d, width, n))
    for d, ip in normalized:
        log("  规范 %-25s %s（去掉方括号）" % (d, ip))

    subprocess.run(["ipconfig", "/flushdns"], capture_output=True)
    log("已刷新 DNS 缓存")

    log("--- 复核（走 hosts 解析）---")
    for domain, ips in desired.items():
        try:
            got = {str(ip_obj(ai[4][0])) for ai in
                   socket.getaddrinfo(domain, 443, socket.AF_UNSPEC)
                   if ip_obj(ai[4][0]) is not None}
            missing = [ip for ip in ips if ip not in got]
            log("  %-26s -> %s  %s" % (
                domain, ", ".join(sorted(got)) or "-",
                "OK" if not missing else "缺少 " + ", ".join(missing)))
        except Exception as e:
            log("  %-26s 解析失败 %s" % (domain, e))


if __name__ == "__main__":
    if not is_admin():
        log("权限不足，尝试以管理员身份重新启动（会弹 UAC）...")
        if not elevate():
            log("提权被拒绝，未做任何修改")
            sys.exit(1)
        sys.exit(0)
    main()
    with open(LOG, "a", encoding="utf-8") as f:
        f.write("\n".join(logs) + "\n")
