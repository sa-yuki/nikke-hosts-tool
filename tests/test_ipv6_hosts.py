# -*- coding: utf-8 -*-
"""IPv6 / hosts 写入逻辑的单元测试。

不联网、不改系统 hosts：所有 hosts 文件都落在临时目录里。
运行：

    python -m unittest discover -s tests -v
"""
import contextlib
import importlib.util
import io
import ipaddress
import json
import os
import shutil
import socket
import struct
import sys
import time
import unittest
import uuid
import zlib
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TOOL_PATH = os.path.join(ROOT, "ping-tool", "nikke_ping_tool.py")

spec = importlib.util.spec_from_file_location("nikke_ping_tool", TOOL_PATH)
tool = importlib.util.module_from_spec(spec)
spec.loader.exec_module(tool)

# catalog_pak_names() 内部会 import nkdb；测试也直接用它构造 NKDB 样本
sys.path.insert(0, os.path.join(ROOT, "ping-tool"))
import nkdb  # noqa: E402

V4 = "43.174.12.42"
V4B = "43.174.12.99"
V6 = "240e:353:3002:c600::1"
V6B = "2600:9000:20ef:fc00:b:7be6:e1c0:93a1"
DOMAIN = "test.nikke-kr.com"


class BaseTest(unittest.TestCase):
    def setUp(self):
        # 不用 tempfile.mkdtemp：Windows 上 0o700 的目录在受限令牌下可能不可写
        self.tmp = os.path.join(ROOT, ".test-tmp-" + uuid.uuid4().hex)
        os.makedirs(self.tmp)
        self.hosts = os.path.join(self.tmp, "hosts")
        self.saved = (tool.HOSTS, tool.HOSTS_BAK_DIR, tool.BASE,
                      tool.IPV6_SEEDS_FILE, tool.RECOMMENDED, tool.IP_MODE,
                      dict(tool.SEEDS), dict(tool.V6_SEEDS))
        tool.HOSTS = self.hosts
        tool.HOSTS_BAK_DIR = os.path.join(self.tmp, "backup")
        tool.BASE = self.tmp
        tool.IPV6_SEEDS_FILE = os.path.join(self.tmp, "ipv6-seeds.txt")
        tool.RECOMMENDED = os.path.join(self.tmp, "hosts-recommended.txt")
        tool.IP_MODE = "auto"
        tool.SEEDS = {}
        tool.V6_SEEDS = {}
        tool._QUICK_CACHE.clear()
        tool._LAT_CACHE.clear()
        tool._CERT_CACHE.clear()

        # 测试里不打程序输出，只留 unittest 的结果
        self._stdout = io.StringIO()
        self._redirect = contextlib.redirect_stdout(self._stdout)
        self._redirect.__enter__()
        self.addCleanup(self._redirect.__exit__, None, None, None)

        # apply_hosts 会刷 DNS、回读解析；测试里都模拟掉
        for target, kwargs in (
            (tool.subprocess, {"run": mock.MagicMock()}),
            (tool.socket, {"getaddrinfo": mock.MagicMock(return_value=[])}),
        ):
            p = mock.patch.multiple(target, **kwargs)
            p.start()
            self.addCleanup(p.stop)

    def tearDown(self):
        (tool.HOSTS, tool.HOSTS_BAK_DIR, tool.BASE,
         tool.IPV6_SEEDS_FILE, tool.RECOMMENDED, tool.IP_MODE,
         tool.SEEDS, tool.V6_SEEDS) = self.saved
        shutil.rmtree(self.tmp, ignore_errors=True)

    def write_hosts(self, text):
        with open(self.hosts, "w", encoding="utf-8", newline="") as f:
            f.write(text)

    def read_hosts(self):
        with open(self.hosts, "r", encoding="utf-8", errors="surrogateescape") as f:
            return f.read()

    def read_hosts_bytes(self):
        with open(self.hosts, "rb") as f:
            return f.read()


class IpHelpersTest(unittest.TestCase):
    def test_norm_and_version(self):
        self.assertEqual(tool.norm_ip("240E:353:3002:C600:0:0:0:1"), V6)
        self.assertEqual(tool.norm_ip("[::ffff:43.174.12.42]"), V4)
        self.assertEqual(tool.ip_version(V6), 6)
        self.assertEqual(tool.ip_version(V4), 4)
        self.assertEqual(tool.ip_version("not-an-ip"), 0)

    def test_usable_only_global(self):
        self.assertTrue(tool.ip_is_usable(V4))
        self.assertTrue(tool.ip_is_usable(V6))
        for bad in ("127.0.0.1", "192.0.2.1", "::1", "fe80::1",
                    "fc00::1", "2001:db8::1", "100.64.0.1"):
            self.assertFalse(tool.ip_is_usable(bad), bad)

    def test_parse_seed_line(self):
        self.assertEqual(tool.parse_seed_line(V6 + " " + DOMAIN),
                         (DOMAIN, V6))
        self.assertEqual(tool.parse_seed_line(DOMAIN + " = " + V6),
                         (DOMAIN, V6))
        self.assertEqual(tool.parse_seed_line("[" + V6 + "] " + DOMAIN),
                         (DOMAIN, V6))
        self.assertIsNone(tool.parse_seed_line("# 注释"))
        self.assertIsNone(tool.parse_seed_line(V4 + " " + DOMAIN))


class DnsTest(unittest.TestCase):
    @staticmethod
    def qname(name):
        return b"".join(bytes([len(x)]) + x.encode("ascii")
                        for x in name.split(".")) + b"\x00"

    def response(self, qid, domain, qtype, answers):
        header = struct.pack("!HHHHHH", qid, 0x8180, 1, len(answers), 0, 0)
        question = self.qname(domain) + struct.pack("!HH", qtype, 1)
        body = b""
        for rtype, rdata in answers:
            body += b"\xc0\x0c" + struct.pack("!HHIH", rtype, 1, 60, len(rdata)) + rdata
        return header + question + body

    def test_parse_aaaa_with_compression(self):
        domain = "test.nikke-kr.com"
        data = self.response(0x1234, domain, 28,
                             [(28, ipaddress.IPv6Address(V6).packed)])
        self.assertEqual(tool.parse_dns_response(data, 0x1234, 28), [V6])

    def test_parse_a_and_nxdomain(self):
        domain = "test.nikke-kr.com"
        data = self.response(7, domain, 1, [(1, ipaddress.IPv4Address("1.2.3.4").packed)])
        self.assertEqual(tool.parse_dns_response(data, 7, 1), ["1.2.3.4"])

        header = struct.pack("!HHHHHH", 9, 0x8183, 1, 0, 0, 0)  # NXDOMAIN
        question = self.qname(domain) + struct.pack("!HH", 28, 1)
        self.assertEqual(tool.parse_dns_response(header + question, 9, 28), [])

    def test_parse_rejects_bad_id_and_truncation(self):
        domain = "test.nikke-kr.com"
        data = self.response(11, domain, 28,
                             [(28, ipaddress.IPv6Address(V6).packed)])
        self.assertIsNone(tool.parse_dns_response(data, 12, 28))
        header = struct.pack("!HHHHHH", 13, 0x8380, 1, 1, 0, 0)  # TC
        question = self.qname(domain) + struct.pack("!HH", 28, 1)
        self.assertIsNone(tool.parse_dns_response(header + question, 13, 28))

    def test_builtin_servers_are_global_ipv6(self):
        self.assertTrue(tool.IPV6_DNS_SERVERS)
        for server in tool.IPV6_DNS_SERVERS:
            self.assertEqual(tool.ip_version(server), 6, server)
            self.assertTrue(tool.ip_is_usable(server), server)

    def test_dns_lookup_tries_next_server_and_caches(self):
        with mock.patch.multiple(
                tool,
                IPV6_DNS_SERVERS=("2400:3200::1", "2400:3200:baba::1"),
                _DNS_CACHE={}, _DNS_DEAD=set(), _DNS_WORKING=None), \
                mock.patch.object(tool, "ipv6_egress_ok", return_value=True), \
                mock.patch.object(tool, "dns_query",
                                  side_effect=[None, [V4]]) as query:
            self.assertEqual(tool.dns_lookup(DOMAIN, 1), [V4])
            self.assertEqual(query.call_count, 2)
            self.assertEqual(tool.dns_lookup(DOMAIN, 1), [V4])
            self.assertEqual(query.call_count, 2)
            self.assertEqual(tool._DNS_DEAD, {"2400:3200::1"})
            self.assertEqual(tool._DNS_WORKING, "2400:3200:baba::1")

    def test_system_ips_does_not_query_builtin_dns(self):
        infos = [
            (tool.socket.AF_INET, 0, 0, "", (V4, 443)),
            (tool.socket.AF_INET6, 0, 0, "", (V6, 443, 0, 0)),
        ]
        with mock.patch.object(tool.socket, "getaddrinfo", return_value=infos), \
                mock.patch.object(tool, "dns_lookup_all",
                                  side_effect=AssertionError("不应查内置 DNS")):
            self.assertEqual(tool.system_ips(DOMAIN), [V4, V6])

    def test_doh_query_parses_dns_message(self):
        class FakeResponse:
            def __init__(self, body):
                self.body = body

            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

            def read(self):
                return self.body

        def fake_urlopen(req, timeout=None):
            qid = struct.unpack("!H", req.data[:2])[0]
            body = self.response(qid, DOMAIN, 1, [(1, socket.inet_aton(V4))])
            return FakeResponse(body)

        with mock.patch.object(tool.urllib.request, "urlopen", side_effect=fake_urlopen):
            self.assertEqual(tool.doh_query("https://doh.test/", DOMAIN, 1), [V4])

    def test_resolve_ips_uses_dns_fallback_per_family(self):
        def fake_lookup(domain, qtype):
            return [V4] if qtype == 1 else [V6]

        with mock.patch.object(tool.socket, "getaddrinfo", side_effect=OSError), \
                mock.patch.object(tool, "dns_lookup_all", side_effect=fake_lookup):
            self.assertEqual(tool.resolve_ips(DOMAIN, tool.socket.AF_INET), [V4])
            self.assertEqual(tool.resolve_ips(DOMAIN, tool.socket.AF_INET6), [V6])
            self.assertEqual(tool.resolve_ips(DOMAIN), [V4, V6])


    def test_dns_lookup_all_merges_servers(self):
        with mock.patch.multiple(
                tool,
                IPV4_DNS_SERVERS=("1.1.1.1", "8.8.8.8"),
                IPV6_DNS_SERVERS=(),
                DOH_SERVERS=(),
                _DNS_ALL_CACHE={}, _DNS_DEAD=set(),
                _DOH_CACHE={}, _DOH_DEAD=set()), \
                mock.patch.object(tool, "ipv6_egress_ok", return_value=False), \
                mock.patch.object(tool, "dns_query",
                                  side_effect=lambda server, domain, qtype: [V4]) as query:
            self.assertEqual(tool.dns_lookup_all(DOMAIN, 1), [V4])
            self.assertEqual(query.call_count, 2)
            self.assertEqual(tool.dns_lookup_all(DOMAIN, 1), [V4])
            self.assertEqual(query.call_count, 2)  # 命中进程缓存


class _FakeRangeSocket:
    def __init__(self, response):
        self.response = response
        self.sent = False

    def settimeout(self, value):
        pass

    def recv(self, size):
        if self.sent:
            return b""
        self.sent = True
        return self.response


class SpeedRankTest(unittest.TestCase):
    def test_range_parser_accepts_exact_206(self):
        body = b"x" * 1024
        response = (b"HTTP/1.1 206 Partial Content\r\n"
                    b"Content-Range: bytes 0-1023/4096\r\n"
                    b"Content-Length: 1024\r\n\r\n" + body)
        received, elapsed = tool._read_http_range(_FakeRangeSocket(response), 0, 1024)
        self.assertEqual(received, 1024)
        self.assertGreater(elapsed, 0)

    def test_range_parser_rejects_200_that_ignores_range(self):
        response = (b"HTTP/1.1 200 OK\r\nContent-Length: 1024\r\n\r\n"
                    + b"x" * 1024)
        received, _ = tool._read_http_range(_FakeRangeSocket(response), 0, 1024)
        self.assertEqual(received, 0)

    def test_range_parser_rejects_wrong_content_range(self):
        response = (b"HTTP/1.1 206 Partial Content\r\n"
                    b"Content-Range: bytes 0-1023/4096\r\n"
                    b"Content-Length: 1024\r\n\r\n" + b"x" * 1024)
        received, _ = tool._read_http_range(_FakeRangeSocket(response), 1024, 1024)
        self.assertEqual(received, 0)

    def test_range_parser_rejects_partial_body(self):
        response = (b"HTTP/1.1 206 Partial Content\r\n"
                    b"Content-Range: bytes 0-1023/4096\r\n"
                    b"Content-Length: 1024\r\n\r\n" + b"x" * 128)
        received, _ = tool._read_http_range(_FakeRangeSocket(response), 0, 1024)
        self.assertEqual(received, 0)

    def test_download_multi_does_not_count_partial_threads(self):
        with mock.patch.object(tool, "_download_range",
                               side_effect=[(1024, 0.5), (128, 0.5),
                                            (1024, 0.5), (1024, 0.5)]),\
                mock.patch.object(tool.time, "perf_counter",
                                  side_effect=[0.0, 1.0]):
            kbps, ok = tool.download_multi(V4, DOMAIN, "/x", threads=4,
                                           bytes_each=1024)
        self.assertEqual(ok, 3)
        self.assertEqual(kbps, 3)

    def test_rank_prefers_multi_thread(self):
        rows = [
            {"ip": V4, "ms": 10, "kbps": 5000, "multi_kbps": None},
            {"ip": V4B, "ms": 20, "kbps": 1000, "multi_kbps": 3000},
        ]
        self.assertEqual([r["ip"] for r in tool.rank_good_rows(rows)],
                         [V4B, V4])

    def test_download_multi_aggregates(self):
        with mock.patch.object(tool, "_download_range",
                                  return_value=(1024, 0.5)), \
                mock.patch.object(tool.time, "perf_counter",
                                  side_effect=[0.0, 1.0]):
            kbps, ok = tool.download_multi(V4, DOMAIN, "/x", threads=4,
                                           bytes_each=1024)
        self.assertEqual(ok, 4)
        self.assertEqual(kbps, 4)


class CloudFrontDiscoveryTest(unittest.TestCase):
    def test_discovers_and_sorts_verified_addresses(self):
        lat = {V6: 120, V6B: 25}
        with mock.patch.multiple(tool, _CLOUDFRONT_DISCOVERY={}), \
                mock.patch.object(tool, "ipv6_egress_ok", return_value=True), \
                mock.patch.object(tool, "resolve_ips", return_value=[V6, V6B]), \
                mock.patch.object(tool, "quick_tcp",
                                  side_effect=lambda ip, *a, **k: lat[ip]), \
                mock.patch.object(tool, "strict_tls_check",
                                  return_value=("OK", "")):
            self.assertEqual(tool.discover_cloudfront_v6(DOMAIN, limit=2),
                             [V6B, V6])

    def test_rejects_bad_cert_and_no_egress(self):
        with mock.patch.multiple(tool, _CLOUDFRONT_DISCOVERY={}), \
                mock.patch.object(tool, "ipv6_egress_ok", return_value=True), \
                mock.patch.object(tool, "resolve_ips", return_value=[V6]), \
                mock.patch.object(tool, "quick_tcp", return_value=10), \
                mock.patch.object(tool, "strict_tls_check",
                                  return_value=("过期", "")):
            self.assertEqual(tool.discover_cloudfront_v6(DOMAIN), [])

        with mock.patch.multiple(tool, _CLOUDFRONT_DISCOVERY={}), \
                mock.patch.object(tool, "ipv6_egress_ok", return_value=False):
            self.assertEqual(tool.discover_cloudfront_v6(DOMAIN), [])

    def test_caches_result(self):
        with mock.patch.multiple(tool, _CLOUDFRONT_DISCOVERY={}), \
                mock.patch.object(tool, "ipv6_egress_ok", return_value=True), \
                mock.patch.object(tool, "resolve_ips",
                                  return_value=[V6]) as resolver, \
                mock.patch.object(tool, "quick_tcp", return_value=10), \
                mock.patch.object(tool, "strict_tls_check",
                                  return_value=("OK", "")):
            self.assertEqual(tool.discover_cloudfront_v6(DOMAIN), [V6])
            self.assertEqual(tool.discover_cloudfront_v6(DOMAIN), [V6])
            self.assertEqual(resolver.call_count,
                             len(tool.CLOUDFRONT_V6_DONORS))


class CloudFrontV4DiscoveryTest(unittest.TestCase):
    def test_discovers_and_sorts(self):
        lat = {V4: 80, V4B: 20}
        with mock.patch.multiple(tool, _CLOUDFRONT_V4_DISCOVERY={}), \
                mock.patch.object(tool, "resolve_ips", return_value=[V4, V4B]), \
                mock.patch.object(tool, "quick_tcp",
                                  side_effect=lambda ip, *a, **k: lat[ip]), \
                mock.patch.object(tool, "strict_tls_check",
                                  return_value=("OK", "")):
            self.assertEqual(tool.discover_cloudfront_v4(DOMAIN, limit=2),
                             [V4B, V4])

    def test_rejects_bad_cert(self):
        with mock.patch.multiple(tool, _CLOUDFRONT_V4_DISCOVERY={}), \
                mock.patch.object(tool, "resolve_ips", return_value=[V4]), \
                mock.patch.object(tool, "quick_tcp", return_value=10), \
                mock.patch.object(tool, "strict_tls_check",
                                  return_value=("过期", "")):
            self.assertEqual(tool.discover_cloudfront_v4(DOMAIN), [])


class EdgeOneDiscoveryTest(unittest.TestCase):
    def test_pool_queries_public_dns(self):
        with mock.patch.object(tool, "ipv6_egress_ok", return_value=True), \
                mock.patch.object(tool, "_EDGEONE_POOL", (0.0, [])), \
                mock.patch.object(tool, "dns_query",
                                  side_effect=lambda server, donor, qtype: [V6]) as q:
            self.assertEqual(tool.edgeone_v6_pool(), [V6])
            self.assertEqual(q.call_count, len(tool.EDGEONE_V6_DONORS))

    def test_match_uses_target_certificate(self):
        lat = {V6: 120, V6B: 25}
        with mock.patch.multiple(tool, _EDGEONE_DISCOVERY={}), \
                mock.patch.object(tool, "ipv6_egress_ok", return_value=True), \
                mock.patch.object(tool, "edgeone_v6_pool", return_value=[V6, V6B]), \
                mock.patch.object(tool, "quick_tcp",
                                  side_effect=lambda ip, *a, **k: lat[ip]), \
                mock.patch.object(tool, "strict_tls_check",
                                  return_value=("OK", "")):
            self.assertEqual(tool.discover_edgeone_v6(DOMAIN, limit=2),
                             [V6B, V6])

    def test_no_egress_returns_empty(self):
        with mock.patch.object(tool, "ipv6_egress_ok", return_value=False):
            self.assertEqual(tool.discover_edgeone_v6(DOMAIN), [])


def _build_nkdb(segments_plain, key=b"0123456789abcdef"):
    """构造最小 NKDB 容器（每段 zlib 压缩后 AES-128-OFB 加密），供测试用。"""
    rk = nkdb._key_expansion(key)
    header = b"NKDB" + struct.pack(">I", 1) + key + struct.pack(">II", 65536, len(segments_plain))
    data_start = 32 + (len(segments_plain) + 1) * 4
    ciphertext = bytearray()
    offsets = [data_start]
    cur = data_start
    for idx, plain in enumerate(segments_plain):
        iv = struct.pack("<ii", idx, cur) + b"\x00" * 8
        enc = nkdb._ofb_crypt(zlib.compress(plain), key, iv, rk)
        ciphertext += enc
        cur += len(enc)
        offsets.append(cur)
    out = bytearray(header)
    for off in offsets:
        out += int(off).to_bytes(4, "big")
    out += ciphertext
    return bytes(out)


class ManifestDiscoveryTest(BaseTest):
    def test_nkdb_catalog_extracts_names_and_falls_back(self):
        name = "ab" * 16 + ".pak"
        other = "cd" * 16 + ".pak"
        seg = b"garbage " + name.encode() + b" xyz " + other.encode() + b" tail"
        raw = _build_nkdb([seg])
        location = os.path.join(self.tmp, "catalog.ndb")
        with open(location, "wb") as f:
            f.write(raw)
        base = "/prdenv/160-abc/StandaloneWindows64/pck/core/160.2.b3"
        catalog = base + "/catalog.ndb"
        with mock.patch.object(tool, "_catalog_ndb_paths", return_value=[location]), \
                mock.patch.object(tool, "download_latest_catalog", return_value=False), \
                mock.patch.object(tool, "find_current_chunk_path", return_value=None), \
                mock.patch.object(tool, "local_chunk_hashes", return_value=[]), \
                mock.patch.object(tool, "fetch_official_sample", return_value=(catalog, False)), \
                mock.patch.object(tool, "verify_online_chunk", return_value=True) as verify:
            self.assertEqual(tool.catalog_pak_names(), [name, other])
            self.assertEqual(next(tool.cloud_speed_candidates()),
                             (base + "/chunk/" + name, "ndb"))
            verify.return_value = False
            self.assertEqual(next(tool.cloud_speed_candidates()), (catalog, "catalog"))
        with mock.patch.object(tool, "_catalog_ndb_paths", return_value=[]), \
                mock.patch.object(tool, "download_latest_catalog", return_value=False):
            self.assertEqual(tool.catalog_pak_names(), [])

    def test_auto_fetch_latest_catalog_when_local_missing(self):
        name = "ef" * 16 + ".pak"
        seg = b"head " + name.encode() + b" tail"
        raw = _build_nkdb([seg])
        location = os.path.join(self.tmp, "catalog.ndb")

        def download(dest, timeout=60, *, catalog_path=None):
            with open(dest, "wb") as f:
                f.write(raw)
            return True

        with mock.patch.object(tool, "_catalog_ndb_paths", return_value=[]), \
                mock.patch.object(tool, "download_latest_catalog", side_effect=download) as dl:
            self.assertEqual(tool.catalog_pak_names(), [name])
            dl.assert_called_once_with(location, catalog_path=None)

    def test_sample_reuses_verified_catalog_for_download(self):
        root = "/prdenv/160-abc/StandaloneWindows64/pck"
        path = root + "/core/160.2.b3/catalog.ndb"
        response = io.BytesIO(_build_nkdb([b"head " + b"ab" * 16 + b".pak tail"]))
        response.geturl = lambda: tool.CLOUD_ORIGIN + path
        with mock.patch.dict(os.environ, NIKKE_TOOL_MANIFEST_ID="700"), \
                mock.patch.object(tool, "find_current_chunk_path", return_value=None), \
                mock.patch.object(tool, "local_chunk_hashes", return_value=[]), \
                mock.patch.object(tool, "_catalog_ndb_paths", return_value=[]), \
                mock.patch.object(tool, "scan_logs_for_all", return_value=[root + "/latest-700.txt"]), \
                mock.patch.object(tool, "fetch_official_game_version", return_value="160.2.1") as release, \
                mock.patch.object(tool, "fetch_core_version", return_value="160.2.b3") as core, \
                mock.patch.object(tool, "catalog_header", return_value=(bytes(4096), 27623175)), \
                mock.patch.object(tool.urllib.request, "urlopen", return_value=response) as opener, \
                mock.patch.object(tool, "verify_online_chunk", return_value=False):
            self.assertEqual(next(tool.cloud_speed_candidates()), (path, "catalog"))
        release.assert_called_once()
        core.assert_called_once_with(tool.CLOUD_ORIGIN + root + "/latest-700.txt", 3)
        opener.assert_called_once_with(mock.ANY, timeout=60)
        self.assertEqual(opener.call_args.args[0].full_url, tool.CLOUD_ORIGIN + path)

    def test_invalid_newest_falls_back_and_caches_verified_serial(self):
        config = {"ResourceBaseURL": "https://cloud.nikke-kr.com/prdenv/160-abc/{Platform}"}
        versions = {662: "160.2.b5", 661: "160.2.b4", 659: "160.2.b1"}

        def lookup(url, timeout):
            return versions.get(int(url.split("latest-")[1].split(".")[0]))

        with mock.patch.dict(os.environ), \
                mock.patch.object(tool, "scan_logs_for_all", return_value=[]), \
                mock.patch.object(tool, "fetch_official_game_version", return_value=None), \
                mock.patch.object(tool.urllib.request, "urlopen", return_value=io.BytesIO(json.dumps(config).encode())), \
                mock.patch.object(tool, "fetch_core_version", side_effect=lookup), \
                mock.patch.object(tool, "catalog_header", side_effect=[None, (bytes(4096), 27623175)]):
            os.environ.pop("NIKKE_TOOL_MANIFEST_ID", None)
            path, known = tool.fetch_official_sample()
            self.assertIn("/160.2.b4/", path)
            self.assertFalse(known)
            self.assertEqual(tool.manifest_ids("/root"), [664, 663, 662, 661, 659])

    def test_large_catalog_index(self):
        count = 1100
        size = 36 + 4 * count
        total = 30000000
        header = struct.pack(">4sI16sII", b"NKDB", 1, bytes(16), 65536, count)
        header += struct.pack(">%dI" % (count + 1), *range(size, size + count), total)
        url = "https://cloud.nikke-kr.com/test/catalog.ndb"

        def respond(request, timeout):
            end = int(request.get_header("Range").split("-")[1])
            response = io.BytesIO(header[:end + 1])
            response.status = 206
            response.geturl = lambda: url
            response.headers = {"Content-Range": "bytes 0-%d/%d" % (end, total)}
            return response

        with mock.patch.object(tool.urllib.request, "urlopen", side_effect=respond):
            self.assertEqual(tool.catalog_header(url, 3), (header, total))

    def test_local_range_without_log_uses_verified_directory(self):
        base = "/prdenv/160-abc/StandaloneWindows64/pck/core/160.2.b3"
        digest = "ab" * 16
        with mock.patch.object(tool, "find_current_chunk_path", return_value=None), \
                mock.patch.object(tool, "local_chunk_hashes", return_value=[digest]), \
                mock.patch.object(tool, "fetch_official_sample", return_value=(base + "/catalog.ndb", False)), \
                mock.patch.object(tool, "verify_online_chunk", return_value=True) as validate:
            path = base + "/chunk/" + digest + ".pak"
            self.assertEqual(next(tool.cloud_speed_candidates()), (path, "ranges"))
            validate.assert_called_once_with(path)


class LauncherVersionTest(unittest.TestCase):
    url = "https://www.jupiterlauncher.com/api/v1/fleet.repo.game.RepoSVC/GetVersion"
    release = {"game_id": "16601", "branch_id": "1", "version_name": "NIKKE.PC_Offcial_GL_154.8.6"}

    def response(self, body, url=None):
        response = io.BytesIO(body if isinstance(body, bytes) else json.dumps(body).encode())
        response.geturl = lambda: url or self.url
        response.status = 200
        return response

    def test_requests_current_global_pc_release(self):
        payload = {"result": {"error_code": 0}, "version_info": self.release,
                   "launcher_version_info": {"version_name": "1.0.0"},
                   "pre_version_info": {"version_name": "NIKKE.PC_Offcial_GL_155.0.0"}}
        with mock.patch.object(tool.urllib.request, "urlopen", return_value=self.response(payload)) as opener:
            self.assertEqual(tool.fetch_official_game_version(timeout=2), "154.8.6")
        opener.assert_called_once_with(mock.ANY, timeout=2)
        request = opener.call_args.args[0]
        self.assertEqual(request.full_url, self.url)
        self.assertEqual(request.get_method(), "POST")
        self.assertEqual(request.get_header("Referer"), "https://nikke-en.com/")
        self.assertEqual(json.loads(request.data), {"game_id": 16601, "branch_id": 1})

    def test_rejects_wrong_or_unavailable_release(self):
        payload = {"result": {"error_code": 0}, "version_info": self.release}
        for changes in ({"game_id": "999"}, {"branch_id": "2"},
                        {"version_name": "NIKKE.PC_Offcial_GL_154.8.b19"}):
            invalid = dict(payload, version_info=dict(self.release, **changes))
            with self.subTest(changes=changes), \
                    mock.patch.object(tool.urllib.request, "urlopen", return_value=self.response(invalid)):
                self.assertIsNone(tool.fetch_official_game_version())
        for error in (self.response(dict(payload, result={"error_code": 1})),
                      self.response(dict(payload, version_info=[])), self.response([]),
                      self.response(json.dumps(payload).encode().ljust(262145) + b"invalid"),
                      self.response(b"not json"), self.response(payload, "https://other.test/"), TimeoutError()):
            with self.subTest(error=error), mock.patch.object(tool.urllib.request, "urlopen", side_effect=[error]):
                self.assertIsNone(tool.fetch_official_game_version())


class OfficialSampleTest(BaseTest):
    def test_launcher_and_player_log_resolve_catalog_without_repository(self):
        root = tool.CLOUD_ORIGIN + "/prdenv/160-abc/StandaloneWindows64/pck"
        manifest = root + "/latest-700.txt"
        catalog = root + "/core/160.2.p12/catalog.ndb"
        logdir = os.path.join(self.tmp, "AppData", "LocalLow", "com.proximabeta", "NIKKE")
        os.makedirs(logdir)
        with open(os.path.join(logdir, "Player.log"), "w", encoding="utf-8") as log:
            log.write("Downloading %s\n" % manifest.replace("160-abc", "160-aaa"))
            log.write("Downloading %s\n" % manifest)

        def respond(request, timeout):
            url = getattr(request, "full_url", request)
            if url == tool.LAUNCHER_VERSION_URL:
                release = {"game_id": "16601", "branch_id": "1", "version_name": "NIKKE.PC_Offcial_GL_160.2.1"}
                response = io.BytesIO(json.dumps({"result": {"error_code": 0}, "version_info": release}).encode())
                response.status = 200
            elif url == manifest:
                response = io.BytesIO(b"6efc6b3\ncore:160.2.p12,123\n")
                response.status = 200
            elif url.startswith(root + "/latest-"):
                raise OSError("unavailable serial")
            else:
                self.assertEqual(url, catalog)
                header = bytearray(4096)
                struct.pack_into(">4sI16s4I", header, 0, b"NKDB", 1, bytes(16), 65536, 1, 40, 27623175)
                response = io.BytesIO(header)
                response.status = 206
                response.headers = {"Content-Range": "bytes 0-4095/27623175"}
            response.geturl = lambda: url
            return response

        with mock.patch.dict(os.environ, USERPROFILE=self.tmp, LOCALAPPDATA=self.tmp), \
                mock.patch.object(tool.urllib.request, "urlopen", side_effect=respond) as opener:
            os.environ.pop("NIKKE_TOOL_MANIFEST_ID", None)
            self.assertEqual(tool.latest_catalog_url(), catalog)
            urls = [getattr(call.args[0], "full_url", call.args[0]) for call in opener.call_args_list]
            self.assertEqual(urls.count(tool.LAUNCHER_VERSION_URL), 1)
            self.assertEqual(urls.count(catalog), 1)
            with open(os.path.join(self.tmp, "manifest_id.txt"), encoding="ascii") as cache:
                self.assertEqual(cache.read().strip(), "700")

    def test_official_release_without_logs_uses_matching_bundled_root(self):
        with mock.patch.dict(os.environ, NIKKE_TOOL_MANIFEST_ID="700"), \
                mock.patch.object(tool, "scan_logs_for_all", return_value=[]), \
                mock.patch.object(tool, "fetch_official_game_version", return_value=tool.BUNDLED_GAME_VERSION), \
                mock.patch.object(tool, "fetch_core_version", return_value="154.8.b22"), \
                mock.patch.object(tool, "catalog_header", return_value=(bytes(4096), 27623175)), \
                mock.patch.object(tool.urllib.request, "urlopen") as opener:
            self.assertEqual(tool.latest_catalog_url(),
                             tool.CLOUD_ORIGIN + tool.CURRENT_PATCH_ROOT + "/core/154.8.b22/catalog.ndb")
            opener.assert_not_called()

    def test_invalid_official_catalog_retries_repository_directory(self):
        logged = "/prdenv/160-abc/StandaloneWindows64/pck"
        fallback = "/prdenv/160-def/StandaloneWindows64/pck"
        config = {"ResourceBaseURL": tool.CLOUD_ORIGIN + "/prdenv/160-def/{Platform}", "TargetVersion": "160.1.9"}
        calls = []

        def respond(request, timeout):
            calls.append(request.full_url)
            return io.BytesIO(json.dumps(config).encode())

        def manifest(url, timeout):
            calls.append(url)
            return "160.2.b3"

        with mock.patch.dict(os.environ, NIKKE_TOOL_MANIFEST_ID="700"), \
                mock.patch.object(tool, "scan_logs_for_all", return_value=[logged + "/latest-700.txt"]), \
                mock.patch.object(tool, "fetch_official_game_version", return_value="160.2.0"), \
                mock.patch.object(tool, "fetch_core_version", side_effect=manifest), \
                mock.patch.object(tool, "catalog_header", side_effect=[None, (bytes(4096), 27623175)]), \
                mock.patch.object(tool.urllib.request, "urlopen", side_effect=respond):
            self.assertEqual(tool.latest_catalog_url(), tool.CLOUD_ORIGIN + fallback + "/core/160.2.b3/catalog.ndb")
        self.assertEqual(calls, [tool.CLOUD_ORIGIN + logged + "/latest-700.txt", tool.EPINELPS_GAMECONFIG_RAW,
                                 tool.CLOUD_ORIGIN + fallback + "/latest-700.txt"])
        self.assertIn("160.2.0", self._stdout.getvalue())
        self.assertIn("EpinelPS", self._stdout.getvalue())
        self.assertNotIn("160.1.9", self._stdout.getvalue())
        self.assertFalse(os.path.exists(os.path.join(self.tmp, "manifest_id.txt")))

    def test_rejects_stale_minor_and_tries_later_repository_mirror(self):
        logged = "/prdenv/160-abc/StandaloneWindows64/pck"
        first_repo = "/prdenv/160-def/StandaloneWindows64/pck"
        second_repo = "/prdenv/160-123/StandaloneWindows64/pck"
        roots = {
            "https://raw.test/config": first_repo,
            "https://mirror-one.test/https://raw.test/config": second_repo,
            "https://mirror-two.test/https://raw.test/config": "/prdenv/160-456/StandaloneWindows64/pck",
        }
        calls = []

        def respond(request, timeout):
            url = request.full_url
            calls.append(url)
            root = roots[url]
            config = {"ResourceBaseURL": tool.CLOUD_ORIGIN + root.split("/StandaloneWindows64")[0] + "/{Platform}"}
            return io.BytesIO(json.dumps(config).encode())

        with mock.patch.dict(os.environ, NIKKE_TOOL_MANIFEST_ID="700"), \
                mock.patch.multiple(tool, EPINELPS_GAMECONFIG_RAW="https://raw.test/config",
                                    GITHUB_MIRRORS=("https://mirror-one.test/", "https://mirror-two.test/")), \
                mock.patch.object(tool, "scan_logs_for_all", return_value=[logged + "/latest-700.txt"]), \
                mock.patch.object(tool, "fetch_official_game_version", return_value="160.2.1"), \
                mock.patch.object(tool, "fetch_core_version", side_effect=["160.1.b3", "160.2.b4", "160.2.b5"]), \
                mock.patch.object(tool, "catalog_header", side_effect=[None, (bytes(4096), 27623175)]) as header, \
                mock.patch.object(tool.urllib.request, "urlopen", side_effect=respond):
            self.assertEqual(tool.latest_catalog_url(), tool.CLOUD_ORIGIN + second_repo + "/core/160.2.b5/catalog.ndb")

        self.assertEqual(calls, ["https://raw.test/config", "https://mirror-one.test/https://raw.test/config"])
        self.assertEqual(header.call_count, 2)

    def test_launcher_timeout_falls_back_to_verified_catalog_without_reusing_old_chunk(self):
        total = 27623175
        header = bytearray(4096)
        struct.pack_into(">4sI16s5I", header, 0, b"NKDB", 1, bytes(16), 65536, 2, 44, 3400, total)
        root = "https://cloud.nikke-kr.com/prdenv/160-abc/StandaloneWindows64/pck"
        config = {"ResourceBaseURL": "https://cloud.nikke-kr.com/prdenv/160-abc/{Platform}", "TargetVersion": "160.2.8"}
        manifest = root + "/latest-700.txt"
        catalog = root + "/core/160.2.b3/catalog.ndb"
        mirror = "https://mirror.test/"
        calls = []

        def respond(url, timeout):
            target = getattr(url, "full_url", url)
            calls.append(target)
            if target == tool.LAUNCHER_VERSION_URL:
                raise TimeoutError()
            if target in (tool.EPINELPS_GAMECONFIG_RAW, mirror + tool.EPINELPS_GAMECONFIG_RAW):
                return io.BytesIO(json.dumps(config).encode())
            if url == manifest:
                response = io.BytesIO(b"6efc6b3\ncore:160.2.b3,123\n")
                response.status = 200
                response.geturl = lambda: manifest
                return response
            self.assertEqual(url.full_url, catalog)
            self.assertEqual(url.get_header("Range"), "bytes=0-4095")
            response = io.BytesIO(header)
            response.status = 206
            response.geturl = lambda: catalog
            response.headers = {"Content-Range": "bytes 0-4095/%d" % total}
            return response

        with mock.patch.dict(os.environ, NIKKE_TOOL_MANIFEST_ID="700"), \
                mock.patch.object(tool, "GITHUB_MIRRORS", (mirror,)), \
                mock.patch.object(tool, "scan_logs_for_all", return_value=[]), \
                mock.patch.object(tool.urllib.request, "urlopen", side_effect=respond):
            self.assertEqual(tool.fetch_official_sample(), (tool.urllib.parse.urlparse(catalog).path, False))
            self.assertIn("160.2.8", self._stdout.getvalue())
            self.assertIn("160.2.b3", self._stdout.getvalue())
            expected = [tool.LAUNCHER_VERSION_URL, tool.EPINELPS_GAMECONFIG_RAW, manifest, catalog]
            self.assertEqual(calls, expected)
            calls.clear()
            struct.pack_into(">I", header, 36, 43)
            self.assertIsNone(tool.fetch_official_sample())
            self.assertEqual(calls, expected + [mirror + tool.EPINELPS_GAMECONFIG_RAW])

    def test_mirror_can_correct_stale_release_for_same_directory(self):
        base = tool.CLOUD_ORIGIN + "/prdenv/160-abc/"
        configs = [{"ResourceBaseURL": base + "{Platform}", "TargetVersion": version}
                   for version in ("160.1.0", "160.2.1")]
        with mock.patch.dict(os.environ, NIKKE_TOOL_MANIFEST_ID="700"), \
                mock.patch.object(tool, "fetch_official_game_version", return_value=None), \
                mock.patch.object(tool, "scan_logs_for_all", return_value=[]), \
                mock.patch.object(tool.GameVersionLookup, "epinel_configs", return_value=configs), \
                mock.patch.object(tool, "fetch_core_version", return_value="160.2.b5"), \
                mock.patch.object(tool, "catalog_header", return_value=(bytes(4096), 27623175)) as header:
            self.assertEqual(tool.latest_catalog_url(), base + "StandaloneWindows64/pck/core/160.2.b5/catalog.ndb")
        header.assert_called_once()
        self.assertIn("160.2.1", self._stdout.getvalue())
        self.assertNotIn("160.1.0", self._stdout.getvalue())

    def test_unavailable_config(self):
        with mock.patch.object(tool, "scan_logs_for_all", return_value=[]), \
                mock.patch.object(tool.urllib.request, "urlopen", side_effect=TimeoutError):
            self.assertIsNone(tool.fetch_official_sample())
            self.assertIsNone(tool.latest_catalog_url())
            self.assertEqual(tool.fetch_latest_cloud_path(), (None, None))

    def test_rejects_invalid_resource_urls_before_requesting_samples(self):
        base = tool.CLOUD_ORIGIN + "/prdenv/160-abc/"
        configs = [
            {"ResourceBaseURL": base + "../{Platform}",
             "StaticDataMpk": {"Url": base + "staticdata/../StaticData.pack"}},
            {"ResourceBaseURL": "https://other.test/prdenv/160-abc/{Platform}",
             "StaticDataMpk": {"Url": "https://other.test/prdenv/160-abc/staticdata/StaticData.pack"}},
        ]
        with mock.patch.object(tool, "fetch_official_game_version", return_value=None), \
                mock.patch.object(tool, "scan_logs_for_all", return_value=[]), \
                mock.patch.object(tool.GameVersionLookup, "epinel_configs", return_value=configs), \
                mock.patch.object(tool, "fetch_core_version") as manifest, \
                mock.patch.object(tool, "path_works") as probe:
            self.assertIsNone(tool.latest_catalog_url())
            self.assertEqual(tool.fetch_latest_cloud_path(), (None, None))
            manifest.assert_not_called()
            probe.assert_not_called()


class SpeedPathTest(unittest.TestCase):
    def setUp(self):
        catalog = mock.patch.object(tool, "catalog_pak_names", return_value=[])
        catalog.start()
        self.addCleanup(catalog.stop)
        local = mock.patch.object(tool, "local_chunk_hashes", return_value=None)
        local.start()
        self.addCleanup(local.stop)
        patcher = mock.patch.object(tool, "fetch_official_sample", return_value=None)
        self.official = patcher.start()
        self.addCleanup(patcher.stop)

    def test_without_logs_uses_verified_sample_then_falls_back_on_failure(self):
        chunk = tool.CURRENT_CHUNK_PATHS[0]
        self.official.return_value = (chunk, True)
        fallback = tool.CURRENT_CLOUD_PATHS[0]
        with mock.patch.object(tool, "find_current_chunk_path", return_value=None), \
                mock.patch.object(tool, "find_catalog_path", return_value=fallback) as legacy, \
                mock.patch.object(tool, "find_asset_url", return_value=None), \
                mock.patch.object(tool, "download_host", side_effect=[(V4, 100), (None, None), (V4, 80)]), \
                contextlib.redirect_stdout(io.StringIO()):
            result = tool.pick_speed_target()["cloud"]
            self.assertEqual(result["path"], chunk)
            self.assertFalse(result["reliable"])
            legacy.assert_not_called()
            self.assertEqual(tool.pick_speed_target()["cloud"]["path"], fallback)

    def test_find_catalog_path_uses_builtin_without_input(self):
        with mock.patch.object(tool, "read_cache", return_value=None), \
                mock.patch.object(tool, "read_speed_meta", return_value=None), \
                mock.patch.object(tool, "game_install_dir", return_value=None), \
                mock.patch.object(tool, "scan_logs_for_all", return_value=[]), \
                mock.patch.object(tool, "fetch_latest_cloud_path",
                                  return_value=(None, None)), \
                mock.patch.object(tool, "path_works", return_value=True), \
                mock.patch.object(tool, "write_cache", return_value=True), \
                contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(tool.find_catalog_path(),
                             tool.DEFAULT_CLOUD_PATHS[0])

    def test_find_catalog_path_uses_fetched_latest(self):
        latest = "/prdenv/160-abc/staticdata/mpk/StaticData.pack"
        with mock.patch.object(tool, "read_cache", return_value=None), \
                mock.patch.object(tool, "read_speed_meta", return_value=None), \
                mock.patch.object(tool, "game_install_dir", return_value=None), \
                mock.patch.object(tool, "scan_logs_for_all", return_value=[]), \
                mock.patch.object(tool, "fetch_latest_cloud_path",
                                  return_value=(latest, "160.0.0")), \
                mock.patch.object(tool, "path_works", return_value=True), \
                mock.patch.object(tool, "write_cache", return_value=True), \
                mock.patch.object(tool, "write_speed_meta", return_value=True), \
                contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(tool.find_catalog_path(), latest)

    def test_static_data_uses_official_version_and_skips_repository(self):
        path = "/prdenv/160-abc/staticdata/data/qa-123/456/mpk/StaticData.pack"
        with mock.patch.object(tool, "fetch_official_game_version", return_value="160.2.1"), \
                mock.patch.object(tool, "game_install_dir", return_value=None), \
                mock.patch.object(tool, "scan_logs_for_all", return_value=[path]), \
                mock.patch.object(tool, "path_works", return_value=True), \
                mock.patch.object(tool, "write_speed_meta") as save, \
                mock.patch.object(tool, "write_cache"), \
                mock.patch.object(tool.urllib.request, "urlopen") as opener:
            self.assertEqual(tool.find_catalog_path(), path)
            save.assert_called_once_with(path, "160.2.1", "official")
            opener.assert_not_called()

    def test_fetch_latest_cloud_path_uses_github_mirror(self):
        payload = json.dumps({
            "TargetVersion": "160.0.0",
            "StaticDataMpk": {
                "Url": "https://cloud.nikke-kr.com/prdenv/160-abc/staticdata/StaticData.pack"
            },
        }).encode()

        with mock.patch.multiple(
                tool,
                GITHUB_MIRRORS=("https://mirror.test/",),
                EPINELPS_GAMECONFIG_RAW="https://raw.test/config.json"), \
                mock.patch.object(tool, "scan_logs_for_all", return_value=[]), \
                mock.patch.object(tool, "path_works", return_value=True), \
                mock.patch.object(tool, "write_speed_meta") as save, \
                mock.patch.object(tool.urllib.request, "urlopen",
                                  side_effect=[TimeoutError(), io.BytesIO(payload)]) as opener, \
                contextlib.redirect_stdout(io.StringIO()):
            path, version = tool.fetch_latest_cloud_path()
        self.assertEqual(version, "160.0.0")
        self.assertEqual(path, "/prdenv/160-abc/staticdata/StaticData.pack")
        self.assertEqual([call.args[0].full_url for call in opener.call_args_list],
                         [tool.LAUNCHER_VERSION_URL, "https://mirror.test/https://raw.test/config.json"])
        save.assert_called_once_with(path, version, "epinelps")

    def test_stale_builtin_cache_is_replaced(self):
        with mock.patch.object(tool, "read_cache",
                               return_value=tool.DEFAULT_CLOUD_PATHS[-1]), \
                mock.patch.object(tool, "read_speed_meta", return_value=None), \
                mock.patch.object(tool, "game_install_dir", return_value=None), \
                mock.patch.object(tool, "scan_logs_for_all", return_value=[]), \
                mock.patch.object(tool, "fetch_latest_cloud_path",
                                  return_value=(None, None)), \
                mock.patch.object(tool, "path_works", return_value=True), \
                mock.patch.object(tool, "write_cache", return_value=True), \
                contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(tool.find_catalog_path(),
                             tool.CURRENT_CLOUD_PATHS[0])

    def test_pick_speed_target_never_prompts(self):
        with mock.patch.object(tool, "find_current_chunk_path", return_value=None), \
                mock.patch.object(tool, "find_catalog_path", return_value=None), \
                mock.patch.object(tool, "find_asset_url", return_value=None), \
                mock.patch.object(tool, "ask",
                                  side_effect=AssertionError("不应询问路径")), \
                contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(tool.pick_speed_target(),
                             {"cloud": None, "asset_info": None})

    def test_current_chunk_comes_from_full_url_in_logs(self):
        path = "/prdenv/160-abc/StandaloneWindows64/pck/core/160.1/chunk/0123456789abcdef0123456789abcdef.pak"
        with mock.patch.object(tool, "scan_logs_for_all", return_value=[path]), \
                mock.patch.object(tool, "game_install_dir", return_value=None), \
                mock.patch.object(tool, "path_works", return_value=True):
            self.assertEqual(tool.find_current_chunk_path(), path)

    def test_current_chunk_does_not_use_hardcoded_old_paths(self):
        with mock.patch.object(tool, "scan_logs_for_all", return_value=[]), \
                mock.patch.object(tool, "game_install_dir", return_value=None), \
                mock.patch.object(tool, "path_works",
                                  side_effect=AssertionError("不应验证硬编码旧路径")):
            self.assertIsNone(tool.find_current_chunk_path())

    def test_actual_chunk_is_preferred(self):
        chunk = tool.CURRENT_CHUNK_PATHS[0]
        with mock.patch.object(tool, "find_current_chunk_path", return_value=chunk), \
                mock.patch.object(tool, "find_catalog_path",
                                  side_effect=AssertionError("不应回退到静态表")), \
                mock.patch.object(tool, "find_asset_url", return_value=None), \
                mock.patch.object(tool, "download_host", return_value=(V4, 100)), \
                contextlib.redirect_stdout(io.StringIO()):
            result = tool.pick_speed_target()
        self.assertEqual(result["cloud"]["path"], chunk)
        self.assertTrue(result["cloud"]["reliable"])  # 真实 chunk 路径

    def test_historical_speed_path_is_reference_only(self):
        with mock.patch.object(tool, "find_current_chunk_path", return_value=None), \
                mock.patch.object(tool, "find_catalog_path",
                               return_value=tool.DEFAULT_CLOUD_PATHS[-1]), \
                mock.patch.object(tool, "find_asset_url", return_value=None), \
                mock.patch.object(tool, "download_host", return_value=(V4, 100)), \
                contextlib.redirect_stdout(io.StringIO()):
            result = tool.pick_speed_target()
        self.assertFalse(result["cloud"]["reliable"])

    def test_current_speed_path_is_used(self):
        with mock.patch.object(tool, "find_current_chunk_path", return_value=None), \
                mock.patch.object(tool, "find_catalog_path",
                               return_value=tool.CURRENT_CLOUD_PATHS[0]), \
                mock.patch.object(tool, "find_asset_url", return_value=None), \
                mock.patch.object(tool, "download_host", return_value=(V4, 100)), \
                contextlib.redirect_stdout(io.StringIO()):
            result = tool.pick_speed_target()
        self.assertFalse(result["cloud"]["reliable"])  # StaticData 仅作参考

    def test_fetched_latest_path_is_used(self):
        latest = "/prdenv/160-abc/staticdata/mpk/StaticData.pack"
        meta = {"path": latest, "source": "epinelps", "time": time.time()}
        with mock.patch.object(tool, "find_current_chunk_path", return_value=None), \
                mock.patch.object(tool, "find_catalog_path", return_value=latest), \
                mock.patch.object(tool, "read_speed_meta", return_value=meta), \
                mock.patch.object(tool, "find_asset_url", return_value=None), \
                mock.patch.object(tool, "download_host", return_value=(V4, 100)), \
                contextlib.redirect_stdout(io.StringIO()):
            result = tool.pick_speed_target()
        self.assertFalse(result["cloud"]["reliable"])  # 第三方配置不等于当前补丁


class ResourceDiagnosticTest(BaseTest):
    def test_find_resource_assets_filters_and_sorts(self):
        log = os.path.join(self.tmp, "Player.log")
        with open(log, "w", encoding="utf-8") as f:
            f.write('{"size":100,"url":"https://sg-gamenative001-1300342648.file.myqcloud.com/a.assetbundle"}\n')
            f.write('{"size":200,"url":"https://sg-gamenative002-1300342648.file.myqcloud.com/b.assetbundle"}\n')
            f.write('{"size":300,"url":"https://cloud.nikke-kr.com/catalog.ndb"}\n')
        got = tool.find_resource_assets(logdir=self.tmp)
        self.assertEqual([(x[0], x[1]) for x in got], [
            (200, "sg-gamenative002-1300342648.file.myqcloud.com"),
            (100, "sg-gamenative001-1300342648.file.myqcloud.com"),
        ])

    def test_diagnose_reports_better_ip_without_writing(self):
        host = "sg-gamenative001-1300342648.file.myqcloud.com"
        alt = "43.174.12.99"
        with mock.patch.object(tool, "find_current_chunk_path", return_value=None), \
                mock.patch.object(tool, "find_resource_assets",
                               return_value=[(1000000, host, "/a.assetbundle")]), \
                mock.patch.object(tool, "system_ips", return_value=[V4]), \
                mock.patch.object(tool, "hosts_ips", return_value=[]), \
                mock.patch.object(tool, "resolve_ips", return_value=[V4, alt]), \
                mock.patch.object(tool, "quick_tcp", return_value=10), \
                mock.patch.object(tool, "path_works", return_value=False), \
                mock.patch.object(tool, "download_once",
                                  side_effect=lambda ip, *a, **k: 100 if ip == V4 else 200):
            tool.diagnose_resource_cdn()
        self.assertIn("发现比当前快", self._stdout.getvalue())

    def test_diagnose_includes_current_chunk(self):
        chunk = tool.CURRENT_CHUNK_PATHS[0]
        with mock.patch.object(tool, "find_current_chunk_path", return_value=chunk), \
                mock.patch.object(tool, "find_resource_assets", return_value=[]), \
                mock.patch.object(tool, "system_ips", return_value=[V4]), \
                mock.patch.object(tool, "hosts_ips", return_value=[]), \
                mock.patch.object(tool, "resolve_ips", return_value=[V4]), \
                mock.patch.object(tool, "quick_tcp", return_value=10), \
                mock.patch.object(tool, "path_works", return_value=True), \
                mock.patch.object(tool, "download_once", return_value=100):
            tool.diagnose_resource_cdn()
        out = self._stdout.getvalue()
        self.assertIn("当前补包分片", out)
        self.assertIn("chunk/e9", out)


class HostsParseTest(BaseTest):
    def test_parse_ipv4_ipv6_and_comment(self):
        rec = tool.parse_hosts_line("  1.2.3.4\tnikke-jp.com nikke-kr.com  #UHE_\n")
        self.assertEqual(rec["ip"], "1.2.3.4")
        self.assertEqual(rec["hosts"], ["nikke-jp.com", "nikke-kr.com"])
        self.assertEqual(rec["indent"], "  ")
        self.assertEqual(rec["sep"], "\t")
        self.assertEqual(rec["comment"], "#UHE_")

        rec6 = tool.parse_hosts_line(V6 + " nikke-jp.com\n")
        self.assertEqual(rec6["ip"], V6)
        self.assertIsNone(tool.parse_hosts_line("# " + V4 + " nikke-jp.com"))

    def test_hosts_ips_and_records(self):
        self.write_hosts("%s nikke-jp.com\n%s nikke-kr.com\n9.9.9.9 other.com\n"
                         "2001:db8::1 nikke-jp.com\n" % (V4, V6))
        self.assertEqual(tool.hosts_ips("nikke-jp.com"), [V4])  # 文档地址被过滤
        self.assertEqual(tool.hosts_ips("nikke-kr.com"), [V6])
        records = tool.hosts_records()
        self.assertIn(("nikke-jp.com", V4), records)
        self.assertIn(("nikke-kr.com", V6), records)
        self.assertNotIn(("other.com", "9.9.9.9"), records)

    def test_load_default_targets_keeps_both_families(self):
        self.write_hosts("%s nikke-jp.com\n%s nikke-jp.com\n" % (V4, V6))
        targets = tool.load_default_targets()
        got = [(d, ip) for d, ip, src in targets
               if d == "nikke-jp.com" and src == "hosts"]
        self.assertEqual(got, [("nikke-jp.com", V4), ("nikke-jp.com", V6)])

    def test_unusable_hosts_record_falls_back_to_builtin(self):
        self.write_hosts("0.0.0.0 nikke-jp.com\n")
        targets = tool.load_default_targets()
        got = [(ip, src) for d, ip, src in targets if d == "nikke-jp.com"]
        self.assertEqual(got, [("43.174.12.42", "内置")])

    def test_check_defaults_renders_v6(self):
        targets = [("nikke-jp.com", V4, "hosts"),
                   ("nikke-jp.com", V6, "hosts")]
        with mock.patch.object(tool, "tcp_ms", return_value=12), \
                mock.patch.object(tool, "cert_sans", return_value=["nikke-jp.com"]), \
                mock.patch.object(tool, "strict_tls_check", return_value=("OK", "")):
            tool.check_defaults(targets)
        out = self._stdout.getvalue()
        self.assertIn("v4 " + V4, out)
        self.assertIn("v6 " + V6, out)


class ConfigTest(BaseTest):
    def test_save_and_load_mode(self):
        old = tool.CONFIG_FILE
        tool.CONFIG_FILE = os.path.join(self.tmp, "config.json")
        try:
            with mock.patch.dict(os.environ, {"NIKKE_TOOL_IP_MODE": ""}):
                self.assertTrue(tool.save_ip_mode("ipv6"))
                self.assertEqual(tool.IP_MODE, "ipv6")
                self.assertEqual(tool.load_ip_mode(), "ipv6")
            with mock.patch.dict(os.environ, {"NIKKE_TOOL_IP_MODE": "both"}):
                self.assertEqual(tool.load_ip_mode(), "both")
        finally:
            tool.CONFIG_FILE = old


class MappingTest(BaseTest):
    def test_parse_mapping_dual_stack(self):
        path = os.path.join(self.tmp, "map.txt")
        with open(path, "w", encoding="utf-8") as f:
            f.write("# comment\n")
            f.write("%s nikke-jp.com\n" % V4)
            f.write("%s nikke-kr.com\n" % V6)
            f.write("nikke-en.com %s\n" % V4)
            f.write("[%s] nikke-kr.com\n" % V6)
        self.assertEqual(tool.parse_mapping(path), [
            ("nikke-jp.com", V4),
            ("nikke-kr.com", V6),
            ("nikke-en.com", V4),
            ("nikke-kr.com", V6),
        ])

    def test_load_v6_seeds_and_skip_bad(self):
        with open(tool.IPV6_SEEDS_FILE, "w", encoding="utf-8") as f:
            f.write("# 手填\n")
            f.write("%s nikke-jp.com\n" % V6)
            f.write("nikke-kr.com %s\n" % V6)
            f.write("fe80::1 nikke-jp.com\n")
            f.write("not-an-ip nikke-jp.com\n")
        self.assertEqual(tool.load_v6_seeds(), {
            "nikke-jp.com": [V6],
            "nikke-kr.com": [V6],
        })

    def test_load_v6_seeds_includes_builtin_cloudfront(self):
        seeds = tool.load_v6_seeds(include_builtin=True)
        cloud = seeds.get("cloud.nikke-kr.com", [])
        self.assertEqual(len(cloud), 10)
        for ip in tool.BUILTIN_V6_SEEDS["cloud.nikke-kr.com"]:
            self.assertIn(tool.norm_ip(ip), cloud)
            self.assertTrue(tool.ip_is_usable(ip), ip)

    def test_parse_mapping_rejects_junk(self):
        path = os.path.join(self.tmp, "junk.txt")
        with open(path, "w", encoding="utf-8") as f:
            f.write("::1 localhost\n")
            f.write("1.2.3.4 nikke-jp.com 240e::1\n")
            f.write("fe80::1 nikke-kr.com\n")
            f.write("nikke-kr.com 1.2.3.4\n")
        self.assertEqual(tool.parse_mapping(path), [
            ("nikke-jp.com", "1.2.3.4"),
            ("nikke-kr.com", "1.2.3.4"),
        ])

    def test_parse_mapping_trailing_dot(self):
        path = os.path.join(self.tmp, "dot.txt")
        with open(path, "w", encoding="utf-8") as f:
            f.write("1.2.3.4 nikke-jp.com.\n")
        self.assertEqual(tool.parse_mapping(path),
                         [("nikke-jp.com", "1.2.3.4")])


class ApplyHostsTest(BaseTest):
    def test_replace_v4_and_remove_stale_v6(self):
        self.write_hosts("127.0.0.1 localhost\r\n"
                         "1.1.1.1 nikke-jp.com #UHE_\r\n"
                         "2001:db8::1 nikke-jp.com\r\n"
                         "9.9.9.9 other.com\r\n")
        tool.apply_hosts([("nikke-jp.com", V4)])
        out = self.read_hosts()
        self.assertIn("%s nikke-jp.com #UHE_" % V4, out)
        self.assertNotIn("1.1.1.1 nikke-jp.com", out)
        self.assertNotIn("2001:db8::1", out)          # 旧 AAAA 必须删掉
        self.assertIn("9.9.9.9 other.com", out)       # 其它域名不碰
        self.assertTrue(os.listdir(tool.HOSTS_BAK_DIR))

    def test_dual_stack_and_dedupe(self):
        self.write_hosts("1.1.1.1 nikke-jp.com\n"
                         "2001:db8::1 nikke-jp.com\n"
                         "1.1.1.1 nikke-jp.com\n")
        tool.apply_hosts([("nikke-jp.com", V4), ("nikke-jp.com", V6)])
        lines = [l for l in self.read_hosts().splitlines()
                 if "nikke-jp.com" in l]
        self.assertEqual(len(lines), 2)
        self.assertTrue(any(l.startswith(V4) for l in lines))
        self.assertTrue(any(l.startswith(V6) for l in lines))

    def test_shared_line_keeps_other_hosts(self):
        self.write_hosts("1.1.1.1 nikke-jp.com nikke-kr.com other.com\n")
        tool.apply_hosts([("nikke-jp.com", "2.2.2.2")])
        out = self.read_hosts()
        self.assertIn("1.1.1.1 nikke-kr.com other.com", out)
        self.assertIn("2.2.2.2 nikke-jp.com #UHE_", out)
        self.assertNotIn("1.1.1.1 nikke-jp.com ", out)

    def test_idempotent(self):
        self.write_hosts("1.1.1.1 nikke-jp.com\n")
        mapping = [("nikke-jp.com", V6)]
        tool.apply_hosts(mapping)
        first = self.read_hosts()
        tool.apply_hosts(mapping)
        self.assertEqual(first, self.read_hosts())
        self.assertEqual(first.count("nikke-jp.com"), 1)

    def test_preserves_alignment_and_comment(self):
        self.write_hosts("  1.1.1.1\tnikke-jp.com\t#UHE_\n")
        tool.apply_hosts([("nikke-jp.com", V4)])
        self.assertEqual(self.read_hosts(),
                         "  %s\tnikke-jp.com #UHE_\n" % V4)

    def test_preserves_bom_and_non_utf8_comment(self):
        # UTF-8 BOM + 中文注释
        with open(self.hosts, "wb") as f:
            f.write(b"\xef\xbb\xbf# \xe4\xb8\xad\xe6\x96\x87\r\n"
                    b"1.1.1.1 nikke-jp.com\r\n")
        tool.apply_hosts([("nikke-jp.com", V4)])
        raw = self.read_hosts_bytes()
        self.assertTrue(raw.startswith(b"\xef\xbb\xbf"))
        self.assertIn(b"# \xe4\xb8\xad\xe6\x96\x87", raw)
        self.assertIn(V4.encode(), raw)

        # GBK / ANSI 注释：无法按 UTF-8 解码的字节也要原样保留
        with open(self.hosts, "wb") as f:
            f.write(b"# \xd6\xd0\xce\xc4\r\n1.1.1.1 nikke-jp.com\r\n")
        tool.apply_hosts([("nikke-jp.com", "2.2.2.2")])
        raw = self.read_hosts_bytes()
        self.assertIn(b"# \xd6\xd0\xce\xc4", raw)
        self.assertIn(b"2.2.2.2 nikke-jp.com", raw)

    def test_rejects_non_global_and_junk_domains(self):
        self.write_hosts("")
        tool.apply_hosts([
            ("nikke-jp.com", "::1"),
            ("240e::1", "1.2.3.4"),
            ("nikke-kr.com", "1.2.3.4"),
        ])
        out = self.read_hosts()
        self.assertNotIn("::1", out)
        self.assertNotIn("240e::1", out)
        self.assertIn("1.2.3.4 nikke-kr.com", out)

    def test_bracketed_ipv6_line_is_rewritten_bare(self):
        self.write_hosts("[%s] nikke-jp.com\n" % V6)
        tool.apply_hosts([("nikke-jp.com", V6)])
        self.assertEqual(self.read_hosts(), "%s nikke-jp.com\n" % V6)

    def test_atomic_write_leaves_no_tmp_file(self):
        self.write_hosts("1.1.1.1 nikke-jp.com\n")
        tool.apply_hosts([("nikke-jp.com", V4)])
        left = [f for f in os.listdir(self.tmp) if ".tmp-" in f]
        self.assertEqual(left, [])


class SelectionTest(BaseTest):
    def info(self):
        return {"role": "测试", "best": V6, "best_v4": V4, "best_v6": V6,
                "rows": [
                    {"ip": V4, "family": 4, "ms": 100, "cert": "ok",
                     "kbps": None, "samples": []},
                    {"ip": V6, "family": 6, "ms": 20, "cert": "ok",
                     "kbps": None, "samples": []},
                ]}

    def test_selected_ips_modes(self):
        info = self.info()
        for mode, want in (
            ("auto", [V6]),
            ("ipv4", [V4]),
            ("ipv6", [V6]),
            ("both", [V4, V6]),
        ):
            tool.IP_MODE = mode
            self.assertEqual(tool.selected_ips(info), want, mode)

    def test_selected_ipv6_falls_back_to_nothing(self):
        tool.IP_MODE = "ipv6"
        info = self.info()
        info["best_v6"] = None
        self.assertEqual(tool.selected_ips(info), [])

    def test_recommended_roundtrip_both(self):
        tool.IP_MODE = "both"
        tool.write_recommended({DOMAIN: self.info()})
        entries = tool.parse_mapping(tool.RECOMMENDED)
        self.assertEqual(entries, [(DOMAIN, V4), (DOMAIN, V6)])

    def test_empty_recommendation_keeps_previous_file(self):
        tool.IP_MODE = "ipv6"
        with open(tool.RECOMMENDED, "w", encoding="utf-8") as f:
            f.write("# previous\n1.2.3.4 nikke-jp.com\n")
        detail = {DOMAIN: {"role": "测试", "best": None, "best_v4": None,
                           "best_v6": None, "rows": []}}
        self.assertIsNone(tool.write_recommended(detail))
        with open(tool.RECOMMENDED, "r", encoding="utf-8") as f:
            self.assertIn("1.2.3.4 nikke-jp.com", f.read())

    def test_scan_picks_best_family(self):
        tool.IP_MODE = "auto"
        tool.SEEDS[DOMAIN] = [V4]
        tool.V6_SEEDS[DOMAIN] = [V6]
        lat = {V4: 120, V6: 25}
        with mock.patch.object(tool, "resolve_ips", return_value=[]), \
                mock.patch.object(tool, "discover_edgeone_v6", return_value=[]), \
                mock.patch.object(tool, "quick_tcp", return_value=10), \
                mock.patch.object(tool, "tcp_ms", side_effect=lambda ip, *a, **k: lat[ip]), \
                mock.patch.object(tool, "cert_sans", return_value=[DOMAIN]), \
                mock.patch.object(tool, "strict_tls_check", return_value=("OK", "")), \
                contextlib.redirect_stdout(io.StringIO()):
            detail = tool.scan([(DOMAIN, "测试", False)])
        self.assertEqual(detail[DOMAIN]["best"], V6)
        self.assertEqual(detail[DOMAIN]["best_v4"], V4)
        self.assertEqual(detail[DOMAIN]["best_v6"], V6)


    def test_speed_precheck_includes_both_families(self):
        rows = [
            {"ip": V4, "family": 4, "ms": 20, "cert": "ok", "kbps": None},
            {"ip": "43.174.12.99", "family": 4, "ms": 30, "cert": "ok", "kbps": None},
            {"ip": V6, "family": 6, "ms": 220, "cert": "ok", "kbps": None},
        ]
        got = [r["ip"] for r in tool.speed_precheck_rows(rows, {V4})]
        self.assertIn(V4, got)
        self.assertIn(V6, got)


if __name__ == "__main__":
    unittest.main()
