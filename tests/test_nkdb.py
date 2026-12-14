# -*- coding: utf-8 -*-
"""nkdb.py（NKDB 清单解密）的单元测试。

不依赖真实 catalog.ndb：用自构造的 NKDB 容器验证头解析、分段解密、pak 名提取。
"""
import struct
import sys
import unittest
import zlib
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "ping-tool"))

import nkdb                       # noqa: E402


def build_nkdb(segments_plain, key=None):
    """构造一个最小 NKDB 容器：每段先 zlib 压缩再 AES-OFB 加密。

    segments_plain: 每段「解压后的」明文字节串列表。
    key: 16 字节 AES-128 密钥，默认 b"0123456789abcdef"。
    """
    key = key or b"0123456789abcdef"
    rk = nkdb._key_expansion(key)
    header = b"NKDB" + struct.pack(">I", 1) + key + struct.pack(">II", 65536, len(segments_plain))

    # 偏移表：先占位 0，最后回填
    seg_size = 65536
    nbytes = 5 if seg_size * len(segments_plain) > 0xFFFFFFFF else 4
    # 数据区起点 = 32 + (count+1)*nbytes
    data_start = 32 + (len(segments_plain) + 1) * nbytes

    ciphertext = bytearray()
    offsets = [data_start]
    cur = data_start
    for idx, plain in enumerate(segments_plain):
        iv = struct.pack("<ii", idx, cur) + b"\x00" * 8
        comp = zlib.compress(plain)
        enc = nkdb._ofb_crypt(comp, key, iv, rk)
        ciphertext += enc
        cur += len(enc)
        offsets.append(cur)

    out = bytearray(header)
    for off in offsets:
        out += int(off).to_bytes(nbytes, "big")
    out += ciphertext
    return bytes(out)


class TestNkdbHeader(unittest.TestCase):
    def test_parse_header(self):
        raw = build_nkdb([b"a" * 100, b"b" * 200])
        header = nkdb.parse_header(raw)
        self.assertEqual(header.version, 1)
        self.assertEqual(header.segment_size, 65536)
        self.assertEqual(header.segment_count, 2)
        self.assertEqual(len(header.segments), 2)
        # 段长应为压缩+加密后的长度，且首段偏移 = 数据区起点
        self.assertEqual(header.segments[0][0], 32 + 3 * 4)
        # 两段首尾相接
        self.assertEqual(header.segments[0][0] + header.segments[0][1],
                         header.segments[1][0])

    def test_bad_magic(self):
        with self.assertRaises(ValueError):
            nkdb.parse_header(b"XXXX" + b"\x00" * 28)

    def test_bad_version(self):
        raw = bytearray(build_nkdb([b"x"]))
        raw[4:8] = struct.pack(">I", 2)
        with self.assertRaises(ValueError):
            nkdb.parse_header(bytes(raw))


class TestNkdbDecrypt(unittest.TestCase):
    def test_roundtrip(self):
        seg0 = b"SQLite format 3\x00" + b"hello " * 100
        seg1 = b"world " * 100
        raw = build_nkdb([seg0, seg1])
        plain, header = nkdb.decrypt(raw)
        self.assertEqual(plain, seg0 + seg1)
        self.assertEqual(header.segment_count, 2)

    def test_max_segments(self):
        seg0 = b"A" * 1000
        seg1 = b"B" * 1000
        raw = build_nkdb([seg0, seg1])
        plain, _ = nkdb.decrypt(raw, max_segments=1)
        self.assertEqual(plain, seg0)


class TestPakNames(unittest.TestCase):
    def test_extract(self):
        # 模拟 pak 名所在段：把 8 个 pak 名塞进第一段
        pak = "".join("%08x000000000000000000000000.pak " % i for i in range(8))
        raw = build_nkdb([b"prefix " + pak.encode() + b" suffix"])
        names = nkdb.pak_names(raw)
        self.assertEqual(len(names), 8)
        for n in names:
            self.assertRegex(n, r"^[0-9a-f]{32}\.pak$")

    def test_sorted_unique(self):
        a = ("a" * 32 + ".pak").encode()
        b = ("b" * 32 + ".pak").encode()
        pak = a + b" " + b + b" " + a      # a 出现两次，去重后应为 2 个
        raw = build_nkdb([pak])
        names = nkdb.pak_names(raw)
        self.assertEqual(names, sorted(set(names)))
        self.assertEqual(len(names), 2)


if __name__ == "__main__":
    unittest.main()
