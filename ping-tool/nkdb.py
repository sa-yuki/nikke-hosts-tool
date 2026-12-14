# -*- coding: utf-8 -*-
"""NKDB（NIKKE Database）清单解密，纯标准库，零外部依赖。

NKDB 是 NIKKE 国际服资源清单的容器格式（`catalog.ndb`），解密后是 SQLite。
算法参考开源项目 Hiro420/NikkeTools（Catalog）与 theifxzx666-blip/Nikke_Unpack_Guide。

文件格式（NKDB v1，全部大端）：
  偏移 0  : 魔数 "NKDB"（0x4E 0x4B 0x44 0x42）
  偏移 4  : 版本 uint32（大端）= 1
  偏移 8  : 16 字节 AES-128 密钥（明文，每文件不同，无全局密钥）
  偏移 24 : segment_size uint32（大端，通常 65536）
  偏移 28 : segment_count uint32（大端）
  偏移 32 : 偏移表：segment_count + 1 个 uint32（大端）
            每个偏移用 4 或 5 字节（当 segment_size * segment_count > 0xFFFFFFFF 时用 5）
  其后    : 数据区，按偏移表切成 segment_count 段

每段解密：
  - IV = struct.pack("<ii", 段索引, 段偏移) + b"\x00" * 8（16 字节，小端）
  - AES-128-OFB 解密
  - 再 zlib.decompress（Deflate）
  - 各段解压后顺序拼接 = SQLite 数据库

`pak_names()` 说明：
  资源包名（chunk 文件名，形如 <32hex>.pak）集中在解密流约 256KB 处，
  且正则 "[a-f0-9]{32}.pak" 在整份流中恰好只命中这些包名，零误报。
  因此只需解密前几段（约 320KB）即可拿到全部 pak 名，无需解全 27MB。

AES 为内置纯 Python 实现（仅标准库），与项目「零外部依赖」保持一致。
"""
from __future__ import annotations

import re
import struct
import zlib

MAGIC = b"NKDB"
_PAK_RE = re.compile(rb"[a-f0-9]{32}\.pak")
AES_BLOCK = 16


# ---------------------------------------------------------------------------
# AES-128/192/256（FIPS-197，纯 Python）。NKDB 只用 AES-128 的 OFB 模式。
# ---------------------------------------------------------------------------

def _gf_mul(a, b):
    """GF(2^8) 乘法，模 x^8 + x^4 + x^3 + x + 1（0x11b）。"""
    p = 0
    for _ in range(8):
        if b & 1:
            p ^= a
        hi = a & 0x80
        a = (a << 1) & 0xFF
        if hi:
            a ^= 0x1B
        b >>= 1
    return p


def _gf_inv(a):
    """GF(2^8) 乘法逆元；0 的逆元定义为 0。"""
    if a == 0:
        return 0
    # a^254 = a^(-1)（用平方-乘，指数 254 = 0b11111110）
    r = 1
    e = a
    for bit in (1, 2, 3, 4, 5, 6, 7):   # 从 a^2 到 a^128 连乘
        e = _gf_mul(e, e)
        r = _gf_mul(r, e)
    return r


def _build_sboxes():
    sbox = [0] * 256
    inv_sbox = [0] * 256
    for x in range(256):
        inv = _gf_inv(x)
        # 仿射变换：y = inv ^ rotl(inv,1) ^ rotl(inv,2) ^ rotl(inv,3) ^ rotl(inv,4) ^ 0x63
        s = inv ^ ((inv << 1 | inv >> 7) & 0xFF) ^ ((inv << 2 | inv >> 6) & 0xFF) \
            ^ ((inv << 3 | inv >> 5) & 0xFF) ^ ((inv << 4 | inv >> 4) & 0xFF) ^ 0x63
        sbox[x] = s & 0xFF
        inv_sbox[s & 0xFF] = x
    return sbox, inv_sbox


SBOX, INV_SBOX = _build_sboxes()
RCON = (0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36)


def _xtime(a):
    a <<= 1
    return (a & 0xFF) ^ 0x1B if a & 0x100 else a & 0xFF


def _key_expansion(key):
    """生成轮密钥列表，每个 16 字节；key 须为 16/24/32 字节。"""
    nk = len(key) // 4
    nr = nk + 6
    words = [list(key[4 * i:4 * i + 4]) for i in range(nk)]
    for i in range(nk, 4 * (nr + 1)):
        temp = words[i - 1][:]
        if i % nk == 0:
            temp = [SBOX[b] for b in (temp[1], temp[2], temp[3], temp[0])]
            temp[0] ^= RCON[i // nk - 1]
        elif nk > 6 and i % nk == 4:
            temp = [SBOX[b] for b in temp]
        words.append([words[i - nk][j] ^ temp[j] for j in range(4)])
    return [bytes(b for w in words[i:i + 4] for b in w)
            for i in range(0, len(words), 4)]


def _add_round_key(state, rk):
    for i in range(16):
        state[i] ^= rk[i]


def _sub_bytes(state):
    for i in range(16):
        state[i] = SBOX[state[i]]


def _inv_sub_bytes(state):
    for i in range(16):
        state[i] = INV_SBOX[state[i]]


def _shift_rows(state):
    # state 按列优先：state[r + 4*c] 是第 r 行第 c 列
    s = state
    s[1], s[5], s[9], s[13] = s[5], s[9], s[13], s[1]      # 第 1 行左移 1
    s[2], s[6], s[10], s[14] = s[10], s[14], s[2], s[6]    # 第 2 行左移 2
    s[3], s[7], s[11], s[15] = s[15], s[3], s[7], s[11]    # 第 3 行左移 3


def _inv_shift_rows(state):
    s = state
    s[1], s[5], s[9], s[13] = s[13], s[1], s[5], s[9]
    # 第 2 行左移 2 的逆仍是左移 2（2+2=4 一个整周期）
    s[2], s[6], s[10], s[14] = s[10], s[14], s[2], s[6]
    s[3], s[7], s[11], s[15] = s[7], s[11], s[15], s[3]


def _mix_columns(state):
    for c in range(4):
        i = 4 * c
        a0, a1, a2, a3 = state[i], state[i + 1], state[i + 2], state[i + 3]
        state[i] = _xtime(a0) ^ (_xtime(a1) ^ a1) ^ a2 ^ a3
        state[i + 1] = a0 ^ _xtime(a1) ^ (_xtime(a2) ^ a2) ^ a3
        state[i + 2] = a0 ^ a1 ^ _xtime(a2) ^ (_xtime(a3) ^ a3)
        state[i + 3] = (_xtime(a0) ^ a0) ^ a1 ^ a2 ^ _xtime(a3)


def _inv_mix_columns(state):
    for c in range(4):
        i = 4 * c
        a0, a1, a2, a3 = state[i], state[i + 1], state[i + 2], state[i + 3]
        state[i] = (_gf_mul(a0, 14) ^ _gf_mul(a1, 11) ^ _gf_mul(a2, 13) ^ _gf_mul(a3, 9))
        state[i + 1] = (_gf_mul(a0, 9) ^ _gf_mul(a1, 14) ^ _gf_mul(a2, 11) ^ _gf_mul(a3, 13))
        state[i + 2] = (_gf_mul(a0, 13) ^ _gf_mul(a1, 9) ^ _gf_mul(a2, 14) ^ _gf_mul(a3, 11))
        state[i + 3] = (_gf_mul(a0, 11) ^ _gf_mul(a1, 13) ^ _gf_mul(a2, 9) ^ _gf_mul(a3, 14))


def _encrypt_block(block, rk):
    state = list(block)
    _add_round_key(state, rk[0])
    for rnd in range(1, len(rk) - 1):
        _sub_bytes(state)
        _shift_rows(state)
        _mix_columns(state)
        _add_round_key(state, rk[rnd])
    _sub_bytes(state)
    _shift_rows(state)
    _add_round_key(state, rk[-1])
    return bytes(state)


def _ofb_crypt(data, key, iv, rk=None):
    """AES-OFB 加密/解密（OFB 的加密与解密完全相同）。

    keystream = AES_encrypt(iv) 逐块迭代，明文 = 密文 ^ keystream。
    OFB 只需「加密」方向，data 长度不限（无需是 16 的倍数）。
    rk 可传入预计算的轮密钥（批量解密多段时复用，避免重复 key_expansion）。
    """
    rk = rk if rk is not None else _key_expansion(key)
    out = bytearray()
    feedback = iv
    for i in range(0, len(data), AES_BLOCK):
        keystream = _encrypt_block(feedback, rk)
        block = data[i:i + AES_BLOCK]
        out.extend(a ^ b for a, b in zip(block, keystream))
        feedback = keystream
    return bytes(out)


# ---------------------------------------------------------------------------
# NKDB 头解析 / 解密
# ---------------------------------------------------------------------------

class NkdbHeader:
    """解析后的 NKDB 头。"""

    __slots__ = ("magic", "version", "key", "segment_size", "segment_count",
                 "nbytes", "segments")

    def __init__(self, magic, version, key, segment_size, segment_count,
                 nbytes, segments):
        self.magic = magic
        self.version = version
        self.key = key
        self.segment_size = segment_size
        self.segment_count = segment_count
        self.nbytes = nbytes
        self.segments = segments          # [(offset, length, index), ...]

    def __repr__(self):
        return ("NkdbHeader(version=%d, segment_size=%d, segment_count=%d)"
                % (self.version, self.segment_size, self.segment_count))


def parse_header(data):
    """解析 NKDB 头，返回 NkdbHeader；魔数 / 版本不符时抛出 ValueError。"""
    if len(data) < 32:
        raise ValueError("数据太短，不是 NKDB 文件")
    magic = data[0:4]
    if magic != MAGIC:
        raise ValueError("魔数不是 NKDB（实际 %r）" % magic)
    version = int.from_bytes(data[4:8], "big")
    if version != 1:
        raise ValueError("NKDB 版本 %d != 1（格式变了，先确认客户端）" % version)
    key = data[8:24]
    segment_size = int.from_bytes(data[24:28], "big")
    segment_count = int.from_bytes(data[28:32], "big")
    nbytes = 5 if segment_size * segment_count > 0xFFFFFFFF else 4

    pos = 32

    def read_off(p):
        return int.from_bytes(data[p:p + nbytes], "big"), p + nbytes

    cur, pos = read_off(pos)
    segments = []
    for i in range(segment_count):
        nxt, pos = read_off(pos)
        segments.append((cur, nxt - cur, i))
        cur = nxt
    return NkdbHeader(magic, version, key, segment_size, segment_count,
                      nbytes, segments)


def decrypt_segment(data, header, offset, length, index, rk):
    """解密单个段：IV = pack('<ii', index, offset) + 8 零字节，AES-OFB 后 zlib 解压。"""
    iv = struct.pack("<ii", index, offset) + b"\x00" * 8
    dec = _ofb_crypt(data[offset:offset + length], header.key, iv, rk)
    return zlib.decompress(dec)


def decrypt(data, max_segments=None):
    """解密整个 NKDB，返回 (sqlite_bytes, header)。

    max_segments 限制最多解多少段（拿 pak 名时用 5 就够，可省时）。
    每段解压失败会抛 ValueError（严格模式，避免把格式变更吞成静默失败）。
    """
    header = parse_header(data)
    rk = _key_expansion(header.key)
    out = bytearray()
    for offset, length, index in header.segments[:max_segments]:
        out += decrypt_segment(data, header, offset, length, index, rk)
    return bytes(out), header


def pak_names(data, max_segments=5):
    """从 NKDB 数据里提取资源包名（chunk 文件名），返回 [<32hex>.pak, ...]。

    只解前 max_segments 段，正则匹配 [a-f0-9]{32}.pak。返回去重后的小写列表。
    """
    plain, _header = decrypt(data, max_segments=max_segments)
    names = [m.decode("ascii").lower() for m in set(_PAK_RE.findall(plain))]
    names.sort()
    return names


def decrypt_file(path, out_path=None, max_segments=None):
    """解密单个 NKDB 文件，写回 out_path（默认 原路径 + ".dec"）。返回 (out_path, header)。"""
    with open(path, "rb") as f:
        data = f.read()
    plain, header = decrypt(data, max_segments=max_segments)
    out_path = out_path or (path + ".dec")
    with open(out_path, "wb") as f:
        f.write(plain)
    return out_path, header


def pak_names_file(path, max_segments=5):
    """从磁盘上的 NKDB 文件直接提取 pak 名。"""
    with open(path, "rb") as f:
        data = f.read()
    return pak_names(data, max_segments=max_segments)


def _usage():
    print()
    print("Usage: python nkdb.py <catalog.ndb> [输出文件]")
    print("  解密 NKDB 清单为 SQLite（缺省写 <源>.dec）。")
    print("  加 --paks 只打印资源包名（无需完整解密，快）。")
    print()


def main(argv=None):
    import os
    import sys
    argv = list(sys.argv[1:] if argv is None else argv)
    if not argv or not os.path.isfile(argv[0]):
        _usage()
        return 1
    src = argv[0]
    if "--paks" in argv:
        try:
            names = pak_names_file(src)
        except (ValueError, zlib.error) as e:
            print("解析失败: %s" % e)
            return 1
        for n in names:
            print(n)
        return 0
    out = argv[1] if len(argv) > 1 and not argv[1].startswith("--") else None
    try:
        out_path, header = decrypt_file(src, out)
    except (ValueError, zlib.error) as e:
        print("解密失败: %s" % e)
        return 1
    print("已解密: %s (%s)" % (out_path, header))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
