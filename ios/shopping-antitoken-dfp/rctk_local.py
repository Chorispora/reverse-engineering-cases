#!/usr/bin/env python3
"""Stdlib-only reproduction of shopping app (iOS 8.37.0) rctk / rctk-sign (mode=1).

Verified against:
  * on-device signing oracle synthetic call
  * real captured GET /user/profile/me
  * real captured POST /api/aquarius/hungary/global/order_list (1035 B body + 4-param query)

Algorithm:
  rctk = "rctk_plat=<pkg>.ios&rctk_ver=<version>&rctk_ts=<ms>&rctk_nonce=<32HEX>&rctk_rpkg=<rpkg>"
  raw  = rctk + "&rctk_ak=<access_token or 'logout'>&rctk_path=<path>&rctk_post="
  ordered_query = split('&') -> sort full 'k=v' segments -> split first '=' -> urldecode k, v
  preimage = UTF8(raw) || post_bytes || ("&" + ordered_query if ordered_query else "")
  rctk-sign = base64( custom_sha256(IV2, custom_sha256(IV1, preimage)) )

Standard SHA-256 compression and K constants, except:
  * two chained stages with independent custom 8-word IVs (mode=1 only here)
  * 64-bit length trailer stores (len(data) * 8 + 0x200) instead of len(data) * 8.
"""
import argparse
import base64
import json
import secrets
import struct
from urllib.parse import unquote

DEFAULT_PKG = "<pkg>"
DEFAULT_VERSION = "8.37.0"

_IV_STAGE1 = [0xd55711e7, 0x538e9210, 0x10661aa2, 0xff9230d5,
              0x4fc53fa5, 0x0bc029e5, 0xb341837d, 0xf0634f08]
_IV_STAGE2 = [0x918d3975, 0x7b84041d, 0x8258030b, 0x68bc3b2f,
              0xd261fb90, 0xdeaba195, 0xbef5002e, 0x5a84c797]

_K = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]


def _rotr(x: int, n: int) -> int:
    return ((x >> n) | (x << (32 - n))) & 0xffffffff


def _compress(st: list[int], block: bytes) -> list[int]:
    w = list(struct.unpack(">16I", block)) + [0] * 48
    for i in range(16, 64):
        s0 = _rotr(w[i - 15], 7) ^ _rotr(w[i - 15], 18) ^ (w[i - 15] >> 3)
        s1 = _rotr(w[i - 2], 17) ^ _rotr(w[i - 2], 19) ^ (w[i - 2] >> 10)
        w[i] = (w[i - 16] + s0 + w[i - 7] + s1) & 0xffffffff
    a, b, c, d, e, f, g, h = st
    for i in range(64):
        S1 = _rotr(e, 6) ^ _rotr(e, 11) ^ _rotr(e, 25)
        ch = (e & f) ^ ((~e & 0xffffffff) & g)
        t1 = (h + S1 + ch + _K[i] + w[i]) & 0xffffffff
        S0 = _rotr(a, 2) ^ _rotr(a, 13) ^ _rotr(a, 22)
        maj = (a & b) ^ (a & c) ^ (b & c)
        t2 = (S0 + maj) & 0xffffffff
        h, g, f, e = g, f, e, (d + t1) & 0xffffffff
        d, c, b, a = c, b, a, (t1 + t2) & 0xffffffff
    return [(x + y) & 0xffffffff for x, y in zip(st, [a, b, c, d, e, f, g, h])]


def _custom_sha256(iv: list[int], data: bytes) -> bytes:
    st = list(iv)
    msg = data + b"\x80"
    while len(msg) % 64 != 56:
        msg += b"\x00"
    msg += struct.pack(">Q", len(data) * 8 + 0x200)
    for off in range(0, len(msg), 64):
        st = _compress(st, msg[off:off + 64])
    return b"".join(struct.pack(">I", x) for x in st)


def hash_mode1(data: bytes) -> bytes:
    return _custom_sha256(_IV_STAGE2, _custom_sha256(_IV_STAGE1, data))


def new_nonce() -> str:
    return secrets.token_hex(16).upper()


def make_rctk(ts_ms: int, nonce: str | None = None,
              pkg: str = DEFAULT_PKG, version: str = DEFAULT_VERSION,
              rpkg: str = "0") -> str:
    nonce = (nonce or new_nonce()).upper()
    return (f"rctk_plat={pkg}.ios&rctk_ver={version}&rctk_ts={ts_ms}"
            f"&rctk_nonce={nonce}&rctk_rpkg={rpkg}")


def order_query_string(query: str) -> str:
    if not query:
        return ""
    parts = sorted(query.split("&"))
    out = []
    for part in parts:
        if "=" in part:
            k, v = part.split("=", 1)
            out.append(f"{unquote(k)}={unquote(v)}")
        else:
            u = unquote(part)
            out.append(f"{u}={u}")
    return "&".join(out)


def make_raw_signature(rctk: str, access: str | None, path: str) -> str:
    return f"{rctk}&rctk_ak={access or 'logout'}&rctk_path={path}&rctk_post="


def make_rctk_sign(rctk: str, access: str | None, path: str,
                   post: bytes = b"", query: str = "") -> str:
    raw = make_raw_signature(rctk, access, path)
    pre = raw.encode("utf-8") + (post or b"")
    ordered = order_query_string(query)
    if ordered:
        pre += ("&" + ordered).encode("utf-8")
    return base64.b64encode(hash_mode1(pre)).decode("ascii")


def make_headers(path: str, access: str | None, ts_ms: int,
                 query: str = "", post: bytes = b"", nonce: str | None = None,
                 pkg: str = DEFAULT_PKG, version: str = DEFAULT_VERSION) -> tuple[str, str]:
    rctk = make_rctk(ts_ms, nonce, pkg=pkg, version=version)
    sign = make_rctk_sign(rctk, access, path, post=post, query=query)
    return rctk, sign


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--pkg", default=DEFAULT_PKG)
    ap.add_argument("--version", default=DEFAULT_VERSION)
    ap.add_argument("--path", required=True)
    ap.add_argument("--access", default="")
    ap.add_argument("--query", default="")
    ap.add_argument("--body", default="")
    ap.add_argument("--ts-ms", type=int, required=True)
    ap.add_argument("--nonce")
    args = ap.parse_args()
    rctk, sign = make_headers(args.path, args.access, args.ts_ms,
                              query=args.query, post=args.body.encode("utf-8"),
                              nonce=args.nonce, pkg=args.pkg, version=args.version)
    print(json.dumps({"rctk": rctk, "rctk-sign": sign}, indent=2))


if __name__ == "__main__":
    main()
