#!/usr/bin/env python3
"""Stdlib-only offline self-test for shopping-antitoken-dfp codecs.

Runs completely offline using synthetic placeholder keys and a small generated 1024-bit
RSA test keypair (no real device identifiers, keys, captures, or network calls).
"""
import base64
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

from aes_pure import AES128, pkcs7_unpad
import antitoken_local as A
import dfp_offline as D
import rctk_local as R


def _test_aes_nist_kat():
    # FIPS-197 Appendix B AES-128 KAT
    key = bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3c")
    pt = bytes.fromhex("3243f6a8885a308d313198a2e0370734")
    expected = bytes.fromhex("3925841d02dc09fbdc118597196a0b32")
    aes = AES128(key)
    ct = aes.encrypt_block(pt)
    assert ct == expected and aes.decrypt_block(ct) == pt
    print("[PASS] pure-Python AES-128 NIST KAT")


def _test_antitoken():
    key = b"0123456789abcdef"
    dev8 = bytes.fromhex("0011223344556677")
    ts = 1798000000123
    for rnd, sat in [(A.INT64_MAX, True), (0x04e22d3561e7828f, False)]:
        tok = A.make_short("TESTID01", ts, rnd, dev8, key=key)
        assert tok.startswith("1ac") and len(tok) == 67
        dec = A.decode_short(tok, key=key)
        assert dec["reg_id"] == "TESTID01"
        assert dec["server_time_ms"] == ts
        assert dec["random_number"] == rnd
        assert dec["saturated_int64_max"] == sat
        assert dec["device_id8_hex"] == dev8.hex()
    print("[PASS] anti-token short (1ac) roundtrip (34B layout, INT64_MAX & non-saturated)")

    fields = {
        "app_version": "8.37.0",
        "server_time": ts,
        "kernel_version": "21.6.0-0000.0.0~0",
        "os_version": "15.6",
        "random_number": A.INT64_MAX,
        "uuid": "00112233445566778899AABBCCDDEEFF",
    }
    ltok = A.make_long(fields, key=key)
    assert ltok.startswith("1ab")
    raw_gz = A.aes_decrypt(A.b64_decode_loose(ltok[3:]), key=key)
    assert raw_gz[:10] == bytes.fromhex("1f8b0800000000000013")
    ldec = A.decode_long(ltok, key=key)
    assert ldec["order"] == [10, 24, 1, 14, 25, 4]
    assert ldec["fields"] == fields
    print("[PASS] anti-token long (1ab) roundtrip (TLV 6-field order, gzip OS=0x13 level 9)")


def _egcd(a, b):
    x0, x1, y0, y1 = 1, 0, 0, 1
    while b:
        q, a, b = a // b, b, a % b
        x0, x1 = x1, x0 - q * x1
        y0, y1 = y1, y0 - q * y1
    return a, x0, y0


def _test_dfp_envelope():
    # Deterministic synthetic 512-bit primes for fast offline RSA-1024 PKCS#1 v1.5 roundtrip.
    p = (1 << 511) + 0x10101
    q = (1 << 511) + 0x20047
    # Find next probable primes using Miller-Rabin (stdlib pow only).
    def is_prime(n):
        if n < 2 or n % 2 == 0:
            return n == 2
        d, s = n - 1, 0
        while d % 2 == 0:
            d //= 2
            s += 1
        for a in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37):
            x = pow(a, d, n)
            if x in (1, n - 1):
                continue
            for _ in range(s - 1):
                x = pow(x, 2, n)
                if x == n - 1:
                    break
            else:
                return False
        return True

    while not is_prime(p):
        p += 2
    while not is_prime(q):
        q += 2
    n = p * q
    phi = (p - 1) * (q - 1)
    e = 65537
    g, d, _ = _egcd(e, phi)
    assert g == 1
    d %= phi

    # Verify float-scaled rand byte mapping helper stays in exact bounds
    seq = iter([0, 0x3FFFFFFF, 0x7FFFFFFE])
    b_key = D.dfp_rand_bytes_libc(lambda: next(seq), 3, 255, 0)
    assert all(0 <= x <= 254 for x in b_key)
    seq2 = iter([0, 0x3FFFFFFF, 0x7FFFFFFE])
    b_ps = D.dfp_rand_bytes_libc(lambda: next(seq2), 3, 254, 1)
    assert all(1 <= x <= 254 for x in b_ps)

    schema = json.loads((HERE / "samples" / "dfp_fields_schema.json").read_text(encoding="utf-8"))
    assert schema["total_fields"] == 113 and len(schema["fields_ordered"]) == 113
    pt = "&".join(f"{k}=demo" for k in schema["fields_ordered"]).encode("utf-8")

    env = D.make_envelope(pt, rsa_n=n, rsa_e=e)
    assert len(env["key"]) == 172 and env["key"].endswith("=")
    key_ct = base64.b64decode(env["key"])
    assert len(key_ct) == 128
    em = pow(int.from_bytes(key_ct, "big"), d, n).to_bytes(128, "big")
    assert em[:2] == b"\x00\x02" and em[95] == 0 and 0 not in em[2:95]
    key32 = em[96:128]
    data_ct = base64.b64decode(env["data"])
    assert len(data_ct) % 16 == 0
    dec_pt = pkcs7_unpad(AES128(key32[:16]).cbc_decrypt(data_ct, D.IV))
    assert dec_pt == pt

    meta = json.loads(D.build_meta_body(env, now_ms=1798000000123).decode("utf-8"))
    assert meta["platform"] == "iOS" and meta["key"] == env["key"]
    extra = json.loads(D.build_extra_body(env).decode("utf-8"))
    assert json.loads(extra["encryptInfo"]) == env
    print("[PASS] DFP envelope RSA-1024 PKCS#1 v1.5 + AES-128-CBC roundtrip (113-field schema)")


def _test_rctk():
    assert R.order_query_string("") == ""
    assert R.order_query_string("b=2&a%201=x%2Fy&a=1") == "a 1=x/y&a=1&b=2"
    raw_logout = R.make_raw_signature("rctk_ts=1", "", "/user/profile/me")
    assert "rctk_ak=logout&rctk_path=/user/profile/me&rctk_post=" in raw_logout
    r1, s1 = R.make_headers("/api/demo", "TOKEN", 1798000000123,
                            query="b=2&a=1", post=b'{"k":1}', nonce="A" * 32)
    r2, s2 = R.make_headers("/api/demo", "TOKEN", 1798000000123,
                            query="b=2&a=1", post=b'{"k":1}', nonce="A" * 32)
    r3, s3 = R.make_headers("/api/demo", "TOKEN", 1798000000123,
                            query="a=1&b=2", post=b'{"k":1}', nonce="A" * 32)
    r4, s4 = R.make_headers("/api/demo", "TOKEN", 1798000000123,
                            query="b=2&a=1", post=b'{"k":2}', nonce="A" * 32)
    assert r1 == r2 and s1 == s2 == s3 and s1 != s4
    assert len(base64.b64decode(s1)) == 32
    print("[PASS] rctk / rctk-sign (mode=1, bitlen+0x200, segment sort + urldecode, POST body)")


def main():
    _test_aes_nist_kat()
    _test_antitoken()
    _test_dfp_envelope()
    _test_rctk()
    print("ALL PASS")


if __name__ == "__main__":
    main()
