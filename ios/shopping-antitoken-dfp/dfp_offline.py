#!/usr/bin/env python3
"""Stdlib-only offline builder for shopping app (iOS 8.37.0) DFP {key, data} envelopes.

Recovered envelope algorithm (outer wrapper only; 113-field plaintext generation is not recovered):
  * Weak PRNG on device:
      - First srand(time(NULL)), then 32x rand():
          key32[i] = trunc(f32(f32(rand()) * 2^-31) * 255.0)    # 0..254
        Only key32[:16] is used as the AES-128 key.
      - Second srand(time(NULL)), then 93x rand():
          ps93[i]  = 1 + trunc(f32(f32(rand()) * 2^-31) * 254.0) # 1..254 (nonzero)
  * RSA-1024 PKCS#1 v1.5 (e=65537):
      EM = 00 02 || ps93(93B) || 00 || key32(32B)  -> 128B -> base64 (172 chars with '=')
  * AES-128-CBC / all-zero IV / PKCS#7 over URL-encoded 113-field DFP plaintext -> base64.
  * Target RSA modulus N is NOT committed; pass via --rsa-n-hex / DFP_RSA_N_HEX / local_config.json.
"""
import argparse
import base64
import json
import os
import secrets
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from aes_pure import AES128, pkcs7_pad

IV = b"\x00" * 16
RSA_E = 65537
KEY_LEN = 32
RSA_BLOCK_LEN = 128
PAD_LEN = RSA_BLOCK_LEN - 3 - KEY_LEN


def dfp_rand_bytes_libc(rand_fn, count: int, span: int, offset: int = 0) -> bytes:
    """Reproduce app's float32-scaled libc rand() byte mapping."""
    out = bytearray()
    for _ in range(count):
        # Match float32(float32(rand()) * 2^-31) * span truncation.
        v = float(rand_fn()) * (2.0 ** -31)
        out.append(offset + int(v * span))
    return bytes(out)


def random_key_material() -> bytes:
    """CSPRNG equivalent of the 0..254 byte range for offline envelope generation."""
    return bytes(secrets.randbelow(255) for _ in range(KEY_LEN))


def pkcs1_v15_block(key_material: bytes, ps: bytes | None = None) -> bytes:
    if ps is None:
        ps = bytes(secrets.randbelow(254) + 1 for _ in range(PAD_LEN))
    if len(key_material) != KEY_LEN or len(ps) != PAD_LEN:
        raise ValueError("bad key/padding length")
    return b"\x00\x02" + ps + b"\x00" + key_material


def rsa_encrypt_block(block: bytes, rsa_n: int, rsa_e: int = RSA_E) -> bytes:
    if len(block) != RSA_BLOCK_LEN:
        raise ValueError("bad RSA block length")
    return pow(int.from_bytes(block, "big"), rsa_e, rsa_n).to_bytes(RSA_BLOCK_LEN, "big")


def aes_encrypt(plaintext: bytes, key_material: bytes) -> bytes:
    if len(key_material) != KEY_LEN:
        raise ValueError("bad key material length")
    return AES128(key_material[:16]).cbc_encrypt(pkcs7_pad(plaintext), IV)


def make_envelope(plaintext: bytes, rsa_n: int, rsa_e: int = RSA_E,
                  key_material: bytes | None = None, ps: bytes | None = None) -> dict:
    if key_material is None:
        key_material = random_key_material()
    block = pkcs1_v15_block(key_material, ps)
    key_b64 = base64.b64encode(rsa_encrypt_block(block, rsa_n, rsa_e)).decode("ascii")
    data_b64 = base64.b64encode(aes_encrypt(plaintext, key_material)).decode("ascii")
    return {"key": key_b64, "data": data_b64}


def build_meta_body(envelope: dict, now_ms: int | None = None, collect_ms: int = 120) -> bytes:
    if now_ms is None:
        now_ms = int(time.time() * 1000)
    return json.dumps({
        "data2": "1",
        "data": envelope["data"],
        "platform": "iOS",
        "key": envelope["key"],
        "collect_begin_time": now_ms - collect_ms,
        "aid_collect_duration": 50,
        "collect_end_time": now_ms,
    }, separators=(",", ":")).encode("utf-8")


def build_extra_body(envelope: dict) -> bytes:
    inner = json.dumps({"key": envelope["key"], "data": envelope["data"]},
                       separators=(",", ":"))
    return json.dumps({"encryptInfo": inner}, separators=(",", ":")).encode("utf-8")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--rsa-n-hex", default=os.environ.get("DFP_RSA_N_HEX"),
                    help="1024-bit RSA modulus hex (or set DFP_RSA_N_HEX)")
    ap.add_argument("--plaintext", required=True, help="URL-encoded DFP plaintext string")
    ap.add_argument("--meta-body", action="store_true")
    ap.add_argument("--extra-body", action="store_true")
    args = ap.parse_args()
    if not args.rsa_n_hex:
        raise SystemExit("Pass --rsa-n-hex or set DFP_RSA_N_HEX (target modulus is omitted from repo).")
    env = make_envelope(args.plaintext.encode("utf-8"), int(args.rsa_n_hex, 16))
    if args.meta_body:
        print(build_meta_body(env).decode("utf-8"))
    elif args.extra_body:
        print(build_extra_body(env).decode("utf-8"))
    else:
        print(json.dumps(env, separators=(",", ":")))


if __name__ == "__main__":
    main()
