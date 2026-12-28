#!/usr/bin/env python3
"""Stdlib-only codec for shopping app (iOS 8.37.0) anti-token (1ac short / 1ab long).

Crypto layout recovered from CommonCrypto runtime events:
  * AES-128-CBC, PKCS#7 padding, 16-byte built-in ASCII key (supplied via arg/env/config),
    all-zero 16-byte IV, standard base64 without '=' padding.
  * Short (1ac) plaintext (34 bytes):
      08 f0 | reg_id(8 ASCII) | server_time_ms(u64 LE) | random_number(u64 LE) | device_id8(8 raw)
    Across 52 observed real tokens, 17/52 hit 0x7fffffffffffffff (INT64_MAX) and the remaining
    35 show a strongly left-skewed top byte (non-uniform transform / possible float->int64
    saturation). Generation logic of random_number and origin of device_id8 are not recovered.
  * Long (1ab): "1ab" + b64_no_pad(AES(gzip(frame))) where gzip uses header
      1f 8b 08 00 00 00 00 00 00 13 (mtime=0, XFL=0, OS=0x13) and zlib level 9.
    Frame: 03 02 7b 00 | u16le(payload_len) | record*
    Record: u16le(body_len) | 0x01 | key_id(u8) | value_len(u8) | value
    Note: only 3 objc_call oracle samples were observed for 1ab (all at INT64_MAX, 6/28 fields);
    in all 3 samples key_id=4 (uuid) matched device_id (not keychain_id).
"""
import argparse
import base64
import json
import os
import struct
import sys
import zlib
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from aes_pure import AES128, pkcs7_pad, pkcs7_unpad

IV = b"\x00" * 16
MAGIC = bytes.fromhex("03027b00")
INT64_MAX = 0x7FFFFFFFFFFFFFFF
# Public placeholder key for offline self-tests only.
TEST_KEY = bytes(range(16))

KEY_MAP = {
    "kernel_version": 1, "idfv": 2, "idfa": 3, "uuid": 4,
    "bundle_id": 5, "network_type": 6, "operate_time": 7, "gps_enable": 8,
    "os": 9, "app_version": 10, "connect_type": 11, "mcc": 12,
    "blue": 13, "os_version": 14, "device_name": 15, "localized_model": 16,
    "user_phone_name": 17, "sc": 18, "cpu_core": 19, "battery_status": 20,
    "battery_level": 21, "cpu_type": 22, "mnc": 23, "server_time": 24,
    "random_number": 25, "mcc_v2": 26, "mnc_v2": 27, "network_type_v2": 28,
}
KEY_NAMES = {v: k for k, v in KEY_MAP.items()}
DEFAULT_LONG_ORDER = [10, 24, 1, 14, 25, 4]


def _resolve_key(key: bytes | None) -> bytes:
    if key is not None:
        if len(key) != 16:
            raise ValueError("AES-128 key must be 16 bytes")
        return key
    env_key = os.environ.get("ANTI_TOKEN_KEY")
    if env_key:
        raw = env_key.encode("ascii")
        if len(raw) != 16:
            raise ValueError("ANTI_TOKEN_KEY must be 16 ASCII bytes")
        return raw
    return TEST_KEY


def aes_encrypt(plaintext: bytes, key: bytes | None = None) -> bytes:
    return AES128(_resolve_key(key)).cbc_encrypt(pkcs7_pad(plaintext), IV)


def aes_decrypt(ciphertext: bytes, key: bytes | None = None) -> bytes:
    return pkcs7_unpad(AES128(_resolve_key(key)).cbc_decrypt(ciphertext, IV))


def b64_no_pad(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii").rstrip("=")


def b64_decode_loose(text: str) -> bytes:
    return base64.b64decode(text + "=" * ((4 - len(text) % 4) % 4))


def make_short(reg_id: str, server_time_ms: int, random_number: int,
               device_id8: bytes, key: bytes | None = None) -> str:
    rid = reg_id.encode("ascii")
    if len(rid) != 8:
        raise ValueError("reg_id must be 8 ASCII bytes")
    if len(device_id8) != 8:
        raise ValueError("device_id8 must be 8 raw bytes")
    if not 0 <= random_number <= INT64_MAX:
        raise ValueError("random_number out of [0, INT64_MAX]")
    if not 0 <= server_time_ms < (1 << 64):
        raise ValueError("server_time_ms out of uint64 range")
    plain = (b"\x08\xf0" + rid
             + struct.pack("<Q", server_time_ms)
             + struct.pack("<Q", random_number)
             + device_id8)
    return "1ac" + b64_no_pad(aes_encrypt(plain, key))


def decode_short(token: str, key: bytes | None = None) -> dict:
    if not token.startswith("1ac"):
        raise ValueError("not a 1ac short token")
    raw = aes_decrypt(b64_decode_loose(token[3:]), key)
    if len(raw) != 34 or raw[:2] != b"\x08\xf0":
        raise ValueError("unexpected short plaintext layout")
    rnd = struct.unpack("<Q", raw[18:26])[0]
    return {
        "prefix": raw[:2].hex(),
        "reg_id": raw[2:10].decode("ascii"),
        "server_time_ms": struct.unpack("<Q", raw[10:18])[0],
        "random_number": rnd,
        "saturated_int64_max": rnd == INT64_MAX,
        "device_id8_hex": raw[26:34].hex(),
    }


def build_record(key_id: int, value: bytes) -> bytes:
    if len(value) > 255:
        raise ValueError("value too long for u8 length")
    body = bytes([1, key_id, len(value)]) + value
    return struct.pack("<H", len(body)) + body


def build_frame(records: list[tuple[int, bytes]]) -> bytes:
    payload = b"".join(build_record(k, v) for k, v in records)
    if len(payload) > 0xFFFF:
        raise ValueError("payload too long")
    return MAGIC + struct.pack("<H", len(payload)) + payload


def parse_frame(frame: bytes) -> list[tuple[int, bytes]]:
    if frame[:4] != MAGIC:
        raise ValueError("bad frame magic")
    total = struct.unpack("<H", frame[4:6])[0]
    if len(frame) != 6 + total:
        raise ValueError("frame length mismatch")
    pos = 6
    out = []
    while pos < len(frame):
        blen = struct.unpack("<H", frame[pos:pos + 2])[0]
        body = frame[pos + 2:pos + 2 + blen]
        if len(body) != blen or blen < 3 or body[0] != 1:
            raise ValueError("bad record")
        key_id, vlen = body[1], body[2]
        value = body[3:3 + vlen]
        if len(value) != vlen:
            raise ValueError("bad value length")
        out.append((key_id, value))
        pos += 2 + blen
    return out


def gzip_frame(frame: bytes) -> bytes:
    co = zlib.compressobj(9, zlib.DEFLATED, -15)
    raw = co.compress(frame) + co.flush()
    # Matches observed iOS gzip header: mtime=0, XFL=0, OS=0x13.
    return (b"\x1f\x8b\x08\x00\x00\x00\x00\x00\x00\x13" + raw
            + struct.pack("<II", zlib.crc32(frame) & 0xffffffff, len(frame) & 0xffffffff))


def gunzip(data: bytes) -> bytes:
    if data[:2] != b"\x1f\x8b":
        raise ValueError("not gzip")
    pos = 10
    flg = data[3]
    if flg & 4:
        pos += 2 + struct.unpack("<H", data[pos:pos + 2])[0]
    if flg & 8:
        pos = data.index(b"\x00", pos) + 1
    if flg & 16:
        pos = data.index(b"\x00", pos) + 1
    if flg & 2:
        pos += 2
    return zlib.decompressobj(-15).decompress(data[pos:-8])


def make_long(fields: dict, order: list[int] | None = None,
              key: bytes | None = None) -> str:
    order = order or DEFAULT_LONG_ORDER
    records = []
    for key_id in order:
        name = KEY_NAMES[key_id]
        value = fields[name]
        if name in ("server_time", "random_number"):
            val = struct.pack("<Q", int(value))
        elif isinstance(value, bytes):
            val = value
        else:
            val = str(value).encode("utf-8")
        records.append((key_id, val))
    return "1ab" + b64_no_pad(aes_encrypt(gzip_frame(build_frame(records)), key))


def decode_long(token: str, key: bytes | None = None) -> dict:
    if not token.startswith("1ab"):
        raise ValueError("not a 1ab long token")
    frame = gunzip(aes_decrypt(b64_decode_loose(token[3:]), key))
    records = parse_frame(frame)
    fields = {}
    for key_id, value in records:
        name = KEY_NAMES.get(key_id, f"key_{key_id}")
        if key_id in (24, 25) and len(value) == 8:
            fields[name] = struct.unpack("<Q", value)[0]
        elif key_id == 4:
            fields[name] = value.decode("ascii", "replace")
        else:
            fields[name] = value.decode("utf-8", "replace")
    return {
        "frame_len": len(frame),
        "order": [k for k, _ in records],
        "fields": fields,
    }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--key-ascii", help="16-byte ASCII AES key (or set ANTI_TOKEN_KEY)")
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("short")
    s.add_argument("--reg-id", required=True)
    s.add_argument("--server-time-ms", type=int, required=True)
    s.add_argument("--random-number", type=lambda x: int(x, 0), default=INT64_MAX)
    s.add_argument("--device-id8-hex", required=True)
    l = sub.add_parser("long")
    l.add_argument("--app-version", default="8.37.0")
    l.add_argument("--kernel-version", default="21.6.0-0000.0.0~0")
    l.add_argument("--os-version", default="15.6")
    l.add_argument("--uuid", required=True, help="32-char device_id hex (no hyphens)")
    l.add_argument("--server-time-ms", type=int, required=True)
    l.add_argument("--random-number", type=lambda x: int(x, 0), default=INT64_MAX)
    d = sub.add_parser("decode")
    d.add_argument("token")
    args = ap.parse_args()
    key = args.key_ascii.encode("ascii") if args.key_ascii else None
    if args.cmd == "short":
        print(make_short(args.reg_id, args.server_time_ms, args.random_number,
                         bytes.fromhex(args.device_id8_hex), key))
    elif args.cmd == "long":
        print(make_long({
            "app_version": args.app_version, "kernel_version": args.kernel_version,
            "os_version": args.os_version, "uuid": args.uuid,
            "server_time": args.server_time_ms, "random_number": args.random_number,
        }, key=key))
    else:
        fn = decode_short if args.token.startswith("1ac") else decode_long
        print(json.dumps(fn(args.token, key), ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
