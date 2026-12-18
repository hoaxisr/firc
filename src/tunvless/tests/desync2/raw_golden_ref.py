#!/usr/bin/env python3
"""Independent reference generator for the PR-5 S7 raw golden frame vectors.

This script is a small, self-contained Python implementation of the IPv4/TCP
frame layout and ones'-complement checksums defined in RFC 791/793 and in the
frozen raw-core contract (src/tunvless/src/desync2/d2raw.h).  It was written
independently from the C frame builder (src/desync2/d2raw.c) and generates the
seven golden vectors embedded in tests/d2rawmatch.c so they can be re-derived
without compiling C.  Original FIRC test code; GPLv3.  See
docs/desync2/PR-5-RAW-PROVENANCE.md.
"""

import hashlib
import struct


def checksum(data: bytes) -> int:
    """Ones'-complement 16-bit checksum over big-endian network-order bytes."""
    if len(data) & 1:
        data += b"\x00"
    total = 0
    for i in range(0, len(data), 2):
        total += (data[i] << 8) | data[i + 1]
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def build_frame(src, dst, sport, dport, seq, ack, tsval, ttl, ts_ok, md5,
                md5_bytes, payload):
    """Builds one IPv4+TCP frame with explicit byte layout (network order)."""
    options = b""
    if ts_ok:
        options += bytes([1, 1, 8, 10]) + struct.pack("!II", tsval, 0)
    if md5:
        options += bytes([19, 18]) + md5_bytes + bytes([1, 1])
    data_offset = ((20 + len(options)) // 4) << 4
    tcp = struct.pack("!HHIIBBHHH", sport, dport, seq, ack, data_offset, 0x18,
                      502, 0, 0) + options + payload
    pseudo = src + dst + bytes([0, 6]) + struct.pack("!H", len(tcp))
    tcp = tcp[:16] + struct.pack("!H", checksum(pseudo + tcp)) + tcp[18:]
    total = 20 + len(tcp)
    ip = struct.pack("!BBHHHBBH", 0x45, 0, total, 0, 0x4000, ttl, 6, 0) + src + dst
    ip = ip[:10] + struct.pack("!H", checksum(ip)) + ip[12:]
    return ip + tcp


MD5_00_0F = bytes(range(0x00, 0x10))
MD5_10_1F = bytes(range(0x10, 0x20))
BASE = dict(src=bytes([0x0A, 0x01, 0x02, 0x03]), dst=bytes([0x0A, 0x04, 0x05, 0x06]),
            sport=40001, dport=443, seq=0xFFFFFFEB, ack=0x11223344, tsval=0,
            ttl=64, ts_ok=True, md5=True, md5_bytes=MD5_00_0F)

VECTORS = [
    ("GOLDEN_PLAIN",
     build_frame(bytes([192, 0, 2, 10]), bytes([198, 51, 100, 20]), 12345, 8443,
                 0x01020304, 0x0A0B0C0D, 0, 57, False, False, b"", b"abc")),
    ("GOLDEN_TS",
     build_frame(bytes([10, 0, 0, 1]), bytes([10, 0, 0, 2]), 40000, 443,
                 0x01020304, 0x0A0B0C0D, 0xFFFFFF00, 7, True, False, b"", b"hello")),
    ("GOLDEN_MD5",
     build_frame(bytes([203, 0, 113, 9]), bytes([203, 0, 113, 10]), 1, 65535,
                 0xAABBCCDD, 0x11223344, 0, 255, False, True, MD5_00_0F, b"\xff")),
    ("GOLDEN_TS_MD5",
     build_frame(bytes([172, 16, 0, 1]), bytes([172, 16, 0, 2]), 5555, 80,
                 0x12345678, 0x9ABCDEF0, 0x0BADF00D, 64, True, True, MD5_10_1F,
                 bytes(range(64)))),
    ("GOLDEN_ZERO_PAYLOAD",
     build_frame(bytes([10, 0, 0, 1]), bytes([10, 0, 0, 2]), 40000, 443, 5,
                 0x0A0B0C0D, 1000, 64, True, False, b"", b"")),
    ("GOLDEN_PLAN_FRAME", build_frame(payload=b"abc", **BASE)),
    ("GOLDEN_FAKE_FRAME0", build_frame(payload=b"AHOV", **BASE)),
]


def main():
    for name, frame in VECTORS:
        digest = hashlib.sha256(frame).hexdigest()
        print(f"{name} bytes={len(frame)} sha256={digest}")
        print(f"  hex={frame.hex()}")


if __name__ == "__main__":
    main()
