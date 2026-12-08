#!/usr/bin/env python3
import hashlib
import hmac
import re
import struct
import sys

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

V1 = 0x00000001
V2 = 0x6B3343CF
D29 = 0xFF00001D
SALTS = {
    V1: bytes.fromhex("38762cf7f55934b34d179ae6a4c80cadccbb7f0a"),
    V2: bytes.fromhex("0dede3def700a6db819381be6e269dcbf9bd2ed9"),
    D29: bytes.fromhex("afbfec289993d24c9e9786f19c6111e04390a899"),
}


def hkdf_extract(salt, ikm):
    return hmac.new(salt, ikm, hashlib.sha256).digest()


def hkdf_expand_label(secret, label, length):
    full = b"tls13 " + label.encode()
    info = struct.pack(">HB", length, len(full)) + full + b"\x00"
    out, t, i = b"", b"", 1
    while len(out) < length:
        t = hmac.new(secret, t + info + bytes([i]), hashlib.sha256).digest()
        out += t
        i += 1
    return out[:length]


def keys(version, dcid, label="client in"):
    initial = hkdf_extract(SALTS[version], dcid)
    client = hkdf_expand_label(initial, label, 32)
    p = "quicv2 " if version == V2 else "quic "
    return (hkdf_expand_label(client, p + "key", 16), hkdf_expand_label(client, p + "iv", 12),
            hkdf_expand_label(client, p + "hp", 16))


def hp_mask(hp, sample):
    e = Cipher(algorithms.AES(hp), modes.ECB()).encryptor()
    return e.update(sample) + e.finalize()


def varint(v):
    if v < 64:
        return bytes([v])
    if v < 16384:
        return struct.pack(">H", 0x4000 | v)
    return struct.pack(">I", 0x80000000 | v)


def read_varint(d, p):
    if p >= len(d):
        raise ValueError
    n = 1 << (d[p] >> 6)
    if p + n > len(d):
        raise ValueError
    v = d[p] & 0x3F
    for i in range(1, n):
        v = v << 8 | d[p + i]
    return v, p + n


def initial_type(version):
    return 1 if version == V2 else 0


def seal(version, dcid, scid, token, pn, plain, pad_to=0, kdcid=None, label="client in"):
    key, iv, hp = keys(version, dcid if kdcid is None else kdcid, label)
    first = 0xC0 | initial_type(version) << 4 | 3
    head = bytes([first]) + struct.pack(">I", version) + bytes([len(dcid)]) + dcid + bytes([len(scid)]) + scid
    head += varint(len(token)) + token
    base = len(head) + 2 + 4 + 16
    if pad_to > base + len(plain):
        plain = plain + b"\x00" * (pad_to - base - len(plain))
    length = 4 + len(plain) + 16
    head += struct.pack(">H", 0x4000 | length)
    pn_off = len(head)
    head += struct.pack(">I", pn)
    nonce = bytes(a ^ b for a, b in zip(iv, (b"\x00" * 4 + struct.pack(">Q", pn))))
    ct = AESGCM(key).encrypt(nonce, plain, head)
    pkt = bytearray(head + ct)
    mask = hp_mask(hp, bytes(pkt[pn_off + 4:pn_off + 20]))
    pkt[0] ^= mask[0] & 0x0F
    for i in range(4):
        pkt[pn_off + i] ^= mask[1 + i]
    return bytes(pkt)


def open_initial(d):
    try:
        if len(d) < 7 or not d[0] & 0x80:
            return None
        version = struct.unpack(">I", d[1:5])[0]
        if version not in SALTS or (d[0] >> 4) & 3 != initial_type(version):
            return None
        p = 5
        dl = d[p]
        dcid = d[p + 1:p + 1 + dl]
        p += 1 + dl
        sl = d[p]
        scid = d[p + 1:p + 1 + sl]
        p += 1 + sl
        tl, p = read_varint(d, p)
        p += tl
        length, p = read_varint(d, p)
        if p + length > len(d) or length < 20:
            return None
        key, iv, hp = keys(version, dcid)
        mask = hp_mask(hp, d[p + 4:p + 20])
        first = d[0] ^ (mask[0] & 0x0F)
        pnl = (first & 3) + 1
        hdr = bytearray(d[:p + pnl])
        hdr[0] = first
        pn = 0
        for i in range(pnl):
            hdr[p + i] ^= mask[1 + i]
            pn = pn << 8 | hdr[p + i]
        nonce = bytes(a ^ b for a, b in zip(iv, (b"\x00" * 4 + struct.pack(">Q", pn))))
        plain = AESGCM(key).decrypt(nonce, d[p + pnl:p + length], bytes(hdr))
        return {"version": version, "dcid": dcid, "scid": scid, "token_len": tl, "pn": pn, "plain": plain,
                "len": p + length}
    except Exception:
        return None


def crypto_frames(plain):
    out, p = [], 0
    while p < len(plain):
        t = plain[p]
        p += 1
        if t in (0, 1):
            continue
        if t in (2, 3):
            _, p = read_varint(plain, p)
            _, p = read_varint(plain, p)
            c, p = read_varint(plain, p)
            _, p = read_varint(plain, p)
            for _i in range(c):
                _, p = read_varint(plain, p)
                _, p = read_varint(plain, p)
            if t == 3:
                for _i in range(3):
                    _, p = read_varint(plain, p)
            continue
        if t != 6:
            break
        off, p = read_varint(plain, p)
        ln, p = read_varint(plain, p)
        out.append((off, plain[p:p + ln]))
        p += ln
    return out


def hello_sni(hs):
    if len(hs) < 4 or hs[0] != 1:
        return None
    n = int.from_bytes(hs[1:4], "big")
    if len(hs) < 4 + n:
        return None
    b = hs[4:4 + n]
    p = 34
    p += 1 + b[p]
    p += 2 + int.from_bytes(b[p:p + 2], "big")
    p += 1 + b[p]
    end = p + 2 + int.from_bytes(b[p:p + 2], "big")
    p += 2
    while p + 4 <= end:
        t = int.from_bytes(b[p:p + 2], "big")
        ln = int.from_bytes(b[p + 2:p + 4], "big")
        if t == 0:
            nl = int.from_bytes(b[p + 7:p + 9], "big")
            return b[p + 9:p + 9 + nl].decode("latin-1")
        p += 4 + ln
    return ""


def ext(t, body):
    return struct.pack(">HH", t, len(body)) + body


def client_hello(sni, pq=False):
    name = sni.encode()
    sn = struct.pack(">BH", 0, len(name)) + name
    sn_ext = ext(0, struct.pack(">H", len(sn)) + sn)
    shares = b""
    if pq:
        shares += struct.pack(">HH", 0x11EC, 1216) + bytes((i * 7 + 3) & 0xFF for i in range(1216))
    shares += struct.pack(">HH", 0x001D, 32) + bytes(range(32))
    ks_ext = ext(0x33, struct.pack(">H", len(shares)) + shares)
    groups = b"\x11\xec\x00\x1d\x00\x17" if pq else b"\x00\x1d\x00\x17"
    rest = ext(0x2B, b"\x02\x03\x04")
    rest += ext(0x0A, struct.pack(">H", len(groups)) + groups)
    rest += ext(0x0D, b"\x00\x06\x04\x03\x08\x04\x04\x01")
    rest += ext(0x10, b"\x00\x03\x02h3")
    rest += ext(0x39, b"\x01\x04\x80\x00\x75\x30\x04\x04\x80\x10\x00\x00\x0f\x08" + bytes(range(8)))
    exts = (ks_ext + sn_ext + rest) if pq else (sn_ext + ks_ext + rest)
    body = b"\x03\x03" + bytes(range(0x40, 0x60)) + b"\x00" + b"\x00\x06\x13\x01\x13\x02\x13\x03" + b"\x01\x00"
    body += struct.pack(">H", len(exts)) + exts
    return b"\x01" + struct.pack(">I", len(body))[1:] + body


DCID = bytes.fromhex("5a0e1f7c33a1d2b9")
SCID = bytes.fromhex("c4d1e2f3a5b6c7d8")


def server_initial(version, odcid, dcid, scid, plain, label="server in"):
    return seal(version, dcid, scid, b"", 0, plain, 0, odcid, label)


def server_hello_plain():
    sh = b"\x02\x00\x00\x26\x03\x03" + bytes(range(0xA0, 0xC0)) + b"\x00\x13\x01\x00\x00\x00"
    return b"\x02\x00\x00\x00\x00" + b"\x06\x00" + varint(len(sh)) + sh


def initials(sni, pq=False, size=1200, chunk=1100, dcid=DCID, token=b""):
    hs = client_hello(sni, pq)
    out, off, pn = [], 0, 0
    while off < len(hs):
        part = hs[off:off + chunk]
        frame = b"\x06" + varint(off) + varint(len(part)) + part
        out.append(seal(V1, dcid, SCID, token, pn, frame, size))
        off += len(part)
        pn += 1
    return out


def rfc_array(path, name):
    src = open(path).read()
    m = re.search(r"%s\[\d+\] = \{([^}]*)\}" % re.escape(name), src)
    return bytes(int(x, 16) for x in re.findall(r"0x([0-9a-fA-F]{2})", m.group(1)))


def selftest(path):
    crypto = rfc_array(path, "rfc_v1_crypto")
    want = rfc_array(path, "rfc_v1_packet")
    got = seal(V1, bytes.fromhex("8394c8f03e515708"), b"", b"", 2, crypto, 1200)
    o = open_initial(want)
    ok = got == want and o is not None and o["pn"] == 2 and o["plain"].rstrip(b"\x00") == crypto
    ok = ok and hello_sni(crypto_frames(o["plain"])[0][1]) == "example.com"
    return "OK" if ok else "BAD"


def main():
    cmd = sys.argv[1]
    if cmd == "selftest":
        print(selftest(sys.argv[2]))
    elif cmd == "gen":
        sni, kind = sys.argv[2], sys.argv[3]
        size = int(sys.argv[4]) if len(sys.argv) > 4 else 1200
        chunk = int(sys.argv[5]) if len(sys.argv) > 5 else 1100
        for d in initials(sni, kind == "pq", size, chunk):
            print(d.hex())


if __name__ == "__main__":
    main()
