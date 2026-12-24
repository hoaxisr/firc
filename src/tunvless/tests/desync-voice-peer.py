#!/usr/bin/env python3
import os
import socket
import struct
import sys
import time

COOKIE = b"\x21\x12\xa4\x42"


def asks(d):
    if len(d) == 74 and d[:4] == b"\x00\x01\x00\x46":
        return "discord"
    if len(d) >= 20 and d[4:8] == COOKIE and d[8:] != b"voice-check!":
        return "stun"
    return None


def answer(kind, d, addr, error):
    if kind == "discord":
        return b"\x00\x02\x00\x46" + d[4:8] + addr[0].encode().ljust(64, b"\x00") + struct.pack(">H", addr[1])
    return (b"\x01\x11" if error else b"\x01\x01") + b"\x00\x00" + d[4:20]


def serve(ip, port, mode, exempt=""):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind((ip, port))
    print("READY", flush=True)
    first, cut = {}, set()
    while True:
        d, a = s.recvfrom(4096)
        kind = asks(d)
        print("GOT %s %d len=%d %s" % (a[0], a[1], len(d), kind or "other"), flush=True)
        if a in cut:
            print("LOST %d" % a[1], flush=True)
            continue
        first.setdefault(a, d)
        if a[0] != exempt and mode != "error" and kind and (mode == "dead" or first[a] == d or mode == "small" and len(first[a]) != 20):
            cut.add(a)
            print("CUT %d" % a[1], flush=True)
            continue
        if kind:
            if mode == "slow":
                time.sleep(0.2)
            s.sendto(answer(kind, d, a, mode == "error"), a)
            s.sendto(b"ECHO %d after" % a[1], a)
        elif len(d) < 100 and d[4:8] != COOKIE:
            s.sendto(b"ECHO %d %s" % (a[1], d), a)


def call(ip, port, kind, *steps):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.connect((ip, port))
    tags = []
    for step in steps:
        k, v = step.split("=", 1)
        if k == "ask":
            tag = os.urandom(12)
            tags.append(tag)
            s.send(b"\x00\x01\x00\x46" + tag[:4] + bytes(66) if kind == "discord" else b"\x00\x01\x00\x00" + COOKIE + tag)
        elif k == "say":
            s.send(v.encode())
        elif k == "sleep":
            time.sleep(float(v))
        elif k == "recv":
            s.settimeout(float(v))
            t0 = time.monotonic()
            try:
                r = s.recv(4096)
            except ConnectionRefusedError:
                print("REFUSED", flush=True)
                continue
            except socket.timeout:
                print("TIMEOUT", flush=True)
                continue
            if r[:4] == b"ECHO":
                print(r.decode(), flush=True)
            elif kind == "discord" and len(r) == 74 and r[:4] == b"\x00\x02\x00\x46" and r[4:8] in [t[:4] for t in tags]:
                print("ANSWER %s %d" % (r[8:72].rstrip(b"\x00").decode(), struct.unpack(">H", r[72:])[0]), flush=True)
            elif kind == "stun" and r[4:8] == COOKIE and r[8:20] in tags:
                print("ANSWER %s" % r[:2].hex(), flush=True)
            else:
                print("STRANGE %s" % r.hex(), flush=True)


if sys.argv[1] == "serve":
    serve(sys.argv[2], int(sys.argv[3]), sys.argv[4], *sys.argv[5:6])
else:
    call(sys.argv[2], int(sys.argv[3]), sys.argv[4], *sys.argv[5:])
