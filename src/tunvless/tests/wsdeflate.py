#!/usr/bin/env python3
import socket, struct, sys, threading, zlib


def addr(s):
    h, p = s.rsplit(":", 1)
    return h, int(p)


def head(f):
    b = b""
    while not b.endswith(b"\r\n\r\n"):
        d = f.read(1)
        if not d:
            raise OSError("EOF in the head")
        b += d
    return b


def exact(f, n):
    b = f.read(n)
    if len(b) != n:
        raise OSError("EOF in a frame")
    return b


def frame(op, body, fin=1, rsv1=0):
    n = len(body)
    ln = bytes([n]) if n < 126 else b"\x7e" + struct.pack(">H", n) if n < 65536 else b"\x7f" + struct.pack(">Q", n)
    return bytes([fin << 7 | rsv1 << 6 | op]) + ln + body


def pump(src, dst):
    try:
        while d := src.read1(65536):
            dst.sendall(d)
    except OSError:
        pass
    try:
        dst.shutdown(socket.SHUT_WR)
    except OSError:
        pass


def down(f, c, n):
    z = zlib.compressobj(6, zlib.DEFLATED, -15)
    seen = packed = plain = wire = 0
    try:
        while True:
            h = exact(f, 2)
            if h[0] & 0x70 or h[1] & 0x80:
                raise OSError("the server sent %02x %02x" % (h[0], h[1]))
            size = h[1] & 0x7F
            if size > 125:
                size = struct.unpack(">H" if size == 126 else ">Q", exact(f, 2 if size == 126 else 8))[0]
            body = exact(f, size)
            if h[0] != 0x82:
                c.sendall(h[:1] + frame(0, body)[1:])
                continue
            seen += 1
            if seen % 8 == 0:
                c.sendall(frame(2, body))
                continue
            m = (z.compress(body) + z.flush(zlib.Z_SYNC_FLUSH))[:-4]
            packed += 1
            plain += len(body)
            wire += len(m)
            if seen % 3 == 0 and len(m) > 1:
                k = len(m) // 2
                c.sendall(frame(2, m[:k], 0, 1) + frame(9, b"mid") + frame(0, m[k:]))
            else:
                c.sendall(frame(2, m, 1, 1))
    except OSError as e:
        print("connection %d: %d messages, %d packed, %d B in %d B, end: %s" % (n, seen, packed, plain, wire, e), flush=True)
    try:
        c.shutdown(socket.SHUT_WR)
    except OSError:
        pass


def serve(c, n):
    u = socket.create_connection(addr(sys.argv[2]), 10)
    u.settimeout(None)
    for s in (c, u):
        s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    cf, uf = c.makefile("rb"), u.makefile("rb")
    try:
        ask = head(cf)
        u.sendall(ask)
        ans = head(uf)
        if b"permessage-deflate" not in ask or b" 101 " not in ans.split(b"\r\n")[0]:
            raise OSError("no offer or no 101")
        c.sendall(ans[:-2] + b"Sec-WebSocket-Extensions: permessage-deflate\r\n\r\n")
    except OSError as e:
        print("connection %d: %s" % (n, e), flush=True)
        c.close()
        u.close()
        return
    t = threading.Thread(target=down, args=(uf, c, n), daemon=True)
    t.start()
    pump(cf, u)
    t.join()
    c.close()
    u.close()


ls = socket.create_server(addr(sys.argv[1]), backlog=512)
k = 0
while True:
    s, _ = ls.accept()
    k += 1
    threading.Thread(target=serve, args=(s, k), daemon=True).start()
