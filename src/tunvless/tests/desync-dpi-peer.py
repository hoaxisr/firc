#!/usr/bin/env python3
import os
import socket
import ssl
import struct
import sys
import threading
import time


def udp_main(args):
    import hashlib
    import os
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    import quicinit as qi

    ip, port = args[0], int(args[1])
    mode, dpi_sni = "plain", None
    if len(args) > 2:
        mode = args[2].lstrip("-")
    if mode == "quic-dpi":
        dpi_sni = args[3]
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.IPPROTO_IP, getattr(socket, "IP_RECVTTL", 12), 1)
    s.bind((ip, port))
    print("READY", flush=True)
    bad, crypto, refused = {}, {}, set()

    def unreach(addr, n):
        inner = struct.pack(">BBHHHBBH4s4s", 0x45, 0, 20 + 8 + n, 0, 0, 64, 17, 0, socket.inet_aton(addr[0]),
                            socket.inet_aton(ip)) + struct.pack(">HHHH", addr[1], port, 8 + n, 0)
        msg = struct.pack(">BBHI", 3, 3, 0, 0) + inner
        t = sum(struct.unpack(">%dH" % (len(msg) // 2), msg))
        while t >> 16:
            t = (t & 0xFFFF) + (t >> 16)
        msg = msg[:2] + struct.pack(">H", ~t & 0xFFFF) + msg[4:]
        r = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP)
        r.sendto(msg, (addr[0], 0))
        r.close()
    while True:
        data, anc, _f, addr = s.recvmsg(65535, socket.CMSG_SPACE(4))
        t = time.time()
        ttl = -1
        for lvl, typ, val in anc:
            if lvl == socket.IPPROTO_IP and typ == socket.IP_TTL:
                ttl = struct.unpack("i", val[:4])[0]
        h = hashlib.sha256(data).hexdigest()[:16]
        o = qi.open_initial(data)
        if o is None:
            bad[addr] = t
            print("RAW %d len=%d ttl=%d h=%s t=%.6f" % (addr[1], len(data), ttl, h, t), flush=True)
            continue
        frames = qi.crypto_frames(o["plain"])
        if ttl < 4:
            print("FAKE %d len=%d ttl=%d h=%s t=%.6f" % (addr[1], len(data), ttl, h, t), flush=True)
            continue
        print("INIT %d len=%d ttl=%d frames=%d h=%s t=%.6f" % (addr[1], len(data), ttl, len(frames), h, t), flush=True)
        buf = crypto.setdefault(addr, {})
        for off, b in frames:
            for i, c in enumerate(b):
                buf[off + i] = c
        n = 0
        while n in buf:
            n += 1
        sni = qi.hello_sni(bytes(buf[i] for i in range(n)))
        if sni is None:
            continue
        if dpi_sni is not None and sni == dpi_sni and not (addr in bad and t - bad[addr] <= 0.1):
            print("DROP %d sni=%s" % (addr[1], sni), flush=True)
            continue
        if mode == "silent":
            continue
        if mode == "icmp-once" and addr not in refused:
            refused.add(addr)
            unreach(addr, len(data))
            print("ICMP %d sni=%s" % (addr[1], sni), flush=True)
            continue
        if mode == "retry":
            reply = b"\xf0" + struct.pack(">I", qi.V1) + b"\x08" + bytes(8) + b"\x08" + bytes(8) + b"retry-token" + bytes(16)
        else:
            reply = b"srv:" + sni.encode()
        s.sendto(reply, addr)
        print("ANSWER %d sni=%s" % (addr[1], sni), flush=True)


if sys.argv[1] == "--udp":
    udp_main(sys.argv[2:])
    sys.exit(0)

ip, port, cert, key, mode = sys.argv[1], int(sys.argv[2]), sys.argv[3], sys.argv[4], sys.argv[5]
iface = sys.argv[6] if len(sys.argv) > 6 else None
client_ip = sys.argv[7] if len(sys.argv) > 7 else None

ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain(cert, key)

segs = {}
seg_lock = threading.Lock()
stop = threading.Event()


def capture():
    s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0003))
    s.bind((iface, 0))
    s.settimeout(0.3)
    cip = socket.inet_aton(client_ip)
    while not stop.is_set():
        try:
            data = s.recv(65535)
        except socket.timeout:
            continue
        if len(data) < 14 + 20 or data[12:14] != b"\x08\x00":
            continue
        pkt = data[14:]
        ihl = (pkt[0] & 0x0F) * 4
        if pkt[9] != 6 or len(pkt) < ihl + 20 or pkt[12:16] != cip:
            continue
        tcp = pkt[ihl:]
        doff = (tcp[12] >> 4) * 4
        if len(tcp) < doff:
            continue
        sport = struct.unpack("!H", tcp[0:2])[0]
        if len(tcp) - doff > 0:
            with seg_lock:
                segs[sport] = segs.get(sport, 0) + 1
    s.close()


def echo_tls(c):
    try:
        t = ctx.wrap_socket(c, server_side=True)
        while True:
            d = t.recv(65536)
            if not d:
                break
            t.sendall(d)
    except Exception:
        pass


def echo_plain(c):
    try:
        while True:
            d = c.recv(65536)
            if not d:
                break
            c.sendall(d)
    except Exception:
        pass


def greet_plain(c):
    try:
        c.sendall(b"HELLO\n")
        while True:
            d = c.recv(65536)
            if not d:
                break
            c.sendall(d)
    except Exception:
        pass


def send_alert(c):
    try:
        c.recv(65536)
    except Exception:
        pass
    try:
        c.sendall(b"\x15\x03\x03\x00\x02\x02\x28")
    except Exception:
        pass
    time.sleep(0.5)


def reset(c):
    try:
        c.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
    except Exception:
        pass
    c.close()


def dpi(c):
    cport = c.getpeername()[1]
    time.sleep(0.7)
    with seg_lock:
        n = segs.get(cport, 0)
    if n >= 2:
        echo_tls(c)
    else:
        reset(c)


def rstall(c):
    time.sleep(0.8)
    reset(c)


def finclose(c):
    c.settimeout(0.9)
    try:
        c.recv(65536)
    except Exception:
        pass
    try:
        c.shutdown(socket.SHUT_WR)
    except Exception:
        pass
    c.setblocking(False)
    for _ in range(16):
        try:
            if not c.recv(65536):
                break
        except Exception:
            break
    c.close()


def holdfin(c):
    try:
        c.shutdown(socket.SHUT_WR)
    except Exception:
        pass
    time.sleep(1.2)
    c.close()


def rst1echo(c, n, k=1):
    if n <= k:
        time.sleep(0.5)
        reset(c)
        return
    c.settimeout(3.0)
    try:
        while True:
            d = c.recv(65536)
            if not d:
                break
            c.sendall(d)
    except Exception:
        pass


def rstcap(c):
    cport = c.getpeername()[1]
    time.sleep(0.9)
    with seg_lock:
        n = segs.get(cport, 0)
    if n == 1:
        print("PLAIN1 %d" % cport, flush=True)
    reset(c)


def rstgate(c):
    c.settimeout(10)
    try:
        if c.recv(1, socket.MSG_PEEK):
            print("DATA", flush=True)
    except Exception:
        pass
    gate = os.environ.get("DSY_GATE", "")
    end = time.time() + 20
    while gate and not os.path.exists(gate) and time.time() < end:
        time.sleep(0.05)
    time.sleep(2.5)
    reset(c)


def handle(c, n):
    print("ACCEPT %d" % n, flush=True)
    try:
        if mode == "dpi":
            dpi(c)
        elif mode == "rstall":
            rstall(c)
        elif mode == "finclose":
            finclose(c)
        elif mode == "holdfin":
            holdfin(c)
        elif mode == "rst1echo":
            rst1echo(c, n)
        elif mode == "rst2echo":
            rst1echo(c, n, 2)
        elif mode == "rstcap":
            rstcap(c)
        elif mode == "rstgate":
            rstgate(c)
        elif mode == "alert":
            send_alert(c)
        elif mode == "greet":
            greet_plain(c)
        elif mode == "plain":
            echo_plain(c)
        else:
            echo_tls(c)
    finally:
        try:
            c.close()
        except Exception:
            pass


def main():
    if mode in ("dpi", "rstcap"):
        threading.Thread(target=capture, daemon=True).start()
        time.sleep(0.2)
    fam = socket.AF_INET6 if ":" in ip else socket.AF_INET
    srv = socket.socket(fam, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((ip, port))
    srv.listen(16)
    print("READY", flush=True)
    n = 0
    while True:
        c, _ = srv.accept()
        n += 1
        threading.Thread(target=handle, args=(c, n), daemon=True).start()


if __name__ == "__main__":
    main()
