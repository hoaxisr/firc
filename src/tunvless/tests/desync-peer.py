#!/usr/bin/env python3
import json
import socket
import struct
import sys
import threading
import time


def parse_tcp_options(opt):
    ts = None
    md5 = False
    i = 0
    while i < len(opt):
        k = opt[i]
        if k == 0:
            break
        if k == 1:
            i += 1
            continue
        if i + 1 >= len(opt):
            break
        ln = opt[i + 1]
        if ln < 2 or i + ln > len(opt):
            break
        if k == 8 and ln == 10:
            ts = struct.unpack("!I", opt[i + 2 : i + 6])[0]
        if k == 19:
            md5 = True
        i += ln
    return ts, md5


def capture(iface, client_ip, stop, segs, isn, empty):
    s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0003))
    s.bind((iface, 0))
    s.settimeout(0.3)
    cip = socket.inet_aton(client_ip)
    while not stop.is_set():
        try:
            data = s.recv(65535)
        except socket.timeout:
            continue
        if len(data) < 14 + 20:
            continue
        eth = data[12:14]
        if eth != b"\x08\x00":
            continue
        ip = data[14:]
        ihl = (ip[0] & 0x0F) * 4
        if ip[9] != 6 or len(ip) < ihl + 20:
            continue
        if ip[12:16] != cip:
            continue
        tcp = ip[ihl:]
        doff = (tcp[12] >> 4) * 4
        if len(tcp) < doff:
            continue
        seq = struct.unpack("!I", tcp[4:8])[0]
        flags = tcp[13]
        opt = tcp[20:doff]
        payload = tcp[doff:]
        if flags & 0x02 and not payload:
            isn[0] = seq
            continue
        base = isn[0]
        rel = None if base is None else (seq - base - 1) & 0xFFFFFFFF
        if len(payload) == 0:
            empty.append({"rel": rel, "ttl": ip[8], "after": len(segs)})
            continue
        ts, md5 = parse_tcp_options(opt)
        segs.append(
            {
                "rel": rel,
                "len": len(payload),
                "ts": ts,
                "id": struct.unpack("!H", ip[4:6])[0],
                "win": struct.unpack("!H", tcp[14:16])[0],
                "md5": md5,
                "push": flags & 8,
                "head": payload[:4].hex(),
            }
        )
    s.close()


def serve(listen_ip, port, expect, app, ready):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((listen_ip, port))
    s.listen(1)
    ready.set()
    s.settimeout(5.0)
    try:
        c, _ = s.accept()
    except socket.timeout:
        s.close()
        return
    c.settimeout(3.0)
    buf = b""
    deadline = time.time() + 3.0
    while len(buf) < expect and time.time() < deadline:
        try:
            d = c.recv(65535)
        except socket.timeout:
            break
        if not d:
            break
        buf += d
    app.append(buf)
    try:
        c.sendall(b"\x15\x03\x03\x00\x00")
    except OSError:
        pass
    time.sleep(0.3)
    c.close()
    s.close()


def main():
    iface = sys.argv[1]
    listen_ip = sys.argv[2]
    port = int(sys.argv[3])
    client_ip = sys.argv[4]
    expect = int(sys.argv[5])
    out = sys.argv[6]

    segs = []
    empty = []
    app = []
    isn = [None]
    stop = threading.Event()
    ready = threading.Event()
    ct = threading.Thread(target=capture, args=(iface, client_ip, stop, segs, isn, empty))
    ct.start()
    time.sleep(0.2)
    st = threading.Thread(target=serve, args=(listen_ip, port, expect, app, ready))
    st.start()
    ready.wait(2.0)
    print("READY", flush=True)
    st.join(8.0)
    time.sleep(1.1)
    stop.set()
    ct.join(2.0)

    appbytes = app[0] if app else b""
    result = {
        "app_len": len(appbytes),
        "app_hex": appbytes.hex(),
        "segs": segs,
        "empty": empty,
    }
    with open(out, "w") as f:
        json.dump(result, f)


if __name__ == "__main__":
    main()
