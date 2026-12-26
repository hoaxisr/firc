import json
import signal
import socket
import struct
import sys


def frames(iface, path):
    s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3))
    s.setsockopt(socket.SOL_SOCKET, 35, 1)
    s.bind((iface, 0))
    s.settimeout(0.2)
    seen, stop = [], []
    signal.signal(signal.SIGTERM, lambda *_: stop.append(1))
    print("READY", flush=True)
    while not stop:
        try:
            b, told, _, _ = s.recvmsg(65535, 64)
        except socket.timeout:
            continue
        if len(b) < 54 or b[12:14] != b"\x08\x00" or b[23] != 6:
            continue
        ip = b[14:14 + struct.unpack(">H", b[16:18])[0]]
        t = ip[(ip[0] & 15) * 4:]
        n = (t[12] >> 4) * 4
        sport, dport, seq, ack = struct.unpack(">HHII", t[:12])
        o, opts = t[20:n], {}
        while o and o[0]:
            size = 1 if o[0] == 1 else o[1]
            if o[0] != 1:
                opts[o[0]] = o[2:size].hex()
            o = o[size:]
        sec, ns = struct.unpack("@ll", told[0][2])
        seen.append({"at": sec * 1000 + ns / 1e6, "up": dport == 443, "sport": sport, "seq": seq, "ack": ack, "flags": t[13], "win": struct.unpack(">H", t[14:16])[0],
                     "urp": struct.unpack(">H", t[18:20])[0], "ttl": ip[8], "opts": opts, "data": t[n:].hex()})
    json.dump(seen, open(path, "w"))


def serve(want, reply, path):
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("0.0.0.0", 443))
    s.listen(4)
    s.settimeout(8)
    print("READY", flush=True)
    got = b""
    try:
        c, _ = s.accept()
        c.settimeout(3)
        while len(got) < want:
            b = c.recv(4096)
            if not b:
                break
            got += b
        c.settimeout(0.3)
        try:
            got += c.recv(4096)
        except socket.timeout:
            pass
        c.settimeout(5)
        c.sendall(b"r" * reply)
        c.recv(1)
    except OSError as e:
        print(e, flush=True)
    open(path, "w").write(got.hex())


if sys.argv[1] == "sniff":
    frames(sys.argv[2], sys.argv[3])
else:
    serve(int(sys.argv[2]), int(sys.argv[3]), sys.argv[4])
