#!/usr/bin/env python3
import hashlib
import os
import select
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
    bad, crypto, refused, lost, passed = {}, {}, set(), set(), set()
    exempt = os.environ.get("DSY_EXEMPT", "")
    rules = dict(r.split("=", 1) for r in os.environ.get("DSY_NAMES", "").split(",") if "=" in r)
    probe_rule = os.environ.get("DSY_PROBE", "")
    qhello = os.environ.get("DSY_QHELLO", "")
    first = os.environ.get("DSY_FIRST", "")
    hold = int(os.environ.get("DSY_HOLD_MS", "0")) / 1000
    seen, last = {}, {}

    def answer(data, addr):
        if hold:
            threading.Timer(hold, s.sendto, (data, addr)).start()
        else:
            s.sendto(data, addr)

    def qverdict(name, src, probe):
        if src == exempt:
            return "answer"
        if probe_rule and probe:
            return probe_rule
        rule = rules.get(name)
        if rule is None:
            return "answer"
        if rule in ("silent-all", "junk"):
            return "silent" if rule == "silent-all" else "junk"
        seen[name] = seen.get(name, 0) + 1
        if rule.startswith("silent-first:"):
            return "silent" if seen[name] <= int(rule.split(":", 1)[1]) else "answer"
        return "answer"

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
        print("SEEN %s %d h=%s" % (addr[0], addr[1], h), flush=True)
        if t - last.get(addr, t) > 1:
            lost.discard(addr)
            passed.discard(addr)
        last[addr] = t
        if addr in lost:
            print("LOST %d" % addr[1], flush=True)
            continue
        o = qi.open_initial(data)
        if o is None:
            bad[addr] = t
            print("RAW %d len=%d ttl=%d h=%s t=%.6f" % (addr[1], len(data), ttl, h, t), flush=True)
            continue
        frames = qi.crypto_frames(o["plain"])
        if ttl < 4:
            print("FAKE %d len=%d ttl=%d h=%s t=%.6f" % (addr[1], len(data), ttl, h, t), flush=True)
            if mode == "answers-fakes":
                s.sendto(qi.server_initial(o["version"], o["dcid"], o["scid"], bytes(8), qi.server_hello_plain()), addr)
                print("FAKED %d" % addr[1], flush=True)
            continue
        print("INIT %d len=%d ttl=%d frames=%d h=%s t=%.6f" % (addr[1], len(data), ttl, len(frames), h, t), flush=True)
        buf = crypto.setdefault((addr, o["dcid"]), {})
        for off, b in frames:
            for i, c in enumerate(b):
                buf[off + i] = c
        n = 0
        while n in buf:
            n += 1
        hs = bytes(buf[i] for i in range(n))
        sni = qi.hello_sni(hs)
        if sni is None:
            continue
        if sni == "www.google.com":
            passed.add(addr)
            crypto.pop((addr, o["dcid"]))
            print("DECOY %d" % addr[1], flush=True)
            continue
        probe = len(hs) >= 38 and hs[6:38] != bytes(range(0x40, 0x60))
        if probe:
            print("PROBE %d tok=%d len=%d" % (addr[1], o["token_len"], len(data)), flush=True)
        elif o["token_len"]:
            print("TOKEN %d tok=%d src=%s" % (addr[1], o["token_len"], addr[0]), flush=True)
        if rules or exempt or probe_rule:
            v = qverdict(sni, addr[0], probe)
            if v == "silent":
                print("SILENT %d sni=%s" % (addr[1], sni), flush=True)
                continue
            if v == "icmp":
                unreach(addr, len(data))
                print("ICMP %d sni=%s" % (addr[1], sni), flush=True)
                continue
            if v == "junk":
                s.sendto(("srv:%s from %s" % (sni, addr[0])).encode(), addr)
                s.sendto(qi.server_initial(o["version"], o["dcid"], o["scid"], bytes(8), qi.server_hello_plain(),
                                           "client in"), addr)
                print("JUNK %d sni=%s" % (addr[1], sni), flush=True)
                continue
        if dpi_sni is not None and sni == dpi_sni and not (addr in bad and t - bad[addr] <= 0.1) and not (first and addr in passed):
            lost.add(addr)
            print("DROP %d sni=%s" % (addr[1], sni), flush=True)
            continue
        bad.pop(addr, None)
        if mode in ("silent", "answers-fakes"):
            continue
        if mode == "icmp-once" and addr[0] not in refused:
            refused.add(addr[0])
            unreach(addr, len(data))
            print("ICMP %d sni=%s" % (addr[1], sni), flush=True)
            continue
        if mode == "retry":
            reply = b"\xf0" + struct.pack(">I", qi.V1) + bytes([len(o["scid"])]) + o["scid"] + b"\x08" + bytes(8) + b"retry-token" + bytes(16)
        else:
            reply = ("srv:%s from %s" % (sni, addr[0])).encode()
        answer(reply, addr)
        if qhello and mode != "retry":
            answer(qi.server_initial(o["version"], o["dcid"], o["scid"], bytes(8), qi.server_hello_plain()), addr)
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
isn = {}
asked = {}
scales = {}
told = {}
server_isn = {}
open_until = {}
RECORD_HEADER = 5
OPEN_AFTER = 150
OPEN_FOR = 8
pays = {}
signed = set()
urgent = set()
seg_lock = threading.Lock()
stop = threading.Event()
exempt = os.environ.get("DSY_EXEMPT", "")
rules = dict(r.split("=", 1) for r in os.environ.get("DSY_NAMES", "").split(",") if "=" in r)
seen = {}


def covered(got, need):
    have = bytearray(need)
    for r, b in got:
        for i in range(max(r, 0), min(r + len(b), need)):
            have[i] = 1
    return all(have)


def heard(got, data):
    out = []
    for r, b in got:
        at = r - (1 << 32) if r >> 31 else r
        lo = max(at, 0)
        piece = b[lo - at:len(data) - at]
        if piece and piece == data[lo:lo + len(piece)]:
            out.append((lo, piece))
    return out


def alpn(hs):
    if len(hs) < 39 or hs[0] != 1:
        return []
    p = 38
    p += 1 + hs[p]
    if p + 2 > len(hs):
        return []
    p += 2 + struct.unpack("!H", hs[p:p + 2])[0]
    if p + 1 > len(hs):
        return []
    p += 1 + hs[p]
    if p + 2 > len(hs):
        return []
    end = min(len(hs), p + 2 + struct.unpack("!H", hs[p:p + 2])[0])
    p += 2
    while p + 4 <= end:
        t, ln = struct.unpack("!HH", hs[p:p + 4])
        body = hs[p + 4:p + 4 + ln]
        p += 4 + ln
        if t != 0x0010 or len(body) < 2:
            continue
        out, q = [], 2
        while q < len(body):
            n = body[q]
            out.append(body[q + 1:q + 1 + n])
            q += 1 + n
        return out
    return []


def is_probe(hs):
    return b"h2" in alpn(hs)


def tcp_options(tcp):
    kinds, p, end = {}, 20, (tcp[12] >> 4) * 4
    while p < end and tcp[p]:
        kinds[tcp[p]] = tcp[p + 2:p + tcp[p + 1]] if tcp[p] != 1 and p + 1 < end else b""
        if tcp[p] == 1:
            p += 1
        elif p + 1 < end and tcp[p + 1] >= 2:
            p += tcp[p + 1]
        else:
            break
    return kinds


def wire_verdict(name, rule, cport, need, data=b""):
    end = time.time() + 2
    while True:
        with seg_lock:
            got = list(pays.get(cport, ()))
            odd = cport in urgent
        if covered(got if odd else heard(got, data), need) or time.time() >= end:
            break
        time.sleep(0.01)
    if rule == "sni-dpi":
        return "rst" if any(name.encode() in b for _r, b in got) else "answer"
    if rule.startswith("cut:"):
        n = int(rule.split(":", 1)[1])
        return "answer" if any(r == 0 and b == data[:n] for r, b in got) else "rst"
    if rule == "md5-first":
        with seg_lock:
            return "answer" if cport in signed else "rst"
    if rule.startswith("window-"):
        late = rule == "window-ack"
        time.sleep(0.03 if late else 0)
        with seg_lock:
            blind = (told[cport][1] if late else asked[cport]) < RECORD_HEADER or time.time() < open_until.get(cport, 0)
        return "answer" if blind else "rst" if rule.startswith("window-rst") else "silent"
    fake = rule.split(":", 1)[1].encode()
    return "answer" if any(r > 100000 and fake in b for r, b in got) else "rst"


def verdict(name, src, hs=b"", cport=0, need=0, data=b""):
    rule = rules.get(name)
    if rule is not None and rule.startswith("fb-delay:"):
        return "delay" if src == exempt else "answer"
    if src == exempt:
        return "answer"
    if os.environ.get("DSY_PROBE") and is_probe(hs):
        return os.environ["DSY_PROBE"]
    if rule is None:
        return "answer"
    if rule == "probe-only":
        return "answer" if is_probe(hs) else "rst"
    if rule.startswith("window-"):
        with seg_lock:
            n = seen[name] = seen.get(name, 0) + 1
        if n <= int((rule.split(":", 1) + ["0"])[1]):
            return "silent"
    if rule in ("sni-dpi", "md5-first") or rule.startswith("window-") or rule.startswith("fakeseq:") or rule.startswith("cut:"):
        return wire_verdict(name, rule, cport, need, data)
    if rule.startswith("wan-delay:"):
        return "delay"
    with seg_lock:
        n = seen[name] = seen.get(name, 0) + 1
    if rule == "silent-all":
        return "silent"
    if rule == "rst-all":
        return "rst"
    if rule.startswith("silent-first:"):
        return "silent" if n <= int(rule.split(":", 1)[1]) else "answer"
    if rule.startswith("decoy-first:"):
        return "decoy" if n <= int(rule.split(":", 1)[1]) else "answer"
    if rule.startswith("open-between:"):
        first, last = rule.split(":")[1:]
        return "answer" if int(first) <= n <= int(last) else "rst"
    if rule.startswith("cut-first:"):
        return "half" if n <= int(rule.split(":", 1)[1]) else "answer"
    if rule.startswith("alert-first:"):
        return "alert" if n <= int(rule.split(":", 1)[1]) else "answer"
    if rule in ("half", "halves"):
        return rule
    if rule.startswith("as:"):
        return rule
    if rule.startswith("rst-then-silent:"):
        return "rst" if n <= int(rule.split(":", 1)[1]) else "silent"
    return "answer"


def primed(c, data):
    near, far = socket.socketpair()
    far.sendall(data)

    def pump(a, b):
        try:
            while True:
                d = a.recv(65536)
                if not d:
                    break
                b.sendall(d)
        except Exception:
            pass
        try:
            b.shutdown(socket.SHUT_WR)
        except Exception:
            pass

    c.settimeout(None)
    for a, b in (c, far), (far, c):
        threading.Thread(target=pump, args=(a, b), daemon=True).start()
    return near


def peek_hello(c):
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    import quicinit
    c.settimeout(5)
    end = time.time() + 5
    read = b""
    while time.time() < end:
        if read or select.select([], [], [c], 0)[2]:
            read += c.recv(65536)
        data = read or c.recv(65536, socket.MSG_PEEK)
        if not data or data[0] != 0x16:
            return "", b"", data or b"", read
        hs, p = b"", 0
        while p + 5 <= len(data) and data[p] == 0x16:
            ln = struct.unpack("!H", data[p + 3:p + 5])[0]
            hs += data[p + 5:p + 5 + ln]
            p += 5 + ln
        if len(hs) >= 4 and len(hs) >= 4 + int.from_bytes(hs[1:4], "big"):
            return quicinit.hello_sni(hs) or "", hs, data, read
        time.sleep(0.01)
    return "", b"", b"", read


def hello_end(data):
    p = 0
    while p + 5 <= len(data) and data[p] == 0x16:
        p += 5 + struct.unpack("!H", data[p + 3:p + 5])[0]
    return min(p, len(data))


def peek_sni(c):
    return peek_hello(c)[0]


def count_sent(tcp):
    dport, seq = struct.unpack("!HI", tcp[2:8])
    n = len(tcp) - (tcp[12] >> 4) * 4
    with seg_lock:
        if tcp[13] & 0x12 == 0x12:
            server_isn[dport] = seq
        elif n and dport in server_isn and ((seq + n - server_isn[dport] - 1) & 0xFFFFFFFF) >= OPEN_AFTER:
            if time.time() >= open_until.get(dport, 0):
                open_until[dport] = time.time() + OPEN_FOR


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
        if pkt[9] == 6 and pkt[16:20] == cip:
            count_sent(pkt[ihl:struct.unpack("!H", pkt[2:4])[0] or None])
        if pkt[9] != 6 or len(pkt) < ihl + 20 or pkt[12:16] != cip:
            continue
        tcp = pkt[ihl:]
        doff = (tcp[12] >> 4) * 4
        if len(tcp) < doff:
            continue
        sport = struct.unpack("!H", tcp[0:2])[0]
        seq = struct.unpack("!I", tcp[4:8])[0]
        if tcp[13] & 0x12 == 0x02:
            with seg_lock:
                if isn.get(sport) != seq:
                    scales[sport] = tcp_options(tcp).get(3, b"\0")[0]
                    asked[sport] = struct.unpack("!H", tcp[14:16])[0] << scales[sport]
                    told[sport] = (seq, asked[sport])
                    pays.pop(sport, None)
                    signed.discard(sport)
                    urgent.discard(sport)
                isn[sport] = seq
        elif tcp[13] & 0x14 == 0x10 and pkt[8] > 1 and sport in told:
            with seg_lock:
                if (seq - told[sport][0]) & 0xFFFFFFFF < 1 << 31:
                    told[sport] = (seq, max(told[sport][1], struct.unpack("!H", tcp[14:16])[0] << scales[sport]))
        if len(tcp) - doff > 0:
            with seg_lock:
                segs[sport] = segs.get(sport, 0) + 1
                if 19 in tcp_options(tcp):
                    signed.add(sport)
                if tcp[13] & 0x20:
                    urgent.add(sport)
                if sport in isn:
                    pays.setdefault(sport, []).append(((seq - isn[sport] - 1) & 0xFFFFFFFF, bytes(tcp[doff:])))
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


def slowsink(c):
    time.sleep(1.0)
    head = b""
    while len(head) < 8:
        d = c.recv(8 - len(head))
        if not d:
            return
        head += d
    want = struct.unpack("!Q", head)[0]
    h, n = hashlib.sha256(), 0
    while n < want:
        d = c.recv(min(2048, want - n))
        if not d:
            break
        h.update(d)
        n += len(d)
        time.sleep(0.0005)
    c.sendall(("%d %s\n" % (n, h.hexdigest())).encode())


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
        cut = segs.get(cport, 0) >= 2 or cport in urgent
    if cut:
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
        plain = segs.get(cport, 0) == 1 and cport not in urgent
    if plain:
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


RETRY = bytes.fromhex("cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c")


def server_hello(sid):
    body = b"\x03\x03" + os.urandom(32) + b"\x20" + sid + b"\x13\x01\x00\x00\x06\x00\x2b\x00\x02\x03\x04"
    return b"\x16\x03\x03" + struct.pack("!H", 4 + len(body)) + b"\x02" + struct.pack("!I", len(body))[1:] + body


def answer_in_halves(c, whole):
    hello = server_hello(c.recv(65536)[44:76])
    print("SENT %s" % (hello if whole else hello[:40]).hex(), flush=True)
    c.sendall(hello[:40])
    time.sleep(1)
    if whole:
        c.sendall(hello[40:])
    c.shutdown(socket.SHUT_WR)
    time.sleep(3)


def answer_a_decoy(c):
    hello = server_hello(os.urandom(32))
    c.recv(65536)
    c.sendall(hello[:50])
    time.sleep(0.2)
    c.sendall(hello[50:])
    time.sleep(3)


def answer_as(c, kind, greeting):
    own = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    own.load_cert_chain(cert, key)
    if kind.startswith("tls12"):
        own.maximum_version = ssl.TLSVersion.TLSv1_2
    if kind == "tls12-id":
        own.options |= ssl.OP_NO_TICKET
    if kind == "retry":
        own.set_ecdh_curve("secp384r1")
    i, o = ssl.MemoryBIO(), ssl.MemoryBIO()
    t = own.wrap_bio(i, o, server_side=True)
    told = False
    for act in t.do_handshake, lambda: t.write(greeting), lambda: t.read(16):
        while True:
            try:
                act()
                want = False
            except ssl.SSLWantReadError:
                want = True
            out = o.read()
            if out and not told:
                told = True
                print("SH %d %02x %s" % (out[43], out[44 + out[43]], "retry" if out[11:43] == RETRY else "hello"), flush=True)
                if kind == "slow":
                    for k in 20, 40:
                        c.sendall(out[:k])
                        time.sleep(0.4)
                        out = out[k:]
                if kind == "crumbs":
                    end = 5 + struct.unpack("!H", out[3:5])[0]
                    out = b"".join(b"\x16\x03\x03\x00\x01" + out[k:k + 1] for k in range(5, end)) + out[end:]
            c.sendall(out)
            if not want:
                break
            data = c.recv(65536)
            if not data:
                return
            i.write(data)


def srv(c):
    src, cport = c.getpeername()[0], c.getpeername()[1]
    try:
        name, hs, data, read = peek_hello(c)
    except Exception:
        name, hs, data, read = "", b"", b"", b""
    if os.environ.get("DSY_DUMP"):
        print("HELLO %s %s" % (src, data.hex()), flush=True)
    v = verdict(name, src, hs, cport, hello_end(data), data)
    print("NAME %s from %s %s" % (name, src, v), flush=True)
    if v == "rst":
        reset(c)
        return
    if v == "silent":
        c.settimeout(30)
        try:
            while c.recv(65536):
                pass
        except Exception:
            pass
        return
    if read:
        c = primed(c, read)
    if v == "decoy":
        answer_a_decoy(c)
        return
    if v == "alert":
        send_alert(c)
        return
    if v in ("half", "halves"):
        answer_in_halves(c, v == "halves")
        return
    if v.startswith("as:"):
        try:
            answer_as(c, v[3:], ("srv:%s from %s\n" % (name, src)).encode())
        except Exception:
            pass
        return
    if v == "delay":
        time.sleep(float(rules[name].split(":", 1)[1]))
    try:
        c.settimeout(None)
        t = ctx.wrap_socket(c, server_side=True)
        t.sendall(("srv:%s from %s\n" % (name, src)).encode())
        while True:
            d = t.recv(65536)
            if not d:
                break
            t.sendall(d)
    except Exception:
        pass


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
        elif mode == "srv":
            srv(c)
        elif mode == "greet":
            greet_plain(c)
        elif mode == "plain":
            echo_plain(c)
        elif mode == "slowsink":
            slowsink(c)
        else:
            echo_tls(c)
    finally:
        try:
            c.close()
        except Exception:
            pass


def main():
    wire = any(r in ("sni-dpi", "md5-first") or r.startswith("window-") or r.startswith("fakeseq:") or r.startswith("cut:") for r in rules.values())
    if mode in ("dpi", "rstcap") or (mode == "srv" and wire):
        threading.Thread(target=capture, daemon=True).start()
        time.sleep(0.2)
    fam = socket.AF_INET6 if ":" in ip else socket.AF_INET
    srv = socket.socket(fam, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    if mode == "slowsink":
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
    srv.bind((ip, port))
    if os.environ.get("DSY_TTL"):
        srv.setsockopt(socket.IPPROTO_IP, socket.IP_TTL, int(os.environ["DSY_TTL"]))
    srv.listen(16)
    print("READY", flush=True)
    n = 0
    while True:
        c, _ = srv.accept()
        if os.environ.get("DSY_TTL_THEN"):
            srv.setsockopt(socket.IPPROTO_IP, socket.IP_TTL, int(os.environ["DSY_TTL_THEN"]))
        n += 1
        threading.Thread(target=handle, args=(c, n), daemon=True).start()


if __name__ == "__main__":
    main()
