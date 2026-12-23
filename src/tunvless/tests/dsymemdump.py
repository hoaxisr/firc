#!/usr/bin/env python3
import struct
import sys


def parse(path):
    with open(path, "rb") as f:
        b = f.read()
    if len(b) < 16 or b[:4] != b"DSYM":
        return None, [], ""
    o = 4
    (version,) = struct.unpack_from("<H", b, o)
    o += 2
    if version != 4:
        return None, [], ""
    (tl,) = struct.unpack_from("<B", b, o)
    o += 1
    token = b[o:o + tl].decode()
    o += tl
    (ni,) = struct.unpack_from("<B", b, o)
    o += 1 + 9 * ni
    (cnt,) = struct.unpack_from("<I", b, o)
    o += 4
    entries = []
    for _ in range(cnt):
        (kl,) = struct.unpack_from("<H", b, o)
        o += 2
        key = b[o:o + kl].decode("utf-8", "surrogateescape")
        o += kl
        o += 16
        (nh,) = struct.unpack_from("<B", b, o)
        o += 1
        for _h in range(nh):
            (hl,) = struct.unpack_from("<B", b, o)
            o += 1 + hl
        (ns,) = struct.unpack_from("<B", b, o)
        o += 1
        slots = {}
        for _s in range(ns):
            (sid,) = struct.unpack_from("<B", b, o)
            o += 1
            s, n, ew = struct.unpack_from("<III", b, o)
            o += 12
            (rl,) = struct.unpack_from("<B", b, o)
            o += 1 + rl
            slots[sid] = (s, n, ew / 1000.0)
        entries.append((key, slots))
    return version, entries, token


def host_slots(path, sni, route=None, proto="tcp"):
    version, entries, token = parse(path)
    if version is None:
        return {}
    pre = "quic|" if proto == "quic" else ""
    want = "%shost:%s|route:%s" % (pre, sni, token if route is None else route)
    for key, slots in entries:
        if key == want:
            return {i: v for i, v in slots.items() if v[1] > 0}
    return {}


def strategy(proto, sid, users):
    if sid == 0:
        return "none"
    if proto == "quic":
        return "quic:%d" % sid
    if sid <= 45:
        return "golden:%d" % sid
    if sid <= 62:
        return "silver:%d" % (sid - 45)
    return "user:%s" % users[sid - 63]


def bounded(slots, proto, users):
    last = 24 if proto == "quic" else 62 + len(users)
    return {sid: v for sid, v in slots.items() if sid <= last}


def top(slots):
    best = None
    for sid in sorted(slots):
        s, n, ew = slots[sid]
        if s == 0:
            continue
        sc = (s + 1.0) / (n + 2.0) - ew / 1e7
        if best is None or sc > best[0]:
            best = (sc, sid, s, n)
    if best is None:
        for sid in sorted(slots):
            s, n, _ew = slots[sid]
            if best is None or n > best[3]:
                best = (0, sid, s, n)
    return best


def main():
    args = sys.argv[1:]
    proto = "tcp"
    if "--quic" in args:
        args.remove("--quic")
        proto = "quic"
    users = []
    if "--users" in args:
        i = args.index("--users")
        users = [u for u in args[i + 1].split(",") if u]
        del args[i:i + 2]
    path, sni, what = args[0], args[1], args[2]
    if what == "entries":
        version, entries, _token = parse(path)
        print(-1 if version is None else len(entries))
        return
    if what == "token":
        print(parse(path)[2])
        return
    slots = host_slots(path, sni, args[3] if len(args) > 3 else None, proto)
    if what == "top":
        slots = bounded(slots, proto, users)
        t = top(slots)
        if t is None:
            print("none")
        else:
            lost = t[3] - t[2] if t[2] else sum(v[1] for v in slots.values())
            print('"id":"%s","wins":%d,"losses":%d' % (strategy(proto, t[1], users), t[2], lost))
        return
    if what == "total":
        print(len(slots))
        return
    if what == "sum":
        print("%d %d" % (sum(v[0] for v in slots.values()), sum(v[1] for v in slots.values())))
        return
    if len(slots) != 1:
        print("MULTI %r" % slots)
        return
    sid = next(iter(slots))
    s, n, _ew = slots[sid]
    print("%d %d %d" % (sid, s, n))


if __name__ == "__main__":
    main()
