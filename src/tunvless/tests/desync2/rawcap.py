#!/usr/bin/env python3
"""PR-5 raw netns harness helpers (stdlib only, independent of production C).

Modes:
  selftest      pure Python checks of parser/checksums/raw plan reference and
                wire verification (no root, no network, no binary needed)
  probe-caps    runtime raw/TCP_REPAIR/NO_WP capability probe in the current
                netns (same semantics as d2_caps_probe); prints/writes JSON,
                exits 0 when raw is usable, 77 otherwise
  capture       detailed AF_PACKET capture on the server veth; records TCP/IP
                fields, options, checksum validity and payload hashes/hex
  watch-fds     samples /proc/<pid>/fd + /proc/<pid>/net/raw for raw socket
                fd counts of one process
  verify-wire   asserts raw-exec or passthrough wire semantics over capture +
                client + peer JSON and the deterministic ClientHello fixture

The raw plan reference mirrors the frozen d2raw.h semantics for the
d2_raw_exec.snap fixture (fake blob, tcp_seq=-1000, multisplit 1,midsld,
chunk 1120, window 502, flags PSH|ACK, TTL/addresses inherited, TS option iff
negotiated).  It is intentionally independent from the C implementation.
"""

import argparse
import hashlib
import json
import os
import signal
import socket
import struct
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)
import d2netlib as lib

# Linux socket option numbers used by the capability probe (kept local so the
# script runs on old headers too).
IPPROTO_TCP = 6
IP_HDRINCL = 3
TCP_REPAIR = 19
TCP_REPAIR_QUEUE = 20
TCP_QUEUE_SEQ = 21
TCP_REPAIR_ON = 1
TCP_REPAIR_OFF_NO_WP = -1
TCP_SEND_QUEUE = 2

# PR-5 executable fixture constants (must match gen_snapshot_fixture.c /
# tests/fixtures/d2_raw_exec.snap).
RAW_EXEC_BLOB_HEX = (
    "160303001f0100001b0303f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff000002130101000000"
)
RAW_EXEC_BLOB = bytes.fromhex(RAW_EXEC_BLOB_HEX)
RAW_EXEC_FAKE_TCP_SEQ = -1000
RAW_EXEC_POSITIONS = [("num", 1), ("midsld", 0)]
D2_RAW_MAX_FRAME_DATA = 1120
D2_RAW_WINDOW = 502
D2_RAW_TCP_FLAGS = 0x18  # PSH|ACK
PAYLOAD_HEX_LIMIT = 4096

FLAG_FIN = 0x01
FLAG_SYN = 0x02
FLAG_RST = 0x04
FLAG_PSH = 0x08
FLAG_ACK = 0x10
FLAG_URG = 0x20


class CheckError(Exception):
    pass


def need(cond, msg):
    if not cond:
        raise CheckError(msg)


def sha256_hex(data):
    return hashlib.sha256(data).hexdigest()


def write_json(path, obj):
    if not path:
        return
    directory = os.path.dirname(os.path.abspath(path))
    if directory:
        os.makedirs(directory, exist_ok=True)
    tmp = "%s.tmp.%d" % (path, os.getpid())
    with open(tmp, "w") as f:
        json.dump(obj, f, sort_keys=True, indent=2)
        f.write("\n")
    os.replace(tmp, path)


def load_json(path):
    with open(path) as f:
        return json.load(f)


# ---------------------------------------------------------------------------
# checksums and frame parsing
# ---------------------------------------------------------------------------


def inet_checksum(data):
    if len(data) & 1:
        data = data + b"\x00"
    total = 0
    for i in range(0, len(data), 2):
        total += (data[i] << 8) | data[i + 1]
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def _flag_names(flags):
    names = []
    for bit, name in (
        (FLAG_FIN, "FIN"),
        (FLAG_SYN, "SYN"),
        (FLAG_RST, "RST"),
        (FLAG_PSH, "PSH"),
        (FLAG_ACK, "ACK"),
        (FLAG_URG, "URG"),
    ):
        if flags & bit:
            names.append(name)
    return names


def parse_tcp_options(opts):
    out = {"ts": None, "md5": None, "list": [], "error": None}
    i = 0
    while i < len(opts):
        kind = opts[i]
        if kind == 0:
            out["list"].append({"kind": 0})
            break
        if kind == 1:
            out["list"].append({"kind": 1})
            i += 1
            continue
        if i + 1 >= len(opts):
            out["error"] = "truncated option header at %d" % i
            break
        olen = opts[i + 1]
        if olen < 2 or i + olen > len(opts):
            out["error"] = "invalid option length %d at %d" % (olen, i)
            break
        entry = {"kind": kind, "len": olen}
        body = opts[i + 2:i + olen]
        if kind == 8 and olen == 10:
            tsval, tsecr = struct.unpack("!II", body)
            entry["tsval"] = tsval
            entry["tsecr"] = tsecr
            if out["ts"] is None:
                out["ts"] = entry
        elif kind == 19 and olen == 18:
            entry["bytes_hex"] = body.hex()
            if out["md5"] is None:
                out["md5"] = entry
        out["list"].append(entry)
        i += olen
    return out


def parse_frame(data):
    """Parses Ethernet (+VLAN) + IPv4/IPv6 + TCP; returns None if not TCP."""
    if len(data) < 14:
        return None
    res = {
        "ether_dst": data[0:6].hex(),
        "ether_src": data[6:12].hex(),
        "vlan": None,
    }
    ethertype = struct.unpack("!H", data[12:14])[0]
    off = 14
    while ethertype in (0x8100, 0x88A8) and len(data) >= off + 4:
        res["vlan"] = struct.unpack("!H", data[off:off + 2])[0] & 0x0FFF
        ethertype = struct.unpack("!H", data[off + 2:off + 4])[0]
        off += 4
    res["ethertype"] = ethertype
    if ethertype == 0x0800:
        if len(data) < off + 20:
            return None
        ip = data[off:]
        version = ip[0] >> 4
        ihl = (ip[0] & 0x0F) * 4
        if version != 4 or ihl < 20 or len(ip) < ihl:
            return None
        total = struct.unpack("!H", ip[2:4])[0]
        if total < ihl:
            return None
        frag = struct.unpack("!H", ip[6:8])[0]
        ip_id = struct.unpack("!H", ip[4:6])[0]
        ip_hdr = ip[:ihl]
        res.update({
            "ip_version": 4,
            "ip_ihl": ihl // 4,
            "ip_tos": ip[1],
            "ip_total_len": total,
            "ip_id": ip_id,
            "ip_df": bool(frag & 0x4000),
            "ip_mf": bool(frag & 0x2000),
            "ip_frag_off": frag & 0x1FFF,
            "ip_ttl": ip[8],
            "ip_proto": ip[9],
            "ip_checksum": struct.unpack("!H", ip[10:12])[0],
            "ip_checksum_valid": inet_checksum(ip_hdr) == 0,
            "src": socket.inet_ntop(socket.AF_INET, ip[12:16]),
            "dst": socket.inet_ntop(socket.AF_INET, ip[16:20]),
            "ip_truncated": total > len(ip),
        })
        if ip[9] != 6:
            return res
        tcp = ip[ihl:total] if total <= len(ip) else ip[ihl:]
        pseudo = ip[12:16] + ip[16:20] + bytes([0, 6]) + struct.pack("!H", len(tcp))
    elif ethertype == 0x86DD:
        if len(data) < off + 40:
            return None
        ip6 = data[off:]
        if (ip6[0] >> 4) != 6:
            return None
        plen = struct.unpack("!H", ip6[4:6])[0]
        nh = ip6[6]
        res.update({
            "ip_version": 6,
            "ip_tos": ((ip6[0] & 0x0F) << 4) | (ip6[1] >> 4),
            "ip_payload_len": plen,
            "ip_next_header": nh,
            "ip_hop_limit": ip6[7],
            "src": socket.inet_ntop(socket.AF_INET6, ip6[8:24]),
            "dst": socket.inet_ntop(socket.AF_INET6, ip6[24:40]),
            "ip_checksum_valid": None,
            "ip_truncated": 40 + plen > len(ip6),
        })
        if nh != 6:
            return res
        tcp = ip6[40:40 + plen] if 40 + plen <= len(ip6) else ip6[40:]
        pseudo = (ip6[8:24] + ip6[24:40] + struct.pack("!I", len(tcp)) +
                  bytes([0, 0, 0, 6]))
    else:
        return None
    if len(tcp) < 20:
        res["tcp_error"] = "truncated TCP header"
        return res
    sport, dport, seq, ack = struct.unpack("!HHII", tcp[:12])
    b12 = tcp[12]
    flags = tcp[13]
    doff = (b12 >> 4) * 4
    window = struct.unpack("!H", tcp[14:16])[0]
    csum = struct.unpack("!H", tcp[16:18])[0]
    urg = struct.unpack("!H", tcp[18:20])[0]
    res.update({
        "src_port": sport,
        "dst_port": dport,
        "tcp_seq": seq,
        "tcp_ack": ack,
        "tcp_doff": doff,
        "tcp_flags": flags,
        "tcp_flags_names": _flag_names(flags),
        "tcp_window": window,
        "tcp_checksum": csum,
        "tcp_checksum_valid": False,
        "tcp_urg_ptr": urg,
        "tcp_options": [],
        "tcp_ts": None,
        "tcp_md5": None,
        "tcp_options_error": None,
        "payload_len": 0,
        "payload_sha256": sha256_hex(b""),
        "payload_hex": "",
        "payload_prefix_hex": "",
    })
    if doff < 20 or doff > len(tcp):
        res["tcp_error"] = "invalid data offset %d" % doff
        return res
    res["tcp_checksum_valid"] = inet_checksum(pseudo + tcp) == 0
    opts = parse_tcp_options(tcp[20:doff])
    payload = tcp[doff:]
    res.update({
        "tcp_options": opts["list"],
        "tcp_ts": opts["ts"],
        "tcp_md5": opts["md5"],
        "tcp_options_error": opts["error"],
        "payload_len": len(payload),
        "payload_sha256": sha256_hex(payload),
        "payload_hex": payload.hex() if len(payload) <= PAYLOAD_HEX_LIMIT else None,
        "payload_prefix_hex": payload[:32].hex(),
    })
    return res


def frame_payload(frame):
    hx = frame.get("payload_hex")
    if hx is None:
        return None
    return bytes.fromhex(hx)


# ---------------------------------------------------------------------------
# capability probe (mirrors src/desync2/d2caps.c semantics)
# ---------------------------------------------------------------------------


def probe_caps():
    res = {
        "schema": 1,
        "raw_socket_ok": False,
        "ip_hdrincl_ok": False,
        "repair_on_ok": False,
        "repair_sendq_ok": False,
        "repair_no_wp_ok": False,
        "bits": 0x01,  # FLOW_STREAM
        "raw_usable": False,
        "errors": [],
    }
    fd = None
    try:
        fd = socket.socket(socket.AF_INET, socket.SOCK_RAW, IPPROTO_TCP)
        res["raw_socket_ok"] = True
        try:
            fd.setsockopt(socket.IPPROTO_IP, IP_HDRINCL, struct.pack("i", 1))
            res["ip_hdrincl_ok"] = True
        except OSError as e:
            res["errors"].append("IP_HDRINCL: %s" % e)
    except OSError as e:
        res["errors"].append("raw socket: %s" % e)
    finally:
        if fd is not None:
            try:
                fd.close()
            except OSError:
                pass
    if res["ip_hdrincl_ok"]:
        res["bits"] |= 0x02

    lfd = cfd = sfd = None
    try:
        lfd = socket.socket(socket.AF_INET, socket.SOCK_STREAM, 0)
        lfd.settimeout(2.0)
        lfd.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        lfd.bind(("127.0.0.1", 0))
        lfd.listen(1)
        port = lfd.getsockname()[1]
        cfd = socket.socket(socket.AF_INET, socket.SOCK_STREAM, 0)
        cfd.settimeout(2.0)
        cfd.connect(("127.0.0.1", port))
        sfd, _ = lfd.accept()
        lfd.close()
        lfd = None
        cfd.setsockopt(IPPROTO_TCP, TCP_REPAIR, struct.pack("i", TCP_REPAIR_ON))
        res["repair_on_ok"] = True
        try:
            cfd.setsockopt(IPPROTO_TCP, TCP_REPAIR_QUEUE,
                           struct.pack("i", TCP_SEND_QUEUE))
            seq = cfd.getsockopt(IPPROTO_TCP, TCP_QUEUE_SEQ, 4)
            if len(seq) == 4:
                res["repair_sendq_ok"] = True
        except OSError as e:
            res["errors"].append("sendq: %s" % e)
        try:
            cfd.setsockopt(IPPROTO_TCP, TCP_REPAIR,
                           struct.pack("i", TCP_REPAIR_OFF_NO_WP))
            res["repair_no_wp_ok"] = True
        except OSError as e:
            res["errors"].append("NO_WP: %s" % e)
    except OSError as e:
        res["errors"].append("repair probe: %s" % e)
    finally:
        for s in (lfd, cfd, sfd):
            if s is not None:
                try:
                    s.close()
                except OSError:
                    pass
    if res["repair_sendq_ok"]:
        res["bits"] |= 0x04
    if res["repair_no_wp_ok"]:
        res["bits"] |= 0x08
    res["raw_usable"] = (res["bits"] & 0x0E) == 0x0E
    return res


def cmd_probe_caps(args):
    res = probe_caps()
    write_json(args.out, res)
    if not res["raw_usable"]:
        if res["errors"]:
            sys.stderr.write("rawcap probe-caps: raw unavailable: %s\n" %
                             "; ".join(res["errors"]))
        else:
            sys.stderr.write("rawcap probe-caps: raw unavailable\n")
        return 77
    print("rawcap probe-caps: raw usable bits=0x%x" % res["bits"])
    return 0


# ---------------------------------------------------------------------------
# detailed AF_PACKET capture
# ---------------------------------------------------------------------------


def cmd_capture(args):
    frames = []
    state = {"stop": False}

    def on_signal(_signum, _frame):
        state["stop"] = True

    signal.signal(signal.SIGTERM, on_signal)
    signal.signal(signal.SIGINT, on_signal)
    sock = None
    try:
        sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW,
                             socket.htons(0x0003))
        sock.bind((args.iface, 0))
        sock.settimeout(0.2)
    except OSError as e:
        err = "AF_PACKET capture on %s unavailable: %s" % (args.iface, e)
        write_json(args.out, {
            "schema": 1, "iface": args.iface, "server_ip": args.server_ip,
            "port": args.port, "captured": False, "error": err, "frames": [],
        })
        sys.stderr.write("rawcap capture: %s\n" % err)
        return 3
    if args.ready_file:
        tmp = "%s.tmp.%d" % (args.ready_file, os.getpid())
        with open(tmp, "w") as f:
            f.write("READY\n")
        os.replace(tmp, args.ready_file)
    deadline = time.monotonic() + args.timeout
    idx = 0
    error = None
    try:
        while not state["stop"] and time.monotonic() < deadline:
            try:
                data = sock.recv(65535)
            except socket.timeout:
                continue
            except OSError as e:
                error = "capture recv: %s" % e
                break
            f = parse_frame(data)
            if f is None or f.get("ip_version") not in (4, 6):
                continue
            if "src_port" not in f:
                continue
            c2s = f["dst"] == args.server_ip and f["dst_port"] == args.port
            s2c = f["src"] == args.server_ip and f["src_port"] == args.port
            if not (c2s or s2c):
                continue
            f["capture_index"] = idx
            f["direction"] = "c2s" if c2s else "s2c"
            frames.append(f)
            idx += 1
    finally:
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass
        write_json(args.out, {
            "schema": 1,
            "iface": args.iface,
            "server_ip": args.server_ip,
            "port": args.port,
            "captured": True,
            "error": error,
            "note": "detailed AF_PACKET capture on server veth; raw plan frames are asserted by rawcap.py verify-wire",
            "frames": frames,
        })
    return 0


# ---------------------------------------------------------------------------
# /proc raw-fd watcher
# ---------------------------------------------------------------------------


def _parse_raw_table(text):
    """Parses /proc/net/raw text into a set of socket inode strings.

    The header splits tx_queue/rx_queue and tr/tm->when into separate column
    names while data lines fuse them with ':', and newer kernels append
    ref/pointer/drops after inode.  The inode is therefore counted from the
    end using the header columns after 'inode'.
    """
    lines = text.splitlines()
    inodes = set()
    if not lines:
        return inodes
    hdr = lines[0].split()
    try:
        after = len(hdr) - 1 - hdr.index("inode")
    except ValueError:
        after = 0
    for line in lines[1:]:
        parts = line.split()
        if len(parts) < after + 2:
            continue
        inodes.add(parts[len(parts) - 1 - after])
    return inodes


def _read_raw_inodes(pid):
    path = "/proc/%d/net/raw" % pid
    try:
        with open(path) as f:
            text = f.read()
    except OSError:
        return None
    return _parse_raw_table(text)


def _fd_snapshot(pid):
    fd_dir = "/proc/%d/fd" % pid
    try:
        names = os.listdir(fd_dir)
    except OSError:
        return None
    raw_inodes = _read_raw_inodes(pid)
    if raw_inodes is None:
        raw_inodes = set()
    total = 0
    raw_fds = 0
    obs = []
    for name in names:
        try:
            target = os.readlink(os.path.join(fd_dir, name))
        except OSError:
            continue
        total += 1
        if target.startswith("socket:[") and target.endswith("]"):
            inode = target[len("socket:["):-1]
            if inode in raw_inodes:
                raw_fds += 1
                obs.append({"fd": name, "inode": inode})
    return {"total_fds": total, "raw_fds": raw_fds, "raw_observed": obs,
            "raw_inode_count": len(raw_inodes)}


def cmd_watch_fds(args):
    state = {"stop": False}

    def on_signal(_signum, _frame):
        state["stop"] = True

    signal.signal(signal.SIGTERM, on_signal)
    signal.signal(signal.SIGINT, on_signal)
    start = time.monotonic()
    deadline = start + args.duration
    samples = 0
    max_raw = 0
    max_fds = 0
    first = None
    last = None
    error = None
    while not state["stop"] and time.monotonic() < deadline:
        snap = _fd_snapshot(args.pid)
        if snap is None:
            if samples == 0:
                error = "cannot read /proc/%d/fd" % args.pid
            break
        first = snap if first is None else first
        last = snap
        samples += 1
        if snap["raw_fds"] > max_raw:
            max_raw = snap["raw_fds"]
        if snap["total_fds"] > max_fds:
            max_fds = snap["total_fds"]
        if args.once:
            break
        time.sleep(args.interval)
    if last is None:
        last = {"total_fds": 0, "raw_fds": 0, "raw_observed": [],
                "raw_inode_count": 0}
    write_json(args.out, {
        "schema": 1,
        "pid": args.pid,
        "samples": samples,
        "max_raw_fds": max_raw,
        "max_fds": max_fds,
        "initial_fds": first["total_fds"] if first else 0,
        "final_fds": last["total_fds"],
        "final_raw_fds": last["raw_fds"],
        "final_raw_inode_count": last.get("raw_inode_count", 0),
        "error": error,
        "note": "raw fds are matched by /proc/pid/net/raw inodes present in /proc/pid/fd",
    })
    return 0


# ---------------------------------------------------------------------------
# independent raw plan reference + wire verification
# ---------------------------------------------------------------------------


def _tls_records_and_hs(flight):
    recs = []
    hs = bytearray()
    off = 0
    while off + 5 <= len(flight):
        if flight[off] != 0x16 or flight[off + 1] != 0x03:
            break
        rl = int.from_bytes(flight[off + 3:off + 5], "big")
        if rl <= 0 or off + 5 + rl > len(flight):
            break
        recs.append((off, off + 5, rl, len(hs)))
        hs.extend(flight[off + 5:off + 5 + rl])
        off += 5 + rl
    return recs, bytes(hs), off


def _map_hs_to_raw(recs, hs_off):
    for (_rstart, pstart, rl, hs_start) in recs:
        if hs_start <= hs_off <= hs_start + rl:
            return pstart + (hs_off - hs_start)
    return None


def raw_tls_anchors(flight):
    """Raw-stream TLS anchors (record headers included), like d2_tls_anchors_raw."""
    recs, hs, record_end = _tls_records_and_hs(flight)
    anchors = lib.parse_client_hello_anchors(hs)
    out = {
        "has_host": False,
        "host": 0,
        "host_end": 0,
        "sniext": 0,
        "mid": 0,
        "extlen": 0,
        "record_end": record_end,
        "sni": anchors.get("sni"),
    }
    extlen_raw = _map_hs_to_raw(recs, anchors["extlen"]) if anchors["extlen"] else None
    if extlen_raw is not None and record_end > 5:
        out["extlen"] = extlen_raw
    if anchors["has_host"]:
        ok = True
        mapped = {}
        for k in ("host", "host_end", "sniext", "mid"):
            raw = _map_hs_to_raw(recs, anchors[k])
            if raw is None:
                ok = False
                break
            mapped[k] = raw
        if ok:
            out["has_host"] = True
            out.update(mapped)
    return out


def resolve_raw_positions(positions, anchors, coord_len):
    cuts = set()
    keys = {"sni": "host", "midsld": "mid", "sniext": "sniext",
            "endhost": "host_end", "extlen": "extlen"}
    for base, value in positions:
        if base == "num":
            pos = value
        else:
            if base not in keys:
                continue
            key = keys[base]
            if base in ("sni", "midsld", "sniext", "endhost") and not anchors.get("has_host"):
                continue
            off = anchors.get(key, 0)
            if not off:
                continue
            pos = off + value
        if 0 < pos < coord_len:
            cuts.add(pos)
    return sorted(cuts)


def expected_raw_exec_plan(flight):
    """Builds the expected d2_raw_exec.snap plan for one TLS flight."""
    anchors = raw_tls_anchors(flight)
    cuts = resolve_raw_positions(RAW_EXEC_POSITIONS, anchors, len(flight))
    frames = [{
        "src": "asset",
        "payload": RAW_EXEC_BLOB,
        "offset": 0,
        "seq_off": RAW_EXEC_FAKE_TCP_SEQ & 0xFFFFFFFF,
        "fake": True,
    }]
    bounds = [0] + cuts + [len(flight)]
    for a, b in zip(bounds, bounds[1:]):
        pos = a
        while pos < b:
            n = min(D2_RAW_MAX_FRAME_DATA, b - pos)
            frames.append({
                "src": "input",
                "payload": flight[pos:pos + n],
                "offset": pos,
                "seq_off": pos & 0xFFFFFFFF,
                "fake": False,
            })
            pos += n
    return {"anchors": anchors, "cuts": cuts, "frames": frames,
            "consumed": len(flight)}


def _select_flow_frames(capture, server_ip, port, ip_version):
    frames = capture.get("frames") or []
    c2s = [f for f in frames
           if f.get("ip_version") == ip_version and f.get("dst") == server_ip and
           f.get("dst_port") == port]
    s2c = [f for f in frames
           if f.get("ip_version") == ip_version and f.get("src") == server_ip and
           f.get("src_port") == port]
    return c2s, s2c


def _common_stream_checks(client, peer, flight, suffix, expected_source):
    sent = flight + suffix
    need(client.get("error") is None, "client error: %r" % client.get("error"))
    need(client.get("sent_len") == len(sent),
         "client sent_len=%r expected %d" % (client.get("sent_len"), len(sent)))
    need(client.get("sent_sha256") == sha256_hex(sent),
         "client sent_sha256 does not match deterministic recomputed stream")
    need(client.get("expected_server_len") == len(sent) and
         client.get("expected_server_sha256") == sha256_hex(sent),
         "client expected_server stream mismatch")
    if peer is not None:
        need(peer.get("connection_count") == 1,
             "peer connections=%r (expected exactly 1)" % peer.get("connection_count"))
        need(len(peer.get("connections", [])) == 1,
             "peer connection entries=%r" % len(peer.get("connections", [])))
        e = peer["connections"][0]
        need(not e.get("extra"), "peer saw an extra connection")
        if expected_source:
            need(e.get("source_ip") == expected_source,
                 "peer source=%r expected %r" % (e.get("source_ip"), expected_source))
        need(e.get("received_len") == len(sent),
             "peer received_len=%r expected %d" % (e.get("received_len"), len(sent)))
        need(e.get("received_sha256") == sha256_hex(sent),
             "peer received sha=%r expected %r" %
             (e.get("received_sha256"), sha256_hex(sent)))


def verify_wire_raw_exec(capture, client, peer, flight, suffix, expected_source,
                         server_ip, port):
    need(capture.get("captured") is True and not capture.get("error"),
         "capture missing/failed: %r" % (capture.get("error"),))
    _common_stream_checks(client, peer, flight, suffix, expected_source)
    need(client.get("flight_raw_len") == len(flight),
         "client flight_raw_len=%r expected %d" %
         (client.get("flight_raw_len"), len(flight)))
    c2s, s2c = _select_flow_frames(capture, server_ip, port, 4)
    syn = next((f for f in c2s
                if (f.get("tcp_flags", 0) & FLAG_SYN) and
                not (f.get("tcp_flags", 0) & FLAG_ACK)), None)
    synack = next((f for f in s2c
                   if (f.get("tcp_flags", 0) & (FLAG_SYN | FLAG_ACK)) ==
                   (FLAG_SYN | FLAG_ACK)), None)
    need(syn is not None, "no connector SYN captured on server veth")
    need(synack is not None, "no server SYN-ACK captured on server veth")
    need(syn.get("src") == expected_source,
         "connector SYN source=%r expected %r" % (syn.get("src"), expected_source))
    need(synack.get("dst") == expected_source,
         "SYN-ACK destination=%r expected %r" % (synack.get("dst"), expected_source))
    base = (syn["tcp_seq"] + 1) & 0xFFFFFFFF
    expected_ack = (synack["tcp_seq"] + 1) & 0xFFFFFFFF
    ts_negotiated = (syn.get("tcp_ts") is not None and
                     synack.get("tcp_ts") is not None)
    expected_ttl = syn.get("ip_ttl")
    expected_sport = syn.get("src_port")

    expected = expected_raw_exec_plan(flight)
    need(len(expected["cuts"]) == 2,
         "fixture positions 1,midsld did not resolve to 2 cuts: %r" %
         (expected["cuts"],))
    need(len(expected["frames"]) == 4,
         "expected raw plan frame count %d != 4 (cuts=%r)" %
         (len(expected["frames"]), expected["cuts"]))

    c2s_data = [f for f in c2s if f.get("payload_len", 0) > 0]
    need(len(c2s_data) >= 1, "no client->server data frames captured")

    # 1) first c2s data frame must be the fake blob, before any real/original bytes.
    fake_exp = expected["frames"][0]
    fake_seq = (base + fake_exp["seq_off"]) & 0xFFFFFFFF
    f0 = c2s_data[0]
    need(frame_payload(f0) == fake_exp["payload"],
         "first c2s data frame is not the deterministic fake blob "
         "(original ClientHello prefix leak or wrong plan order)")
    need(f0.get("tcp_seq") == fake_seq,
         "fake frame seq=0x%x expected 0x%x (base 0x%x + tcp_seq -1000)" %
         (f0.get("tcp_seq", -1), fake_seq, base))

    # 2) no original full prefix / window probe anywhere on the wire.
    orig_hdr = flight[:5]
    for i, f in enumerate(c2s_data):
        payload = frame_payload(f)
        if payload is None:
            continue
        need(payload != flight,
             "original full ClientHello prefix frame observed at c2s data[%d]" % i)
        need(not (len(payload) >= len(flight) and payload[:5] == orig_hdr and
                  payload[:len(flight)] == flight),
             "original ClientHello prefix embedded at c2s data[%d]" % i)
        need(not (f.get("tcp_seq") == ((base - 1) & 0xFFFFFFFF) and
                  f.get("payload_len") == 1),
             "window-probe-like 1-byte packet at seq base-1 observed "
             "(TCP_REPAIR_OFF_NO_WP leak?)")
    fake_obs = [f for f in c2s_data
                if frame_payload(f) == RAW_EXEC_BLOB]
    need(len(fake_obs) == 1,
         "expected exactly one fake blob frame on the wire, observed %d" %
         len(fake_obs))

    # 3) real replacement frames in ascending order, then the normal suffix.
    real_exps = expected["frames"][1:]
    obs_after_fake = c2s_data[1:]
    matched = []
    for i, exp in enumerate(real_exps):
        need(i < len(obs_after_fake),
             "missing expected real raw frame %d (seq_off=%d len=%d)" %
             (i, exp["seq_off"], len(exp["payload"])))
        got = obs_after_fake[i]
        exp_seq = (base + exp["seq_off"]) & 0xFFFFFFFF
        need(got.get("tcp_seq") == exp_seq,
             "real raw frame %d seq=0x%x expected 0x%x (base 0x%x + %d)" %
             (i, got.get("tcp_seq", -1), exp_seq, base, exp["seq_off"]))
        need(frame_payload(got) == exp["payload"],
             "real raw frame %d payload mismatch (offset=%d len=%d)" %
             (i, exp["offset"], len(exp["payload"])))
        matched.append((got, exp))
    suffix_obs = obs_after_fake[len(real_exps):]
    if suffix:
        need(len(suffix_obs) >= 1, "no suffix data frames after raw replacement")
        need(suffix_obs[0].get("tcp_seq") ==
             ((base + len(flight)) & 0xFFFFFFFF),
             "suffix first seq=0x%x expected 0x%x (consumed prefix end)" %
             (suffix_obs[0].get("tcp_seq", -1),
              (base + len(flight)) & 0xFFFFFFFF))
    got_suffix = b""
    for f in suffix_obs:
        p = frame_payload(f)
        need(p is not None, "suffix frame payload too large for capture hex comparison")
        got_suffix += p
    need(got_suffix == suffix,
         "suffix frames differ: got %d bytes, expected %d" %
         (len(got_suffix), len(suffix)))
    need(b"".join(exp["payload"] for exp in real_exps) == flight,
         "internal reference: real slices do not reassemble the original flight")

    # 4) per-frame raw header fields, checksums and options.
    tsvals = []
    plan_pairs = [(f0, fake_exp)] + matched
    for idx, (got, _exp) in enumerate(plan_pairs):
        need(got.get("ip_version") == 4, "plan frame %d is not IPv4" % idx)
        need(got.get("ip_ihl") == 5, "plan frame %d IHL=%r != 5" %
             (idx, got.get("ip_ihl")))
        need(got.get("ip_checksum_valid") is True,
             "plan frame %d invalid IPv4 header checksum" % idx)
        need(got.get("tcp_checksum_valid") is True,
             "plan frame %d invalid TCP checksum" % idx)
        need(got.get("tcp_options_error") is None,
             "plan frame %d TCP options error: %r" %
             (idx, got.get("tcp_options_error")))
        need(got.get("ip_df") is True and got.get("ip_mf") is False and
             got.get("ip_frag_off") == 0,
             "plan frame %d IP DF/fragment fields wrong" % idx)
        need(got.get("ip_id") == 0, "plan frame %d IP ID=%r != 0" %
             (idx, got.get("ip_id")))
        need(got.get("ip_ttl") == expected_ttl,
             "plan frame %d TTL=%r != inherited SYN TTL %r" %
             (idx, got.get("ip_ttl"), expected_ttl))
        need(got.get("src") == expected_source and got.get("dst") == server_ip,
             "plan frame %d addresses %r->%r unexpected" %
             (idx, got.get("src"), got.get("dst")))
        need(got.get("src_port") == expected_sport and
             got.get("dst_port") == port,
             "plan frame %d ports %r->%r unexpected" %
             (idx, got.get("src_port"), got.get("dst_port")))
        need(got.get("tcp_flags") == D2_RAW_TCP_FLAGS,
             "plan frame %d flags=0x%x expected PSH|ACK 0x18" %
             (idx, got.get("tcp_flags", 0)))
        need(got.get("tcp_window") == D2_RAW_WINDOW,
             "plan frame %d window=%r expected %d" %
             (idx, got.get("tcp_window"), D2_RAW_WINDOW))
        need(got.get("tcp_ack") == expected_ack,
             "plan frame %d ack=0x%x expected rcv_nxt 0x%x" %
             (idx, got.get("tcp_ack", -1), expected_ack))
        need(got.get("tcp_urg_ptr") == 0,
             "plan frame %d urgent pointer=%r != 0" %
             (idx, got.get("tcp_urg_ptr")))
        need(got.get("tcp_md5") is None,
             "plan frame %d unexpected TCP MD5 decoy option (fixture has none)" % idx)
        ts = got.get("tcp_ts")
        if ts_negotiated:
            need(ts is not None and ts.get("len") == 10,
                 "plan frame %d missing TS option although SYN/SYN-ACK negotiated timestamps" % idx)
            need(ts.get("tsecr") == 0,
                 "plan frame %d TSecr=%r expected 0" % (idx, ts.get("tsecr")))
            tsvals.append(ts.get("tsval"))
        else:
            need(ts is None,
                 "plan frame %d unexpected TS option without negotiation" % idx)
    if ts_negotiated:
        need(len(set(tsvals)) == 1,
             "plan frame TSval values differ: %r" % (sorted(set(tsvals)),))

    return {
        "mode": "raw-exec",
        "base_seq": base,
        "expected_ack": expected_ack,
        "fake_seq": fake_seq,
        "fake_payload_len": len(RAW_EXEC_BLOB),
        "cuts": expected["cuts"],
        "plan_frames": len(plan_pairs),
        "fake_frames": 1,
        "real_frames": len(real_exps),
        "suffix_frames": len(suffix_obs),
        "suffix_len": len(suffix),
        "ts_negotiated": ts_negotiated,
        "tsval": tsvals[0] if tsvals else None,
        "ttl": expected_ttl,
        "window": D2_RAW_WINDOW,
        "original_prefix_on_wire_before_fake": False,
        "window_probe_observed": False,
        "checksums_valid": True,
        "reassembled_stream_sha256": sha256_hex(flight + suffix),
    }


def verify_wire_passthrough(capture, client, peer, flight, suffix,
                            expected_source, server_ip, port, ip_version):
    need(capture.get("captured") is True and not capture.get("error"),
         "capture missing/failed: %r" % (capture.get("error"),))
    _common_stream_checks(client, peer, flight, suffix, expected_source)
    c2s, _s2c = _select_flow_frames(capture, server_ip, port, ip_version)
    c2s_data = [f for f in c2s if f.get("payload_len", 0) > 0]
    need(len(c2s_data) >= 1,
         "no client->server data frames captured for passthrough flow")
    stream = b""
    for i, f in enumerate(c2s_data):
        p = frame_payload(f)
        need(p is not None, "c2s frame %d payload unavailable for verification" % i)
        need(RAW_EXEC_BLOB not in p,
             "fake raw blob observed on wire in passthrough flow at c2s data[%d]" % i)
        need(not p.startswith(RAW_EXEC_BLOB[:5]),
             "fake raw blob prefix observed on wire in passthrough flow at c2s data[%d]" % i)
        if f.get("src") != expected_source:
            raise CheckError("passthrough frame %d source=%r expected %r" %
                             (i, f.get("src"), expected_source))
        stream += p
    need(stream == flight + suffix,
         "passthrough wire stream mismatch: got %d bytes, expected %d" %
         (len(stream), len(flight) + len(suffix)))
    return {
        "mode": "passthrough",
        "ip_version": ip_version,
        "data_frames": len(c2s_data),
        "fake_blob_observed": False,
        "reassembled_stream_len": len(stream),
        "reassembled_stream_sha256": sha256_hex(stream),
    }


# ---------------------------------------------------------------------------
# selftest
# ---------------------------------------------------------------------------


def _synth_frame(src, dst, sport, dport, seq, ack, flags, window, payload,
                 ts=None, md5=None, ip_id=0, df=True, ttl=64):
    options = b""
    if ts is not None:
        options += bytes([1, 1, 8, 10]) + struct.pack("!II", ts[0], ts[1])
    if md5 is not None:
        options += bytes([19, 18]) + md5 + bytes([1, 1])
    doff = ((20 + len(options)) // 4) << 4
    tcp = struct.pack("!HHIIBBHHH", sport, dport, seq, ack, doff, flags,
                      window, 0, 0) + options + payload
    pseudo = src + dst + bytes([0, 6]) + struct.pack("!H", len(tcp))
    csum = inet_checksum(pseudo + tcp)
    tcp = tcp[:16] + struct.pack("!H", csum) + tcp[18:]
    total = 20 + len(tcp)
    frag = 0x4000 if df else 0
    ip = struct.pack("!BBHHHBBH", 0x45, 0, total, ip_id, frag, ttl, 6, 0) + src + dst
    ip = ip[:10] + struct.pack("!H", inet_checksum(ip)) + ip[12:]
    return b"\x02" * 6 + b"\x01" * 6 + b"\x08\x00" + ip + tcp


def _capture_from_eth(frames_eth, server_ip, port):
    out = []
    for i, eth in enumerate(frames_eth):
        f = parse_frame(eth)
        if f is None:
            continue
        f["capture_index"] = i
        f["direction"] = ("c2s" if f.get("dst") == server_ip and
                          f.get("dst_port") == port else "s2c")
        out.append(f)
    return {"schema": 1, "captured": True, "error": None,
            "server_ip": server_ip, "port": port, "frames": out}


def _selftest_build_case(ts_negotiated=True):
    client_ip = socket.inet_aton("10.78.0.1")
    server_ip_b = socket.inet_aton("10.78.0.2")
    server_ip = "10.78.0.2"
    sport = 40123
    sport_s = 443
    syn_seq = 1000
    synack_seq = 5000
    base = syn_seq + 1
    ack = synack_seq + 1
    hs = lib.build_client_hello("www.example.com", True, 0)
    flight, recs, _vers = lib.wrap_tls_records(hs, [], [3])
    suffix = lib.pattern_bytes(128, 7)
    plan = expected_raw_exec_plan(flight)
    ts_syn = (1111, 0) if ts_negotiated else None
    ts_plan = (3333, 0) if ts_negotiated else None
    eth = [
        _synth_frame(client_ip, server_ip_b, sport, sport_s, syn_seq, 0, FLAG_SYN,
                     64240, b"", ts=ts_syn),
        _synth_frame(server_ip_b, client_ip, sport_s, sport, synack_seq, base,
                     FLAG_SYN | FLAG_ACK, 64240, b"", ts=(2222, 1111) if ts_negotiated else None),
    ]
    for exp in plan["frames"]:
        eth.append(_synth_frame(
            client_ip, server_ip_b, sport, sport_s,
            (base + exp["seq_off"]) & 0xFFFFFFFF, ack, D2_RAW_TCP_FLAGS,
            D2_RAW_WINDOW, exp["payload"], ts=ts_plan, ip_id=0, df=True, ttl=64))
    eth.append(_synth_frame(client_ip, server_ip_b, sport, sport_s,
                            (base + len(flight)) & 0xFFFFFFFF, ack, 0x18,
                            64240, suffix, ts=ts_plan))
    capture = _capture_from_eth(eth, server_ip, 443)
    sent = flight + suffix
    client = {
        "error": None,
        "sent_len": len(sent),
        "sent_sha256": sha256_hex(sent),
        "expected_server_len": len(sent),
        "expected_server_sha256": sha256_hex(sent),
        "flight_raw_len": len(flight),
    }
    peer = {
        "connection_count": 1,
        "connections": [{
            "source_ip": "10.78.0.1",
            "received_len": len(sent),
            "received_sha256": sha256_hex(sent),
        }],
    }
    return capture, client, peer, flight, suffix


def selftest():
    failures = []

    def check(name, cond, detail=""):
        if not cond:
            failures.append("%s%s" % (name, (": " + detail) if detail else ""))

    def expect_fail(name, fn):
        try:
            fn()
        except CheckError:
            return
        failures.append("%s: expected CheckError" % name)

    # /proc/net/raw inode table parser (old and new kernels).
    new_tbl = (
        "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops\n"
        "   0: 00000000:0045 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 12345 1 0000000000000000 0\n"
    )
    check("raw table inode (new kernel)", _parse_raw_table(new_tbl) == {"12345"})
    older_tbl = (
        "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
        "   0: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 54321\n"
    )
    check("raw table inode (older kernel)", _parse_raw_table(older_tbl) == {"54321"})

    # Frame parser + checksum + options.
    src = socket.inet_aton("10.78.0.1")
    dst = socket.inet_aton("10.78.0.2")
    eth = _synth_frame(src, dst, 40000, 443, 0x01020304, 0x0A0B0C0D, 0x18,
                       502, b"abc", ts=(0xFFFFFF00, 0), md5=bytes(range(16)),
                       ttl=57)
    pf = parse_frame(eth)
    check("parse frame", pf is not None and pf["ip_version"] == 4)
    if pf:
        check("parse ip fields", pf["ip_ihl"] == 5 and pf["ip_total_len"] == 43 + 32 and
              pf["ip_df"] and not pf["ip_mf"] and pf["ip_id"] == 0 and pf["ip_ttl"] == 57)
        check("parse checksums", pf["ip_checksum_valid"] and pf["tcp_checksum_valid"])
        check("parse tcp fields", pf["tcp_seq"] == 0x01020304 and
              pf["tcp_ack"] == 0x0A0B0C0D and pf["tcp_flags"] == 0x18 and
              pf["tcp_window"] == 502 and frame_payload(pf) == b"abc")
        check("parse ts option", pf["tcp_ts"] is not None and
              pf["tcp_ts"]["tsval"] == 0xFFFFFF00 and pf["tcp_ts"]["tsecr"] == 0)
        check("parse md5 option", pf["tcp_md5"] is not None and
              len(bytes.fromhex(pf["tcp_md5"]["bytes_hex"])) == 16)
        bad_eth = bytearray(eth)
        bad_eth[-3] ^= 0xFF
        bad = parse_frame(bytes(bad_eth))
        check("corrupt tcp checksum detected", bad is not None and
              not bad["tcp_checksum_valid"])
    # CRC/checksum sanity on IP header corruption.
    bad_ip = bytearray(eth)
    bad_ip[14 + 8] ^= 0x01
    bp = parse_frame(bytes(bad_ip))
    check("corrupt ip checksum detected", bp is not None and not bp["ip_checksum_valid"])

    # Raw plan reference for the fixture.
    hs = lib.build_client_hello("www.example.com", True, 0)
    flight, _recs, _vers = lib.wrap_tls_records(hs, [], [3])
    plan = expected_raw_exec_plan(flight)
    check("plan cuts 1,68", plan["cuts"] == [1, 68], str(plan["cuts"]))
    check("plan 4 frames", len(plan["frames"]) == 4)
    check("plan fake frame", plan["frames"][0]["fake"] and
          plan["frames"][0]["payload"] == RAW_EXEC_BLOB and
          plan["frames"][0]["seq_off"] == ((-1000) & 0xFFFFFFFF))
    check("plan real slices", [len(f["payload"]) for f in plan["frames"][1:]] == [1, 67, 8] and
          b"".join(f["payload"] for f in plan["frames"][1:]) == flight)

    # Raw-exec verification passes on well-formed synthetic capture.
    capture, client, peer, flight, suffix = _selftest_build_case(True)
    try:
        summary = verify_wire_raw_exec(capture, client, peer, flight, suffix,
                                       "10.78.0.1", "10.78.0.2", 443)
        check("raw-exec verify passes", summary["ts_negotiated"] and
              summary["plan_frames"] == 4 and summary["base_seq"] == 1001 and
              summary["fake_seq"] == 1 and summary["cuts"] == [1, 68] and
              summary["tsval"] == 3333)
    except CheckError as e:
        failures.append("raw-exec synthetic verify failed: %s" % e)

    # No-TS variant passes and requires absence of TS options.
    capture_nt, client_nt, peer_nt, flight_nt, suffix_nt = _selftest_build_case(False)
    try:
        summary = verify_wire_raw_exec(capture_nt, client_nt, peer_nt, flight_nt,
                                       suffix_nt, "10.78.0.1", "10.78.0.2", 443)
        check("raw-exec no-TS verify passes", not summary["ts_negotiated"])
    except CheckError as e:
        failures.append("raw-exec no-TS verify failed: %s" % e)

    # Mutations that must fail verification.
    cap_f = [dict(f) for f in capture["frames"]]
    expect_fail("missing fake frame",
                lambda: verify_wire_raw_exec(
                    {"captured": True, "error": None, "frames": cap_f[2:]},
                    client, peer, flight, suffix, "10.78.0.1", "10.78.0.2", 443))

    def original_prefix_before_fake():
        c = {"captured": True, "error": None, "frames": []}
        client_ip = socket.inet_aton("10.78.0.1")
        server_ip_b = socket.inet_aton("10.78.0.2")
        eths = []
        syn_f = next(f for f in capture["frames"] if f["tcp_flags"] & FLAG_SYN and
                     not f["tcp_flags"] & FLAG_ACK)
        synack_f = next(f for f in capture["frames"] if f["tcp_flags"] & FLAG_SYN and
                        f["tcp_flags"] & FLAG_ACK)
        eths.append(_synth_frame(client_ip, server_ip_b, 40123, 443, 1000, 0,
                                 FLAG_SYN, 64240, b"", ts=(1111, 0)))
        eths.append(_synth_frame(server_ip_b, client_ip, 443, 40123, 5000, 1001,
                                 FLAG_SYN | FLAG_ACK, 64240, b"", ts=(2222, 1111)))
        eths.append(_synth_frame(client_ip, server_ip_b, 40123, 443, 1001, 5001,
                                 0x18, 64240, flight, ts=(2222, 0)))
        for exp in expected_raw_exec_plan(flight)["frames"]:
            eths.append(_synth_frame(client_ip, server_ip_b, 40123, 443,
                                     (1001 + exp["seq_off"]) & 0xFFFFFFFF, 5001,
                                     0x18, 502, exp["payload"], ts=(3333, 0)))
        eths.append(_synth_frame(client_ip, server_ip_b, 40123, 443,
                                 (1001 + len(flight)) & 0xFFFFFFFF, 5001,
                                 0x18, 64240, suffix, ts=(3333, 0)))
        c["frames"] = _capture_from_eth(eths, "10.78.0.2", 443)["frames"]
        del syn_f, synack_f
        verify_wire_raw_exec(c, client, peer, flight, suffix,
                             "10.78.0.1", "10.78.0.2", 443)
    expect_fail("original prefix before fake", original_prefix_before_fake)

    def swapped_real():
        eths = []
        client_ip = socket.inet_aton("10.78.0.1")
        server_ip_b = socket.inet_aton("10.78.0.2")
        eths.append(_synth_frame(client_ip, server_ip_b, 40123, 443, 1000, 0,
                                 FLAG_SYN, 64240, b"", ts=(1111, 0)))
        eths.append(_synth_frame(server_ip_b, client_ip, 443, 40123, 5000, 1001,
                                 FLAG_SYN | FLAG_ACK, 64240, b"", ts=(2222, 1111)))
        fr = expected_raw_exec_plan(flight)["frames"]
        order = [fr[0], fr[2], fr[1], fr[3]]
        for exp in order:
            eths.append(_synth_frame(client_ip, server_ip_b, 40123, 443,
                                     (1001 + exp["seq_off"]) & 0xFFFFFFFF, 5001,
                                     0x18, 502, exp["payload"], ts=(3333, 0)))
        eths.append(_synth_frame(client_ip, server_ip_b, 40123, 443,
                                 (1001 + len(flight)) & 0xFFFFFFFF, 5001,
                                 0x18, 64240, suffix, ts=(3333, 0)))
        verify_wire_raw_exec(_capture_from_eth(eths, "10.78.0.2", 443), client,
                             peer, flight, suffix, "10.78.0.1", "10.78.0.2", 443)
    expect_fail("real frames out of order", swapped_real)

    def bad_checksum():
        eths = []
        client_ip = socket.inet_aton("10.78.0.1")
        server_ip_b = socket.inet_aton("10.78.0.2")
        eths.append(_synth_frame(client_ip, server_ip_b, 40123, 443, 1000, 0,
                                 FLAG_SYN, 64240, b"", ts=(1111, 0)))
        eths.append(_synth_frame(server_ip_b, client_ip, 443, 40123, 5000, 1001,
                                 FLAG_SYN | FLAG_ACK, 64240, b"", ts=(2222, 1111)))
        fr = expected_raw_exec_plan(flight)["frames"]
        for i, exp in enumerate(fr):
            frame = _synth_frame(client_ip, server_ip_b, 40123, 443,
                                 (1001 + exp["seq_off"]) & 0xFFFFFFFF, 5001,
                                 0x18, 502, exp["payload"], ts=(3333, 0))
            if i == 2:
                frame = bytearray(frame)
                frame[-2] ^= 0xFF
                frame = bytes(frame)
            eths.append(frame)
        eths.append(_synth_frame(client_ip, server_ip_b, 40123, 443,
                                 (1001 + len(flight)) & 0xFFFFFFFF, 5001,
                                 0x18, 64240, suffix, ts=(3333, 0)))
        verify_wire_raw_exec(_capture_from_eth(eths, "10.78.0.2", 443), client,
                             peer, flight, suffix, "10.78.0.1", "10.78.0.2", 443)
    expect_fail("corrupt raw frame checksum", bad_checksum)

    def window_probe():
        eths = []
        client_ip = socket.inet_aton("10.78.0.1")
        server_ip_b = socket.inet_aton("10.78.0.2")
        eths.append(_synth_frame(client_ip, server_ip_b, 40123, 443, 1000, 0,
                                 FLAG_SYN, 64240, b"", ts=(1111, 0)))
        eths.append(_synth_frame(server_ip_b, client_ip, 443, 40123, 5000, 1001,
                                 FLAG_SYN | FLAG_ACK, 64240, b"", ts=(2222, 1111)))
        eths.append(_synth_frame(client_ip, server_ip_b, 40123, 443, 1000, 5001,
                                 0x18, 64240, bytes([flight[-1]]), ts=(2222, 0)))
        for exp in expected_raw_exec_plan(flight)["frames"]:
            eths.append(_synth_frame(client_ip, server_ip_b, 40123, 443,
                                     (1001 + exp["seq_off"]) & 0xFFFFFFFF, 5001,
                                     0x18, 502, exp["payload"], ts=(3333, 0)))
        eths.append(_synth_frame(client_ip, server_ip_b, 40123, 443,
                                 (1001 + len(flight)) & 0xFFFFFFFF, 5001,
                                 0x18, 64240, suffix, ts=(3333, 0)))
        verify_wire_raw_exec(_capture_from_eth(eths, "10.78.0.2", 443), client,
                             peer, flight, suffix, "10.78.0.1", "10.78.0.2", 443)
    expect_fail("window probe packet", window_probe)

    def wrong_window():
        eths = []
        client_ip = socket.inet_aton("10.78.0.1")
        server_ip_b = socket.inet_aton("10.78.0.2")
        eths.append(_synth_frame(client_ip, server_ip_b, 40123, 443, 1000, 0,
                                 FLAG_SYN, 64240, b"", ts=(1111, 0)))
        eths.append(_synth_frame(server_ip_b, client_ip, 443, 40123, 5000, 1001,
                                 FLAG_SYN | FLAG_ACK, 64240, b"", ts=(2222, 1111)))
        for i, exp in enumerate(expected_raw_exec_plan(flight)["frames"]):
            eths.append(_synth_frame(client_ip, server_ip_b, 40123, 443,
                                     (1001 + exp["seq_off"]) & 0xFFFFFFFF, 5001,
                                     0x18, 501 if i == 0 else 502, exp["payload"],
                                     ts=(3333, 0)))
        eths.append(_synth_frame(client_ip, server_ip_b, 40123, 443,
                                 (1001 + len(flight)) & 0xFFFFFFFF, 5001,
                                 0x18, 64240, suffix, ts=(3333, 0)))
        verify_wire_raw_exec(_capture_from_eth(eths, "10.78.0.2", 443), client,
                             peer, flight, suffix, "10.78.0.1", "10.78.0.2", 443)
    expect_fail("wrong raw window", wrong_window)

    # Passthrough verification: normal frames pass, fake blob injection fails.
    def build_passthrough(add_fake=False):
        eths = []
        client_ip = socket.inet_aton("10.78.0.1")
        server_ip_b = socket.inet_aton("10.78.0.2")
        eths.append(_synth_frame(client_ip, server_ip_b, 40123, 443, 1000, 0,
                                 FLAG_SYN, 64240, b"", ts=(1111, 0)))
        eths.append(_synth_frame(server_ip_b, client_ip, 443, 40123, 5000, 1001,
                                 FLAG_SYN | FLAG_ACK, 64240, b"", ts=(2222, 1111)))
        if add_fake:
            eths.append(_synth_frame(client_ip, server_ip_b, 40123, 443, 1001,
                                     5001, 0x18, 502, RAW_EXEC_BLOB, ts=(3333, 0)))
        eths.append(_synth_frame(client_ip, server_ip_b, 40123, 443, 1001, 5001,
                                 0x18, 64240, flight[:20], ts=(2222, 0)))
        eths.append(_synth_frame(client_ip, server_ip_b, 40123, 443, 1021, 5001,
                                 0x18, 64240, flight[20:] + suffix, ts=(2222, 0)))
        return _capture_from_eth(eths, "10.78.0.2", 443)
    cap_pt = build_passthrough(False)
    try:
        s = verify_wire_passthrough(cap_pt, client, peer, flight, suffix,
                                    "10.78.0.1", "10.78.0.2", 443, 4)
        check("passthrough verify passes", not s["fake_blob_observed"] and
              s["data_frames"] == 2)
    except CheckError as e:
        failures.append("passthrough synthetic verify failed: %s" % e)
    cap_pt_fake = build_passthrough(True)
    expect_fail("passthrough fake injection",
                lambda: verify_wire_passthrough(
                    cap_pt_fake, client, peer, flight, suffix,
                    "10.78.0.1", "10.78.0.2", 443, 4))

    if failures:
        for f in failures:
            sys.stderr.write("rawcap selftest FAIL: %s\n" % f)
        return 1
    print("rawcap selftest: ok")
    return 0


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def cmd_verify_wire(args):
    capture = load_json(args.capture)
    client = load_json(args.client)
    peer = load_json(args.peer) if args.peer else None
    hs = lib.build_client_hello(args.sni, True, 0)
    flight, _recs, _vers = lib.wrap_tls_records(hs, [], [3])
    suffix = lib.pattern_bytes(args.suffix_size, args.suffix_seed)
    try:
        if args.mode == "raw-exec":
            summary = verify_wire_raw_exec(
                capture, client, peer, flight, suffix, args.expected_source,
                args.server_ip, args.port)
        elif args.mode == "passthrough":
            summary = verify_wire_passthrough(
                capture, client, peer, flight, suffix, args.expected_source,
                args.server_ip, args.port, args.ip_version)
        else:
            raise CheckError("unknown mode %r" % args.mode)
    except (CheckError, OSError, ValueError, KeyError) as e:
        print("rawcap verify-wire: %s" % e)
        if args.out:
            write_json(args.out, {"schema": 1, "mode": args.mode,
                                  "status": "fail", "error": str(e)})
        return 1
    summary["schema"] = 1
    summary["status"] = "pass"
    if args.out:
        write_json(args.out, summary)
    print("rawcap verify-wire: ok %s" %
          json.dumps(summary, sort_keys=True))
    return 0


def parse_args(argv):
    p = argparse.ArgumentParser(description="Desync2 raw netns harness helpers")
    sub = p.add_subparsers(dest="cmd")

    sp = sub.add_parser("selftest")
    sp.set_defaults(func=lambda a: selftest())

    sp = sub.add_parser("probe-caps")
    sp.add_argument("--out", default="")
    sp.set_defaults(func=cmd_probe_caps)

    sp = sub.add_parser("capture")
    sp.add_argument("--iface", required=True)
    sp.add_argument("--server-ip", required=True)
    sp.add_argument("--port", type=int, required=True)
    sp.add_argument("--out", required=True)
    sp.add_argument("--ready-file", default="")
    sp.add_argument("--timeout", type=float, default=70.0)
    sp.set_defaults(func=cmd_capture)

    sp = sub.add_parser("watch-fds")
    sp.add_argument("--pid", type=int, required=True)
    sp.add_argument("--out", required=True)
    sp.add_argument("--interval", type=float, default=0.005)
    sp.add_argument("--duration", type=float, default=120.0)
    sp.add_argument("--once", action="store_true")
    sp.set_defaults(func=cmd_watch_fds)

    sp = sub.add_parser("verify-wire")
    sp.add_argument("--mode", choices=["raw-exec", "passthrough"], required=True)
    sp.add_argument("--capture", required=True)
    sp.add_argument("--client", required=True)
    sp.add_argument("--peer", default="")
    sp.add_argument("--sni", default="www.example.com")
    sp.add_argument("--suffix-size", type=int, default=0)
    sp.add_argument("--suffix-seed", type=int, default=0)
    sp.add_argument("--server-ip", default="10.78.0.2")
    sp.add_argument("--port", type=int, default=443)
    sp.add_argument("--expected-source", default="10.78.0.1")
    sp.add_argument("--ip-version", type=int, choices=[4, 6], default=4)
    sp.add_argument("--out", default="")
    sp.set_defaults(func=cmd_verify_wire)

    args = p.parse_args(argv)
    if not getattr(args, "func", None):
        p.print_usage(sys.stderr)
        return 2
    return args.func(args)


def main(argv=None):
    return parse_args(sys.argv[1:] if argv is None else argv)


if __name__ == "__main__":
    sys.exit(main())
