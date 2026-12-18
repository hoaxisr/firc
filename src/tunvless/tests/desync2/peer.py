#!/usr/bin/env python3
"""Server-side fixtures for the Desync2 netns harness.

Runs inside the server namespace (d2s) and binds the real destination address.
Modes:
  stream      raw TCP fixture: read until EOF, summarize TLS/HTTP stream, send
              a deterministic reply, linger briefly to count extra connections
  tls-server  real TLS endpoint using a generated temp certificate
  server-first  send a banner immediately, then echo the client's line
  udp         UDP collector (reports source/len/hash of every datagram)

Writes one JSON result to --out (and optionally a packet-capture summary to
--frames-out).  All payloads are deterministic; no timing is asserted here.
"""

import argparse
import errno
import hashlib
import json
import os
import signal
import socket
import ssl
import struct
import sys
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import d2netlib as lib

STOP = threading.Event()
READY_SIGNALED = False


def handle_term(_signum, _frame):
    STOP.set()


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


def signal_ready(args):
    global READY_SIGNALED
    READY_SIGNALED = True
    if args.ready_file:
        tmp = "%s.tmp.%d" % (args.ready_file, os.getpid())
        with open(tmp, "w") as f:
            f.write("READY\n")
        os.replace(tmp, args.ready_file)
    print("READY", flush=True)


def make_tcp_socket(bind_addr, port, backlog=9):
    family = socket.AF_INET6 if ":" in bind_addr else socket.AF_INET
    s = socket.socket(family, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    if family == socket.AF_INET6:
        try:
            s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
        except OSError:
            pass
    s.bind((bind_addr, port))
    s.listen(backlog)
    return s


def accept_one(sock, timeout, stop):
    end = time.monotonic() + timeout
    while not stop.is_set():
        left = end - time.monotonic()
        if left <= 0:
            return None
        sock.settimeout(min(0.2, left))
        try:
            return sock.accept()
        except socket.timeout:
            continue
        except InterruptedError:
            continue
        except OSError as e:
            if e.errno == errno.EINTR:
                continue
            return None
    return None


def recv_until_close(conn, timeout, max_bytes, stop):
    buf = bytearray()
    deadline = time.monotonic() + timeout
    conn.settimeout(0.2)
    while not stop.is_set() and time.monotonic() < deadline:
        try:
            chunk = conn.recv(65536)
        except socket.timeout:
            continue
        except InterruptedError:
            continue
        except (ConnectionResetError, OSError):
            break
        if not chunk:
            break
        buf.extend(chunk)
        if len(buf) >= max_bytes:
            break
    return bytes(buf[:max_bytes])


def recv_until_marker(conn, marker, timeout, max_bytes, stop):
    buf = bytearray()
    deadline = time.monotonic() + timeout
    conn.settimeout(0.2)
    while not stop.is_set() and time.monotonic() < deadline:
        if marker in buf:
            break
        try:
            chunk = conn.recv(65536)
        except socket.timeout:
            continue
        except InterruptedError:
            continue
        except (ConnectionResetError, ssl.SSLError, OSError):
            break
        if not chunk:
            break
        buf.extend(chunk)
        if len(buf) >= max_bytes:
            break
    return bytes(buf[:max_bytes])


def linger_extra_connections(sock, args, res):
    if args.linger_ms <= 0:
        return
    end = time.monotonic() + args.linger_ms / 1000.0
    while not STOP.is_set() and time.monotonic() < end:
        item = accept_one(sock, min(0.1, max(0.0, end - time.monotonic())), STOP)
        if item is None:
            break
        conn, addr = item
        res["connection_count"] += 1
        res["sources"].append(addr[0])
        res["connections"].append({
            "source_ip": addr[0],
            "source_port": addr[1],
            "extra": True,
        })
        try:
            conn.close()
        except OSError:
            pass


class PacketCapture(threading.Thread):
    """Informational AF_PACKET capture on the server veth (never an assertion)."""

    def __init__(self, iface, server_ip, port):
        super().__init__(daemon=True)
        self.iface = iface
        self.server_ip = server_ip
        self.port = int(port)
        self.stop = threading.Event()
        self.error = None
        self.c2s = {"segments": 0, "bytes": 0, "sample_lengths": []}
        self.s2c = {"segments": 0, "bytes": 0, "sample_lengths": []}
        self._h2 = hashlib.sha256()
        self._h2s = hashlib.sha256()
        self.captured = False

    def _parse(self, data):
        if len(data) < 14:
            return None
        ethertype = struct.unpack("!H", data[12:14])[0]
        off = 14
        if ethertype == 0x8100 and len(data) >= 18:
            ethertype = struct.unpack("!H", data[16:18])[0]
            off = 18
        if ethertype == 0x0800:
            if len(data) < off + 20:
                return None
            ip = data[off:]
            ihl = (ip[0] & 0x0F) * 4
            if ihl < 20 or ip[9] != 6 or len(ip) < ihl + 20:
                return None
            src = socket.inet_ntop(socket.AF_INET, ip[12:16])
            dst = socket.inet_ntop(socket.AF_INET, ip[16:20])
            total = struct.unpack("!H", ip[2:4])[0]
            if total and total < ihl + 20:
                return None
            ip = ip[:total] if total and total <= len(ip) else ip
            tcp = ip[ihl:]
        elif ethertype == 0x86DD:
            if len(data) < off + 40:
                return None
            ip6 = data[off:]
            if ip6[6] != 6:
                return None
            src = socket.inet_ntop(socket.AF_INET6, ip6[8:24])
            dst = socket.inet_ntop(socket.AF_INET6, ip6[24:40])
            plen = struct.unpack("!H", ip6[4:6])[0]
            ip6 = ip6[:40 + plen] if 40 + plen <= len(ip6) else ip6
            tcp = ip6[40:]
        else:
            return None
        if len(tcp) < 20:
            return None
        doff = (tcp[12] >> 4) * 4
        if doff < 20 or len(tcp) < doff:
            return None
        sport, dport = struct.unpack("!HH", tcp[:4])
        payload = tcp[doff:]
        if not payload:
            return None
        return src, dst, sport, dport, payload

    def run(self):
        try:
            sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0003))
            sock.bind((self.iface, 0))
            sock.settimeout(0.2)
        except OSError as e:
            self.error = "AF_PACKET unavailable: %s" % e
            return
        self.captured = True
        try:
            while not self.stop.is_set():
                try:
                    data = sock.recv(65535)
                except socket.timeout:
                    continue
                except OSError:
                    break
                parsed = self._parse(data)
                if parsed is None:
                    continue
                src, dst, sport, dport, payload = parsed
                if dst == self.server_ip and dport == self.port:
                    side = self.c2s
                    self._h2.update(payload)
                elif src == self.server_ip and sport == self.port:
                    side = self.s2c
                    self._h2s.update(payload)
                else:
                    continue
                side["segments"] += 1
                side["bytes"] += len(payload)
                if len(side["sample_lengths"]) < 32:
                    side["sample_lengths"].append(len(payload))
        finally:
            try:
                sock.close()
            except OSError:
                pass

    def summary(self):
        out = {
            "iface": self.iface,
            "server_ip": self.server_ip,
            "port": self.port,
            "captured": self.captured,
            "error": self.error,
            "note": "informational only: kernel segmentation/coalescing is not asserted",
            "client_to_server": dict(self.c2s),
            "server_to_client": dict(self.s2c),
        }
        if self.captured:
            out["client_to_server"]["payload_sha256"] = self._h2.hexdigest()
            out["server_to_client"]["payload_sha256"] = self._h2s.hexdigest()
        return out


def handle_stream_conn(conn, addr, args):
    start = time.monotonic()
    raw = recv_until_close(conn, args.timeout, args.max_bytes, STOP)
    entry = {
        "source_ip": addr[0],
        "source_port": addr[1],
        "duration_ms_informational": int((time.monotonic() - start) * 1000),
    }
    entry.update(lib.summarize_stream(raw))
    if args.save_raw:
        with open(args.save_raw, "wb") as f:
            f.write(raw)
    reply = lib.pattern_bytes(args.reply_size, args.reply_seed)
    try:
        conn.sendall(reply)
        try:
            conn.shutdown(socket.SHUT_WR)
        except OSError:
            pass
    except OSError as e:
        entry["reply_error"] = str(e)
    entry["reply_len"] = len(reply)
    entry["reply_sha256"] = lib.sha256_hex(reply)
    try:
        conn.close()
    except OSError:
        pass
    return entry


def run_stream(args, res):
    sock = make_tcp_socket(args.bind, args.port)
    signal_ready(args)
    try:
        if args.listen_only_ms > 0:
            end = time.monotonic() + args.listen_only_ms / 1000.0
            while not STOP.is_set() and time.monotonic() < end:
                item = accept_one(sock, min(0.2, max(0.0, end - time.monotonic())), STOP)
                if item is None:
                    continue
                conn, addr = item
                res["connection_count"] += 1
                res["sources"].append(addr[0])
                res["connections"].append({
                    "source_ip": addr[0],
                    "source_port": addr[1],
                    "source_ip_hex": socket.inet_pton(
                        socket.AF_INET6 if ":" in addr[0] else socket.AF_INET, addr[0]).hex(),
                    "listen_only": True,
                })
                try:
                    conn.close()
                except OSError:
                    pass
            return
        item = accept_one(sock, args.accept_timeout, STOP)
        if item is None:
            return
        conn, addr = item
        entry = handle_stream_conn(conn, addr, args)
        res["connections"].append(entry)
        res["sources"].append(addr[0])
        res["connection_count"] = 1
        linger_extra_connections(sock, args, res)
    finally:
        try:
            sock.close()
        except OSError:
            pass


def run_tls_server(args, res):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(args.cert, args.key)
    sock = make_tcp_socket(args.bind, args.port)
    signal_ready(args)
    try:
        item = accept_one(sock, args.accept_timeout, STOP)
        if item is None:
            return
        conn, addr = item
        entry = {"source_ip": addr[0], "source_port": addr[1], "handshake_ok": False}
        try:
            tls = ctx.wrap_socket(conn, server_side=True)
            entry["handshake_ok"] = True
            entry["tls_version"] = tls.version()
        except (ssl.SSLError, OSError) as e:
            entry["error"] = repr(e)
            try:
                conn.close()
            except OSError:
                pass
            res["connections"].append(entry)
            res["sources"].append(addr[0])
            res["connection_count"] = 1
            linger_extra_connections(sock, args, res)
            return
        raw = recv_until_marker(tls, b"\n", args.timeout, args.max_bytes, STOP)
        entry["request_len"] = len(raw)
        entry["request_sha256"] = lib.sha256_hex(raw)
        entry["request_text"] = raw.decode("utf-8", "replace")[:200]
        reply = lib.pattern_bytes(args.reply_size, args.reply_seed)
        try:
            tls.sendall(reply)
            try:
                tls.shutdown(socket.SHUT_WR)
            except (OSError, ssl.SSLError):
                pass
        except (OSError, ssl.SSLError) as e:
            entry["reply_error"] = repr(e)
        entry["reply_len"] = len(reply)
        entry["reply_sha256"] = lib.sha256_hex(reply)
        try:
            tls.close()
        except (OSError, ssl.SSLError):
            pass
        res["connections"].append(entry)
        res["sources"].append(addr[0])
        res["connection_count"] = 1
        linger_extra_connections(sock, args, res)
    finally:
        try:
            sock.close()
        except OSError:
            pass


def run_server_first(args, res):
    sock = make_tcp_socket(args.bind, args.port)
    signal_ready(args)
    banner = args.banner.encode("latin-1")
    try:
        item = accept_one(sock, args.accept_timeout, STOP)
        if item is None:
            return
        conn, addr = item
        entry = {"source_ip": addr[0], "source_port": addr[1]}
        try:
            conn.sendall(banner)
        except OSError as e:
            entry["banner_error"] = str(e)
        raw = recv_until_marker(conn, b"\n", args.timeout, args.max_bytes, STOP)
        entry["request_len"] = len(raw)
        entry["request_sha256"] = lib.sha256_hex(raw)
        entry["request_text"] = raw.decode("utf-8", "replace")[:200]
        entry["banner_len"] = len(banner)
        entry["banner_sha256"] = lib.sha256_hex(banner)
        reply = b"ECHO:" + raw
        try:
            conn.sendall(reply)
            try:
                conn.shutdown(socket.SHUT_WR)
            except OSError:
                pass
        except OSError as e:
            entry["reply_error"] = str(e)
        entry["reply_len"] = len(reply)
        entry["reply_sha256"] = lib.sha256_hex(reply)
        try:
            conn.close()
        except OSError:
            pass
        res["connections"].append(entry)
        res["sources"].append(addr[0])
        res["connection_count"] = 1
        linger_extra_connections(sock, args, res)
    finally:
        try:
            sock.close()
        except OSError:
            pass


def run_udp(args, res):
    family = socket.AF_INET6 if ":" in args.bind else socket.AF_INET
    sock = socket.socket(family, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind((args.bind, args.port))
    signal_ready(args)
    datagrams = []
    end = time.monotonic() + args.udp_duration
    try:
        while not STOP.is_set() and time.monotonic() < end:
            left = end - time.monotonic()
            if left <= 0:
                break
            sock.settimeout(min(0.2, left))
            try:
                data, addr = sock.recvfrom(65535)
            except socket.timeout:
                continue
            except InterruptedError:
                continue
            except OSError:
                break
            datagrams.append({
                "src": addr[0],
                "sport": addr[1],
                "len": len(data),
                "sha256": lib.sha256_hex(data),
                "prefix_hex": data[:16].hex(),
            })
    finally:
        try:
            sock.close()
        except OSError:
            pass
    res["datagrams"] = datagrams
    res["datagram_count"] = len(datagrams)


def parse_args(argv):
    p = argparse.ArgumentParser(description="Desync2 netns server fixtures")
    p.add_argument("--selftest", action="store_true")
    p.add_argument("--mode", default="stream",
                   choices=["stream", "tls-server", "server-first", "udp"])
    p.add_argument("--bind", default="127.0.0.1")
    p.add_argument("--port", type=int, default=443)
    p.add_argument("--out", default="")
    p.add_argument("--ready-file", default="")
    p.add_argument("--frames-out", default="")
    p.add_argument("--save-raw", default="")
    p.add_argument("--iface", default="")
    p.add_argument("--timeout", type=float, default=10.0)
    p.add_argument("--accept-timeout", type=float, default=5.0)
    p.add_argument("--linger-ms", type=int, default=300)
    p.add_argument("--reply-size", type=int, default=64)
    p.add_argument("--reply-seed", type=int, default=7)
    p.add_argument("--max-bytes", type=int, default=8 * 1024 * 1024)
    p.add_argument("--listen-only-ms", type=int, default=0)
    p.add_argument("--udp-duration", type=float, default=2.0)
    p.add_argument("--banner", default="SSH-2.0-D2Fixture\r\n")
    p.add_argument("--cert", default="")
    p.add_argument("--key", default="")
    return p.parse_args(argv)


def main(argv=None):
    args = parse_args(sys.argv[1:] if argv is None else argv)
    if args.selftest:
        return lib.selftest()
    if not args.out:
        sys.stderr.write("peer.py: --out is required\n")
        return 2
    signal.signal(signal.SIGTERM, handle_term)
    signal.signal(signal.SIGINT, handle_term)
    res = {
        "mode": args.mode,
        "bind": args.bind,
        "port": args.port,
        "connection_count": 0,
        "connections": [],
        "sources": [],
        "error": None,
        "capture": None,
    }
    capture = None
    rc = 0
    try:
        if args.mode == "stream":
            if args.iface:
                capture = PacketCapture(args.iface, args.bind, args.port)
                capture.start()
                time.sleep(0.05)
            run_stream(args, res)
        elif args.mode == "tls-server":
            if not args.cert or not args.key:
                raise RuntimeError("--cert and --key are required for tls-server")
            run_tls_server(args, res)
        elif args.mode == "server-first":
            run_server_first(args, res)
        elif args.mode == "udp":
            run_udp(args, res)
    except Exception as e:  # write an error artifact, fail loudly via non-zero exit
        res["error"] = repr(e)
        if not READY_SIGNALED:
            rc = 1
    finally:
        if capture is not None:
            capture.stop.set()
            capture.join(timeout=1.0)
            res["capture"] = capture.summary()
            if args.frames_out:
                write_json(args.frames_out, res["capture"])
        write_json(args.out, res)
    return rc


if __name__ == "__main__":
    sys.exit(main())
