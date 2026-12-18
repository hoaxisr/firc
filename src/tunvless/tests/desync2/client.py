#!/usr/bin/env python3
"""Client-side fixtures for the Desync2 netns harness.

Runs inside the client namespace (d2c) and connects through the router's real
destination 10.78.0.2:443 (or IPv6 fd00:78.2).  Every payload is deterministic
and the expected server stream hash is computed independently (d2netlib.py) so
byte-exactness can be asserted without relying on wire segmentation.
"""

import argparse
import json
import os
import socket
import ssl
import struct
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import d2netlib as lib

HERE = os.path.dirname(os.path.abspath(__file__))
TESTS_DIR = os.path.abspath(os.path.join(HERE, ".."))


def write_json(path, obj):
    directory = os.path.dirname(os.path.abspath(path))
    if directory:
        os.makedirs(directory, exist_ok=True)
    tmp = "%s.tmp.%d" % (path, os.getpid())
    with open(tmp, "w") as f:
        json.dump(obj, f, sort_keys=True, indent=2)
        f.write("\n")
    os.replace(tmp, path)


def parse_int_list(text, base=10):
    if not text:
        return []
    return [int(x.strip(), base) for x in text.split(",") if x.strip() != ""]


def recv_until_close(sock, timeout):
    buf = bytearray()
    reset = False
    timed_out = False
    deadline = time.monotonic() + timeout
    while True:
        left = deadline - time.monotonic()
        if left <= 0:
            timed_out = True
            break
        sock.settimeout(min(1.0, left))
        try:
            chunk = sock.recv(65536)
        except socket.timeout:
            timed_out = True
            break
        except ssl.SSLZeroReturnError:
            break
        except ssl.SSLEOFError:
            break
        except ConnectionResetError:
            reset = True
            break
        except OSError:
            reset = True
            break
        if not chunk:
            break
        buf.extend(chunk)
    return bytes(buf), reset, timed_out


def recv_until_marker(sock, marker, timeout, max_bytes=8192):
    buf = bytearray()
    deadline = time.monotonic() + timeout
    while marker not in buf and time.monotonic() < deadline and len(buf) < max_bytes:
        left = deadline - time.monotonic()
        sock.settimeout(min(0.5, max(0.01, left)))
        try:
            chunk = sock.recv(4096)
        except socket.timeout:
            continue
        except (ConnectionResetError, OSError):
            break
        if not chunk:
            break
        buf.extend(chunk)
    return bytes(buf)


def tcp_connect(host, port, timeout):
    sock = socket.create_connection((host, port), timeout=timeout)
    try:
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    except OSError:
        pass
    sock.settimeout(timeout)
    return sock


def finish_reply(sock, result, args, timeout):
    reply, reset, timed_out = recv_until_close(sock, timeout)
    expected_reply = lib.pattern_bytes(args.reply_size, args.reply_seed)
    result.update({
        "reply_len": len(reply),
        "reply_sha256": lib.sha256_hex(reply),
        "reply_reset": reset,
        "reply_timed_out": timed_out,
        "reply_expected_len": len(expected_reply),
        "reply_expected_sha256": lib.sha256_hex(expected_reply),
    })
    if not args.no_compare_reply:
        result["reply_matches_expected"] = reply == expected_reply


def run_tls_raw(args, result):
    if args.bad_tls:
        sent = bytes.fromhex("16030300050200000100")
        raw_flight = sent
        suffix = b""
        expected_server = sent
    elif args.raw_hex:
        sent = bytes.fromhex(args.raw_hex)
        raw_flight = sent
        suffix = b""
        expected_server = sent
    elif args.raw_text:
        sent = args.raw_text.encode("latin-1")
        raw_flight = sent
        suffix = b""
        expected_server = sent
    else:
        hs = lib.build_client_hello(
            sni=args.sni, include_sni=not args.no_sni, pad_bytes=args.pad
        )
        chunks = parse_int_list(args.record_chunks, 10)
        minors = parse_int_list(args.record_minors, 16)
        raw_flight, rec_lengths, rec_versions = lib.wrap_tls_records(hs, chunks, minors)
        suffix = lib.pattern_bytes(args.suffix_size, args.suffix_seed)
        sent = raw_flight + suffix
        anchors = lib.parse_client_hello_anchors(hs)
        cuts, _ = lib.resolve_cuts_hs(hs, [("sni", 1), ("midsld", 0)])
        expected_server = sent
        result.update({
            "handshake_len": len(hs),
            "handshake_sha256": lib.sha256_hex(hs),
            "has_sni": bool(anchors["has_host"]),
            "sni": anchors["sni"],
            "host_offset": anchors["host"],
            "host_end_offset": anchors["host_end"],
            "sniext_offset": anchors["sniext"],
            "mid_offset": anchors["mid"],
            "extlen_offset": anchors["extlen"],
            "raw_record_lengths": rec_lengths,
            "raw_record_versions": rec_versions,
            "suffix_len": len(suffix),
            "suffix_sha256": lib.sha256_hex(suffix),
            "cuts_sni1_midsld": cuts,
        })
        if args.expected_tlsrec:
            if cuts:
                rewritten, exp_recs = lib.expected_tlsrec(hs, cuts, raw_flight[1:3])
            else:
                rewritten, exp_recs = raw_flight, rec_lengths
            expected_server = rewritten + suffix
            result.update({
                "expected_tlsrec_applied": bool(cuts),
                "expected_tlsrec_len": len(rewritten),
                "expected_tlsrec_sha256": lib.sha256_hex(rewritten),
                "expected_tlsrec_record_lengths": exp_recs,
                "expected_tlsrec_record_versions": [
                    raw_flight[1:3].hex() for _ in exp_recs
                ],
            })
    result.update({
        "mode": "tls-raw",
        "host": args.host,
        "port": args.port,
        "sent_len": len(sent),
        "sent_sha256": lib.sha256_hex(sent),
        "flight_raw_len": len(raw_flight),
        "suffix_len": result.get("suffix_len", len(suffix)),
        "suffix_sha256": result.get("suffix_sha256", lib.sha256_hex(suffix)),
        "expected_server_len": len(expected_server),
        "expected_server_sha256": lib.sha256_hex(expected_server),
    })
    try:
        sock = tcp_connect(args.host, args.port, args.timeout)
    except OSError as e:
        result["error"] = "connect: %s" % e
        return
    try:
        sock.sendall(sent)
        try:
            sock.shutdown(socket.SHUT_WR)
        except OSError:
            pass
        finish_reply(sock, result, args, args.timeout)
    except OSError as e:
        result["error"] = "io: %s" % e
    finally:
        try:
            sock.close()
        except OSError:
            pass


def run_http(args, result):
    req = lib.build_http_request(
        method=args.method,
        host=args.http_host,
        path=args.path,
        body_size=args.body_size,
        body_seed=args.body_seed,
    )
    sent = req["raw"]
    result.update({
        "mode": "http",
        "host": args.host,
        "port": args.port,
        "request_method": req["method"],
        "request_path": req["path"],
        "request_host": req["host"],
        "header_len": len(req["headers"]),
        "body_len": len(req["body"]),
        "body_sha256": lib.sha256_hex(req["body"]),
        "sent_len": len(sent),
        "sent_sha256": lib.sha256_hex(sent),
        "expected_server_len": len(sent),
        "expected_server_sha256": lib.sha256_hex(sent),
    })
    try:
        sock = tcp_connect(args.host, args.port, args.timeout)
    except OSError as e:
        result["error"] = "connect: %s" % e
        return
    try:
        sock.sendall(sent)
        try:
            sock.shutdown(socket.SHUT_WR)
        except OSError:
            pass
        finish_reply(sock, result, args, args.timeout)
    except OSError as e:
        result["error"] = "io: %s" % e
    finally:
        try:
            sock.close()
        except OSError:
            pass


def run_tls_real(args, result):
    result.update({
        "mode": "tls-real",
        "host": args.host,
        "port": args.port,
        "servername": args.servername,
        "handshake_ok": False,
    })
    message = (args.message + "\n").encode("utf-8")
    result["request_len"] = len(message)
    result["request_sha256"] = lib.sha256_hex(message)
    expected_reply = lib.pattern_bytes(args.reply_size, args.reply_seed)
    result["reply_expected_len"] = len(expected_reply)
    result["reply_expected_sha256"] = lib.sha256_hex(expected_reply)
    try:
        raw_sock = tcp_connect(args.host, args.port, args.timeout)
    except OSError as e:
        result["error"] = "connect: %s" % e
        return
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    tls = None
    try:
        tls = ctx.wrap_socket(raw_sock, server_hostname=args.servername)
        result["handshake_ok"] = True
        result["tls_version"] = tls.version()
        tls.settimeout(args.timeout)
        tls.sendall(message)
        reply, reset, timed_out = recv_until_close(tls, args.timeout)
        result.update({
            "reply_len": len(reply),
            "reply_sha256": lib.sha256_hex(reply),
            "reply_reset": reset,
            "reply_timed_out": timed_out,
            "reply_matches_expected": reply == expected_reply,
        })
    except (ssl.SSLError, OSError) as e:
        result["error"] = "tls: %s" % e
    finally:
        try:
            if tls is not None:
                tls.close()
            else:
                raw_sock.close()
        except (OSError, ssl.SSLError):
            pass


def run_server_first(args, result):
    result.update({
        "mode": "server-first",
        "host": args.host,
        "port": args.port,
        "banner": "",
        "banner_ms": None,
    })
    msg = (args.message + "\n").encode("utf-8")
    expected_echo = b"ECHO:" + msg
    try:
        sock = tcp_connect(args.host, args.port, args.timeout)
    except OSError as e:
        result["error"] = "connect: %s" % e
        return
    try:
        start = time.monotonic()
        banner = recv_until_marker(sock, b"\r\n", args.timeout)
        result["banner_ms"] = int((time.monotonic() - start) * 1000)
        result["banner"] = banner.decode("latin-1", "replace")
        result["banner_len"] = len(banner)
        result["banner_sha256"] = lib.sha256_hex(banner)
        if not banner.endswith(b"\r\n"):
            result["error"] = "no banner before timeout"
            return
        sock.sendall(msg)
        try:
            sock.shutdown(socket.SHUT_WR)
        except OSError:
            pass
        reply, reset, timed_out = recv_until_close(sock, args.timeout)
        result.update({
            "sent_len": len(msg),
            "sent_sha256": lib.sha256_hex(msg),
            "reply_len": len(reply),
            "reply_sha256": lib.sha256_hex(reply),
            "reply_reset": reset,
            "reply_timed_out": timed_out,
            "reply_expected_len": len(expected_echo),
            "reply_expected_sha256": lib.sha256_hex(expected_echo),
            "reply_matches_expected": reply == expected_echo,
        })
    except OSError as e:
        result["error"] = "io: %s" % e
    finally:
        try:
            sock.close()
        except OSError:
            pass


def run_udp(args, result):
    result.update({
        "mode": "udp",
        "host": args.host,
        "port": args.port,
        "payload_kind": args.payload,
        "outcome": None,
        "reply_hex": None,
    })
    if args.payload == "quic":
        try:
            if TESTS_DIR not in sys.path:
                sys.path.insert(0, TESTS_DIR)
            import quicinit
            packets = quicinit.initials("example.test", False, 1200, 1100)
            data = packets[0] if packets else b""
            result["quic_real"] = bool(data)
            result["quic_len"] = len(data)
            if not data:
                raise RuntimeError("quicinit returned no datagram")
        except Exception as e:
            result["quic_real"] = False
            result["quic_error"] = repr(e)
            data = b"\xc0\x00\x00\x00\x01" + lib.pattern_bytes(1150, args.seed)
    else:
        data = b"D2-UDP-PROBE-" + struct.pack(">H", args.seed & 0xFFFF) + lib.pattern_bytes(24, args.seed)
        result["quic_real"] = False
    result["sent_len"] = len(data)
    result["sent_sha256"] = lib.sha256_hex(data)
    family = socket.AF_INET6 if ":" in args.host else socket.AF_INET
    sock = socket.socket(family, socket.SOCK_DGRAM)
    try:
        sock.connect((args.host, args.port))
        sock.settimeout(args.wait)
        try:
            sock.send(data)
        except ConnectionRefusedError:
            result["outcome"] = "REFUSED"
            return
        except OSError as e:
            result["outcome"] = "SEND_ERR:%s" % (e.errno or type(e).__name__)
            return
        try:
            reply = sock.recv(65535)
        except ConnectionRefusedError:
            result["outcome"] = "REFUSED"
        except socket.timeout:
            result["outcome"] = "TIMEOUT"
        except OSError as e:
            if getattr(e, "errno", None) in (111, 101):
                result["outcome"] = "REFUSED"
            else:
                result["outcome"] = "ERR:%s" % (getattr(e, "errno", None) or type(e).__name__)
        else:
            result["outcome"] = "REPLY"
            result["reply_hex"] = reply[:64].hex()
            result["reply_len"] = len(reply)
    except OSError as e:
        result["outcome"] = "SOCKET_ERR:%s" % (getattr(e, "errno", None) or type(e).__name__)
        result["error"] = str(e)
    finally:
        try:
            sock.close()
        except OSError:
            pass


def parse_args(argv):
    p = argparse.ArgumentParser(description="Desync2 netns client fixtures")
    p.add_argument("--selftest", action="store_true")
    p.add_argument("--mode", default="tls-raw",
                   choices=["tls-raw", "http", "tls-real", "server-first", "udp"])
    p.add_argument("--host", default="10.78.0.2")
    p.add_argument("--port", type=int, default=443)
    p.add_argument("--out", default="")
    p.add_argument("--timeout", type=float, default=10.0)
    # tls-raw
    p.add_argument("--sni", default="www.example.com")
    p.add_argument("--no-sni", action="store_true")
    p.add_argument("--pad", type=int, default=0)
    p.add_argument("--record-chunks", default="")
    p.add_argument("--record-minors", default="03")
    p.add_argument("--raw-hex", default="")
    p.add_argument("--raw-text", default="")
    p.add_argument("--bad-tls", action="store_true")
    p.add_argument("--suffix-size", type=int, default=0)
    p.add_argument("--suffix-seed", type=int, default=0)
    p.add_argument("--expected-tlsrec", action="store_true")
    p.add_argument("--reply-size", type=int, default=64)
    p.add_argument("--reply-seed", type=int, default=7)
    p.add_argument("--no-compare-reply", action="store_true")
    # http
    p.add_argument("--method", default="GET")
    p.add_argument("--path", default="/")
    p.add_argument("--http-host", default="example.test")
    p.add_argument("--body-size", type=int, default=0)
    p.add_argument("--body-seed", type=int, default=0)
    # tls-real
    p.add_argument("--servername", default="www.example.com")
    p.add_argument("--message", default="hello-d2-tls")
    # udp
    p.add_argument("--payload", default="generic", choices=["generic", "quic"])
    p.add_argument("--seed", type=int, default=1)
    p.add_argument("--wait", type=float, default=1.0)
    return p.parse_args(argv)


def main(argv=None):
    args = parse_args(sys.argv[1:] if argv is None else argv)
    if args.selftest:
        return lib.selftest()
    if not args.out:
        sys.stderr.write("client.py: --out is required\n")
        return 2
    result = {"error": None, "mode": args.mode, "host": args.host, "port": args.port}
    try:
        if args.mode == "tls-raw":
            run_tls_raw(args, result)
        elif args.mode == "http":
            run_http(args, result)
        elif args.mode == "tls-real":
            run_tls_real(args, result)
        elif args.mode == "server-first":
            run_server_first(args, result)
        elif args.mode == "udp":
            run_udp(args, result)
    except Exception as e:
        result["error"] = "unexpected: %r" % e
    write_json(args.out, result)
    return 0


if __name__ == "__main__":
    sys.exit(main())
