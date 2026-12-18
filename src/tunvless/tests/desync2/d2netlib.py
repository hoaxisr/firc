#!/usr/bin/env python3
"""Deterministic first-flight fixtures shared by the Desync2 netns harness.

This module mirrors the frozen PR-4 flow-only semantics (d2flight.h) for test
data generation and independent verification.  It never links or imports
production tunvless code: the netns harness uses it to build deterministic TLS
ClientHello/HTTP streams, to compute the expected tlsrec record framing, and to
parse what the server actually received.
"""

import hashlib
import struct
import sys

TLS_HS_HDR_LEN = 4
TLS_RECORD_MAX_PAYLOAD = 16384
HTTP_METHODS = (
    b"GET",
    b"POST",
    b"HEAD",
    b"PUT",
    b"DELETE",
    b"OPTIONS",
    b"PATCH",
    b"CONNECT",
    b"TRACE",
)


def sha256_hex(data):
    return hashlib.sha256(data).hexdigest()


def pattern_bytes(size, seed=0):
    """Deterministic binary pattern; independent of time/random sources."""
    if size <= 0:
        return b""
    block_len = 1024
    out = bytearray(block_len)
    x = (int(seed) * 2654435761 + 17) & 0xFFFFFFFF
    for i in range(block_len):
        x = (x * 1664525 + 1013904223) & 0xFFFFFFFF
        out[i] = (x >> 24) & 0xFF
    return (bytes(out) * ((size + block_len - 1) // block_len))[:size]


def put16(v):
    return struct.pack(">H", v & 0xFFFF)


def put24(v):
    return bytes(((v >> 16) & 0xFF, (v >> 8) & 0xFF, v & 0xFF))


def build_client_hello(sni="www.example.com", include_sni=True, pad_bytes=0):
    """Build a deterministic, valid TLS 1.2-style ClientHello handshake message."""
    body = bytearray()
    body += b"\x03\x03"
    body += bytes((0x30 + i) & 0xFF for i in range(32))
    body += b"\x00"  # session id length
    body += b"\x00\x02\x13\x01"  # cipher suites
    body += b"\x01\x00"  # compression methods
    ext = bytearray()
    if include_sni:
        host = sni.encode("ascii")
        sni_data = put16(3 + len(host)) + b"\x00" + put16(len(host)) + host
        ext += b"\x00\x00" + put16(len(sni_data)) + sni_data
    if pad_bytes > 0:
        pad = bytes((i * 7 + 3) & 0xFF for i in range(pad_bytes))
        ext += b"\x00\x15" + put16(len(pad)) + pad
    body += put16(len(ext)) + ext
    hs = b"\x01" + put24(len(body)) + bytes(body)
    if len(hs) > 65536:
        raise ValueError("ClientHello exceeds the 64 KiB flow limit")
    return hs


def wrap_tls_records(hs, chunks=None, minors=None):
    """Wrap a handshake message in TLS handshake records.

    chunks: optional leading record payload sizes (e.g. [2, 1] -> 2, 1, rest).
    minors: optional per-record minor version bytes (ints), last one repeats.
    Returns (raw, record_lengths, record_versions_hex).
    """
    if chunks is None:
        chunks = []
    if minors is None or len(minors) == 0:
        minors = [3]
    parts = []
    pos = 0
    for n in chunks:
        n = int(n)
        if n <= 0 or pos >= len(hs):
            continue
        take = min(n, len(hs) - pos)
        parts.append(hs[pos:pos + take])
        pos += take
    if pos < len(hs) or not parts:
        parts.append(hs[pos:])
    raw = bytearray()
    lengths = []
    versions = []
    for i, part in enumerate(parts):
        minor = minors[i] if i < len(minors) else minors[-1]
        minor &= 0xFF
        raw += b"\x16\x03" + bytes([minor]) + put16(len(part)) + part
        lengths.append(len(part))
        versions.append("03%02x" % minor)
    return bytes(raw), lengths, versions


def parse_client_hello_anchors(hs):
    """Mirror d2flight.c tls_parse_anchors over handshake coordinates."""
    out = {
        "has_host": False,
        "host": 0,
        "host_end": 0,
        "sniext": 0,
        "mid": 0,
        "extlen": 0,
        "sni": None,
    }
    if hs is None or len(hs) < TLS_HS_HDR_LEN or hs[0] != 0x01:
        return out
    hs_len = TLS_HS_HDR_LEN + int.from_bytes(hs[1:4], "big")
    if len(hs) < hs_len:
        return out
    p = TLS_HS_HDR_LEN
    if p + 34 > hs_len:
        return out
    p += 34  # legacy version + random
    if p >= hs_len:
        return out
    p += 1 + hs[p]  # session id
    if p + 2 > hs_len:
        return out
    p += 2 + int.from_bytes(hs[p:p + 2], "big")  # cipher suites
    if p >= hs_len:
        return out
    p += 1 + hs[p]  # compression methods
    if p + 2 > hs_len:
        return out
    extlen_hs = p
    ext_total = int.from_bytes(hs[p:p + 2], "big")
    p += 2
    ext_end = p + ext_total
    if ext_end > hs_len:
        return out
    out["extlen"] = extlen_hs
    while p + 4 <= ext_end:
        etype = int.from_bytes(hs[p:p + 2], "big")
        elen = int.from_bytes(hs[p + 2:p + 4], "big")
        q = p + 4
        if q + elen > ext_end:
            return out
        if etype == 0 and not out["has_host"] and elen >= 5:
            list_len = int.from_bytes(hs[q:q + 2], "big")
            name_type = hs[q + 2]
            nl = int.from_bytes(hs[q + 3:q + 5], "big")
            if name_type == 0 and nl > 0 and 5 + nl <= elen and q + 5 + nl <= ext_end:
                host_hs = q + 5
                host = hs[host_hs:host_hs + nl]
                ld = ps = dots = 0
                for i, b in enumerate(host):
                    if b == 0x2E:  # '.'
                        if dots != 0:
                            ps = ld + 1
                        ld = i
                        dots += 1
                out["has_host"] = True
                out["host"] = host_hs
                out["host_end"] = host_hs + nl
                out["sniext"] = q  # server_name_list length field
                out["sni"] = host.decode("latin-1", "replace")
                if dots != 0:
                    plen = ld - ps
                    mid_idx = ps + plen // 2 + (1 if plen == 1 else 0)
                    if mid_idx < nl:
                        out["mid"] = host_hs + mid_idx
        p = q + elen
    return out


def resolve_cuts_hs(hs, tokens):
    """Resolve (base, value) tokens in handshake coordinates like d2flight."""
    anchors = parse_client_hello_anchors(hs)
    coord_len = len(hs)
    cuts = set()
    for base, value in tokens:
        if base == "num":
            pos = value
        else:
            if base == "sni":
                if not anchors["has_host"] or anchors["host"] == 0:
                    continue
                base_off = anchors["host"]
            elif base == "midsld":
                if not anchors["has_host"] or anchors["mid"] == 0:
                    continue
                base_off = anchors["mid"]
            elif base == "sniext":
                if not anchors["has_host"] or anchors["sniext"] == 0:
                    continue
                base_off = anchors["sniext"]
            elif base == "endhost":
                if not anchors["has_host"] or anchors["host_end"] == 0:
                    continue
                base_off = anchors["host_end"]
            elif base == "extlen":
                if anchors["extlen"] == 0:
                    continue
                base_off = anchors["extlen"]
            else:
                continue
            pos = base_off + value
        if 0 < pos < coord_len:
            cuts.add(pos)
    return sorted(cuts), anchors


def expected_tlsrec(hs, cuts, first_version):
    """Mirror d2flight build_tlsrec_plan: new TLS records over handshake bytes."""
    version = bytes(first_version)
    raw = bytearray()
    lengths = []
    bounds = [0] + sorted(cuts) + [len(hs)]
    for a, b in zip(bounds, bounds[1:]):
        if b <= a:
            continue
        pos = a
        while pos < b:
            end = min(b, pos + TLS_RECORD_MAX_PAYLOAD)
            part = hs[pos:end]
            raw += b"\x16" + version + put16(len(part)) + part
            lengths.append(len(part))
            pos = end
    return bytes(raw), lengths


def parse_tls_stream(raw):
    """Parse a server-received raw stream: TLS handshake records + trailing suffix."""
    res = {
        "tls_ok": False,
        "error": None,
        "record_lengths": [],
        "record_versions": [],
        "handshake_len": 0,
        "handshake_sha256": "",
        "has_sni": False,
        "sni": None,
        "has_host": False,
        "host_offset": 0,
        "host_end_offset": 0,
        "sniext_offset": 0,
        "mid_offset": 0,
        "extlen_offset": 0,
        "record_payload_len": 0,
        "flight_len": 0,
        "suffix_len": 0,
        "suffix_sha256": sha256_hex(b""),
        "raw_len": len(raw),
        "raw_sha256": sha256_hex(raw),
    }
    if len(raw) < 5 or raw[0] != 0x16 or raw[1] != 0x03:
        res["error"] = "not a TLS handshake record stream"
        return res
    rec_off = 0
    payload = bytearray()
    lengths = []
    versions = []
    hs_need = None
    while True:
        if rec_off + 5 > len(raw):
            res["error"] = "truncated TLS record header at %d" % rec_off
            return res
        if raw[rec_off] != 0x16 or raw[rec_off + 1] != 0x03:
            res["error"] = "unexpected TLS record type/version at %d" % rec_off
            return res
        rl = int.from_bytes(raw[rec_off + 3:rec_off + 5], "big")
        if rl == 0 or rl > 65535:
            res["error"] = "invalid TLS record length %d" % rl
            return res
        if rec_off + 5 + rl > len(raw):
            res["error"] = "truncated TLS record payload at %d" % rec_off
            return res
        header = raw[rec_off:rec_off + 5]
        payload += raw[rec_off + 5:rec_off + 5 + rl]
        lengths.append(rl)
        versions.append(header[1:3].hex())
        rec_off += 5 + rl
        if hs_need is None and len(payload) >= TLS_HS_HDR_LEN:
            if payload[0] != 0x01:
                res["error"] = "handshake type %d is not ClientHello" % payload[0]
                return res
            hs_need = TLS_HS_HDR_LEN + int.from_bytes(payload[1:4], "big")
            if hs_need > 65536:
                res["error"] = "ClientHello handshake exceeds 64 KiB"
                return res
        if hs_need is not None and len(payload) >= hs_need:
            break
    if hs_need is None:
        res["error"] = "missing ClientHello handshake header"
        return res
    hs = bytes(payload[:hs_need])
    suffix = raw[rec_off:]
    anchors = parse_client_hello_anchors(hs)
    res.update(
        tls_ok=True,
        record_lengths=lengths,
        record_versions=versions,
        handshake_len=hs_need,
        handshake_sha256=sha256_hex(hs),
        has_sni=bool(anchors["has_host"]),
        sni=anchors["sni"],
        has_host=bool(anchors["has_host"]),
        host_offset=anchors["host"],
        host_end_offset=anchors["host_end"],
        sniext_offset=anchors["sniext"],
        mid_offset=anchors["mid"],
        extlen_offset=anchors["extlen"],
        record_payload_len=len(payload),
        flight_len=rec_off,
        suffix_len=len(suffix),
        suffix_sha256=sha256_hex(suffix),
    )
    return res


def parse_http(raw):
    res = {
        "http_ok": False,
        "error": None,
        "method": None,
        "request_line": None,
        "header_len": 0,
        "body_len": 0,
    }
    for method in HTTP_METHODS:
        if raw.startswith(method + b" "):
            idx = raw.find(b"\r\n\r\n")
            if idx < 0:
                res["method"] = method.decode("ascii")
                res["error"] = "incomplete HTTP request header"
                return res
            hlen = idx + 4
            first = raw.split(b"\r\n", 1)[0].decode("latin-1", "replace")
            res.update(
                http_ok=True,
                method=method.decode("ascii"),
                request_line=first,
                header_len=hlen,
                body_len=max(0, len(raw) - hlen),
            )
            return res
    res["error"] = "not an HTTP request prefix"
    return res


def build_http_request(method="GET", host="example.test", path="/", body_size=0, body_seed=0):
    method = method.upper()
    if method == "CONNECT":
        target = "%s:443" % host
        headers = (
            "CONNECT %s HTTP/1.1\r\n"
            "Host: %s\r\n"
            "Proxy-Connection: keep-alive\r\n"
            "\r\n" % (target, target)
        ).encode("ascii")
        body = b""
    else:
        extra = ""
        if method == "POST" or body_size > 0:
            extra = "Content-Length: %d\r\n" % body_size
        headers = (
            "%s %s HTTP/1.1\r\n"
            "Host: %s\r\n"
            "User-Agent: d2-fixture/1\r\n"
            "Accept: */*\r\n"
            "%s"
            "\r\n" % (method, path, host, extra)
        ).encode("ascii")
        body = pattern_bytes(body_size, body_seed) if body_size > 0 else b""
    return {
        "raw": headers + body,
        "headers": headers,
        "body": body,
        "method": method,
        "path": path,
        "host": host,
    }


def summarize_stream(raw):
    return {
        "received_len": len(raw),
        "received_sha256": sha256_hex(raw),
        "raw_prefix_hex": raw[:16].hex(),
        "tls": parse_tls_stream(raw),
        "http": parse_http(raw),
    }


def selftest():
    failures = []

    def check(name, cond, detail=""):
        if not cond:
            failures.append("%s%s" % (name, (": " + detail) if detail else ""))

    # Pattern determinism and non-trivial length.
    p1 = pattern_bytes(4096, 7)
    check("pattern deterministic", p1 == pattern_bytes(4096, 7) and len(p1) == 4096)
    check("pattern seed changes bytes", p1 != pattern_bytes(4096, 8))

    # Single-record ClientHello with SNI.
    hs = build_client_hello("www.example.com", include_sni=True)
    raw, recs, versions = wrap_tls_records(hs)
    check("single record", recs == [len(hs)] and versions == ["0303"])
    check("single record raw length", len(raw) == 5 + len(hs))
    parsed = parse_tls_stream(raw)
    check("parse single tls_ok", parsed["tls_ok"] and parsed["error"] is None, str(parsed.get("error")))
    check("parse single handshake roundtrip", parsed["handshake_sha256"] == sha256_hex(hs))
    check("parse single sni", parsed["has_sni"] and parsed["sni"] == "www.example.com")
    check("parse single record lengths", parsed["record_lengths"] == recs)
    check("parse single no suffix", parsed["suffix_len"] == 0 and parsed["flight_len"] == len(raw))
    anchors = parse_client_hello_anchors(hs)
    check("anchor host offset", anchors["has_host"] and 0 < anchors["host"] < anchors["host_end"] <= len(hs))
    check("anchor mid inside host", anchors["host"] < anchors["mid"] < anchors["host_end"])
    check("anchor extlen", 0 < anchors["extlen"] < anchors["host"])

    # Frozen tlsrec semantics for the fixture positions sni+1,midsld.
    cuts, _ = resolve_cuts_hs(hs, [("sni", 1), ("midsld", 0)])
    check("tlsrec fixture cuts", len(cuts) == 2 and cuts == sorted(set(cuts)), str(cuts))
    rewritten, exp_recs = expected_tlsrec(hs, cuts, raw[1:3])
    rp = parse_tls_stream(rewritten)
    check("rewritten parses", rp["tls_ok"], str(rp.get("error")))
    check("rewritten handshake preserved", rp["handshake_sha256"] == sha256_hex(hs))
    check("rewritten record lengths", rp["record_lengths"] == exp_recs)
    check("rewritten record count", len(exp_recs) == 3, str(exp_recs))
    check("rewritten length differs", len(rewritten) == len(hs) + 5 * len(exp_recs))
    check("rewritten versions copied", set(rp["record_versions"]) == {"0303"})

    # Multi-record ClientHello spanning three records with mixed minor versions.
    raw3, recs3, versions3 = wrap_tls_records(hs, chunks=[2, 1], minors=[1, 3, 1])
    check("multi record lengths", recs3 == [2, 1, len(hs) - 3], str(recs3))
    check("multi record versions", versions3 == ["0301", "0303", "0301"], str(versions3))
    p3 = parse_tls_stream(raw3)
    check("multi parse ok", p3["tls_ok"] and p3["handshake_sha256"] == sha256_hex(hs))
    check("multi parse lengths", p3["record_lengths"] == recs3)
    rewrite3, exp_recs3 = expected_tlsrec(hs, cuts, raw3[1:3])
    rp3 = parse_tls_stream(rewrite3)
    check("multi rewritten parses", rp3["tls_ok"] and rp3["handshake_sha256"] == sha256_hex(hs))
    check("multi rewritten versions copied from first",
          set(rp3["record_versions"]) == {"0301"}, str(rp3["record_versions"]))
    check("multi rewritten lengths", rp3["record_lengths"] == exp_recs3)

    # No-SNI ClientHello: anchored-only fixture has no effective cuts.
    hs_nosni = build_client_hello(include_sni=False)
    check("no-sni has no host", not parse_client_hello_anchors(hs_nosni)["has_host"])
    cuts_nosni, _ = resolve_cuts_hs(hs_nosni, [("sni", 1), ("midsld", 0)])
    check("no-sni anchored cuts empty", cuts_nosni == [], str(cuts_nosni))

    # Bad TLS and unknown payload parse failures.
    bad = bytes.fromhex("16030300050200000100")
    bp = parse_tls_stream(bad)
    check("bad handshake rejected", not bp["tls_ok"] and bp["error"])
    http_req = build_http_request("GET", path="/")
    hp = parse_http(http_req["raw"])
    check("http parse get", hp["http_ok"] and hp["method"] == "GET" and hp["body_len"] == 0)
    post = build_http_request("POST", path="/submit", body_size=17, body_seed=3)
    pp = parse_http(post["raw"])
    check("http parse post body", pp["http_ok"] and pp["body_len"] == 17 and pp["method"] == "POST")
    conn = build_http_request("CONNECT", host="example.test")
    cp = parse_http(conn["raw"])
    check("http parse connect", cp["http_ok"] and cp["method"] == "CONNECT")
    check("http parse unknown", not parse_http(b"SSH-2.0-test\r\n")["http_ok"])
    check("unknown tls parse", not parse_tls_stream(b"SSH-2.0-test\r\n")["tls_ok"])

    if failures:
        for f in failures:
            sys.stderr.write("d2netlib selftest FAIL: %s\n" % f)
        return 1
    print("d2netlib selftest: ok")
    return 0


if __name__ == "__main__":
    if "--selftest" in sys.argv[1:]:
        sys.exit(selftest())
    sys.stderr.write("usage: d2netlib.py --selftest\n")
    sys.exit(2)
