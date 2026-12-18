#!/usr/bin/env python3
"""Assertions over client.py/peer.py result JSON for the Desync2 netns harness."""

import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import d2netlib as lib


class CheckError(Exception):
    pass


def need(cond, msg):
    if not cond:
        raise CheckError(msg)


def load(path):
    with open(path) as f:
        return json.load(f)


def common_client(c):
    need(c.get("error") is None, "client error: %r" % c.get("error"))
    need(c.get("reply_matches_expected") is True, "client reply mismatch: len=%r sha=%r" % (
        c.get("reply_len"), c.get("reply_sha256")))
    # A RST after the complete expected reply was already received is allowed
    # (the tunvless stack can reset after a client half-close); any truncation,
    # duplication or loss still fails reply_matches_expected above.
    need(c.get("reply_timed_out") is False, "client reply timed out")


def common_peer(p, expected_source):
    need(p.get("connection_count") == 1, "peer connections=%r (expected exactly 1)" %
         p.get("connection_count"))
    need(len(p.get("connections", [])) == 1, "peer connection entries=%r" % len(p.get("connections", [])))
    e = p["connections"][0]
    need(not e.get("extra"), "peer saw an extra connection")
    if expected_source:
        need(e.get("source_ip") == expected_source,
             "peer source=%r (expected %r)" % (e.get("source_ip"), expected_source))
    return e


def check_split_tls(c, p, expected_source):
    common_client(c)
    e = common_peer(p, expected_source)
    need(c.get("sent_len") == c.get("expected_server_len"), "client expected len mismatch")
    need(e.get("received_len") == c.get("sent_len"),
         "server received len=%r (expected %r)" % (e.get("received_len"), c.get("sent_len")))
    need(e.get("received_sha256") == c.get("sent_sha256"),
         "server received sha=%r (expected %r)" % (e.get("received_sha256"), c.get("sent_sha256")))
    t = e.get("tls") or {}
    need(t.get("tls_ok") is True, "server tls parse failed: %r" % t.get("error"))
    need(t.get("handshake_sha256") == c.get("handshake_sha256"),
         "server handshake sha mismatch")
    need(t.get("handshake_len") == c.get("handshake_len"), "server handshake len mismatch")
    need(t.get("record_lengths") == c.get("raw_record_lengths"),
         "server record lengths=%r (expected %r)" % (t.get("record_lengths"), c.get("raw_record_lengths")))
    need(t.get("sni") == c.get("sni"), "server sni=%r (expected %r)" % (t.get("sni"), c.get("sni")))
    need(t.get("suffix_len") == c.get("suffix_len"), "server suffix len mismatch")
    need(t.get("suffix_sha256") == c.get("suffix_sha256"), "server suffix sha mismatch")


def check_tlsrec(c, p, expected_source):
    common_client(c)
    e = common_peer(p, expected_source)
    need(c.get("expected_tlsrec_applied") is True,
         "fixture cuts did not resolve for tlsrec (cuts=%r)" % c.get("cuts_sni1_midsld"))
    exp_recs = c.get("expected_tlsrec_record_lengths") or []
    need(len(exp_recs) >= 2, "expected tlsrec to split into at least 2 records: %r" % exp_recs)
    need(e.get("received_len") == c.get("expected_server_len"),
         "server received len=%r (expected %r)" % (e.get("received_len"), c.get("expected_server_len")))
    need(e.get("received_sha256") == c.get("expected_server_sha256"),
         "server received sha=%r (expected tlsrec hash %r)" % (
             e.get("received_sha256"), c.get("expected_server_sha256")))
    need(e.get("received_sha256") != c.get("sent_sha256"),
         "server stream is byte-identical to the input; tlsrec rewrite did not happen")
    t = e.get("tls") or {}
    need(t.get("tls_ok") is True, "server tls parse failed: %r" % t.get("error"))
    need(t.get("handshake_sha256") == c.get("handshake_sha256"),
         "reassembled handshake differs from the original ClientHello")
    need(t.get("handshake_len") == c.get("handshake_len"), "reassembled handshake len mismatch")
    need(t.get("record_lengths") == exp_recs,
         "server record lengths=%r (expected %r)" % (t.get("record_lengths"), exp_recs))
    need(t.get("record_versions") == c.get("expected_tlsrec_record_versions"),
         "server record versions=%r (expected copied %r)" % (
             t.get("record_versions"), c.get("expected_tlsrec_record_versions")))
    need(t.get("flight_len") == sum(5 + n for n in exp_recs),
         "server flight_len=%r (expected %r)" % (t.get("flight_len"), sum(5 + n for n in exp_recs)))
    need(t.get("suffix_len") == c.get("suffix_len"), "server suffix len mismatch")
    need(t.get("suffix_sha256") == c.get("suffix_sha256"), "server suffix sha mismatch")
    need(t.get("sni") == c.get("sni"), "server sni mismatch")


def check_passthrough_tls(c, p, expected_source):
    common_client(c)
    e = common_peer(p, expected_source)
    need(e.get("received_len") == c.get("sent_len"),
         "passthrough len=%r (expected %r)" % (e.get("received_len"), c.get("sent_len")))
    need(e.get("received_sha256") == c.get("sent_sha256"),
         "passthrough bytes differ from the original stream")
    t = e.get("tls") or {}
    if "raw_record_lengths" in c:
        need(t.get("tls_ok") is True, "passthrough TLS stream did not parse: %r" % t.get("error"))
        need(t.get("record_lengths") == c.get("raw_record_lengths"),
             "passthrough changed TLS record framing: %r vs %r" % (
                 t.get("record_lengths"), c.get("raw_record_lengths")))
        need(t.get("handshake_sha256") == c.get("handshake_sha256"),
             "passthrough handshake mismatch")
        need(t.get("sni") == c.get("sni"), "passthrough sni mismatch")
        need(t.get("suffix_sha256") == c.get("suffix_sha256"), "passthrough suffix mismatch")


def check_http(c, p, expected_source, expected_method=None):
    common_client(c)
    e = common_peer(p, expected_source)
    need(e.get("received_len") == c.get("sent_len"),
         "http received len=%r (expected %r)" % (e.get("received_len"), c.get("sent_len")))
    need(e.get("received_sha256") == c.get("sent_sha256"),
         "http received bytes differ from the original request")
    h = e.get("http") or {}
    need(h.get("http_ok") is True, "server http parse failed: %r" % h.get("error"))
    if expected_method:
        need(h.get("method") == expected_method,
             "server http method=%r (expected %r)" % (h.get("method"), expected_method))
    need(h.get("header_len") == c.get("header_len"),
         "http header_len=%r (expected %r)" % (h.get("header_len"), c.get("header_len")))
    need(h.get("body_len") == c.get("body_len"),
         "http body_len=%r (expected %r)" % (h.get("body_len"), c.get("body_len")))


def check_tls_real(c, p, expected_source, expected_message):
    need(c.get("error") is None, "client error: %r" % c.get("error"))
    need(c.get("handshake_ok") is True, "client TLS handshake failed: %r" % c.get("error"))
    need(c.get("reply_matches_expected") is True, "client TLS reply mismatch")
    e = common_peer(p, expected_source)
    need(e.get("handshake_ok") is True, "server TLS handshake failed: %r" % e.get("error"))
    need(e.get("request_sha256") == c.get("request_sha256"), "server TLS request hash mismatch")
    need(e.get("request_text", "").strip() == expected_message,
         "server TLS request=%r (expected %r)" % (e.get("request_text"), expected_message))
    need(c.get("request_sha256") == lib.sha256_hex((expected_message + "\n").encode()),
         "client TLS request hash differs from the deterministic message")


def check_server_first(c, p, expected_source, expected_message):
    need(c.get("error") is None, "client error: %r" % c.get("error"))
    need(c.get("banner") == "SSH-2.0-D2Fixture\r\n",
         "server-first banner=%r" % c.get("banner"))
    need(c.get("banner_ms") is not None and c.get("banner_ms") <= 3000,
         "server-first banner took %r ms (held past timeout?)" % c.get("banner_ms"))
    need(c.get("reply_matches_expected") is True, "server-first echo mismatch")
    e = common_peer(p, expected_source)
    need(e.get("request_text", "").strip() == expected_message,
         "server-first request=%r" % e.get("request_text"))
    need(e.get("banner_sha256") == c.get("banner_sha256"), "banner hash mismatch")


def check_udp_client(c):
    need(c.get("error") is None, "client error: %r" % c.get("error"))
    need(c.get("outcome") in ("REFUSED", "TIMEOUT"),
         "UDP outcome=%r (expected refusal/drop, never a direct reply)" % c.get("outcome"))
    need(c.get("reply_hex") is None, "UDP received a reply: %r" % c.get("reply_hex"))


def check_udp_peer(p, forbidden, allowed):
    dgrams = p.get("datagrams") or []
    for d in dgrams:
        need(d.get("src") != forbidden,
             "UDP datagram from WAN source %s reached the server directly (len=%r)" % (
                 forbidden, d.get("len")))
        if allowed:
            need(d.get("src") in allowed,
                 "UDP datagram from unexpected source %r (allowed: %r)" % (d.get("src"), allowed))
        else:
            need(False, "UDP datagram from %r reached the server (no fallback expected)" % d.get("src"))


def check_listen_only(p):
    need(p.get("connection_count") == 0,
         "unexpected TCP connection(s) observed: %r" % p.get("connection_count"))


def main(argv):
    if len(argv) < 3:
        sys.stderr.write("usage: verify.py <scenario> <client.json> <peer.json> [args]\n")
        return 2
    scenario = argv[1]
    try:
        if scenario == "udp-client":
            check_udp_client(load(argv[2]))
        elif scenario == "udp-peer":
            # argv layout: udp-peer <peer.json> [allowed_sources] [forbidden_source]
            p = load(argv[2])
            allowed = [x for x in (argv[3].split(",") if len(argv) > 3 else []) if x]
            forbidden = argv[4] if len(argv) > 4 else "10.78.0.1"
            check_udp_peer(p, forbidden, allowed)
        elif scenario == "listen-only":
            check_listen_only(load(argv[2]))
        else:
            c = load(argv[2])
            p = load(argv[3])
            src = argv[4] if len(argv) > 4 else "10.78.0.1"
            if scenario in ("split-tls", "stream-relay"):
                check_split_tls(c, p, src)
            elif scenario == "tlsrec":
                check_tlsrec(c, p, src)
            elif scenario == "passthrough-tls":
                check_passthrough_tls(c, p, src)
            elif scenario == "http":
                method = argv[5] if len(argv) > 5 else None
                check_http(c, p, src, method)
            elif scenario == "tls-real":
                msg = argv[5] if len(argv) > 5 else "hello-d2-tls"
                check_tls_real(c, p, src, msg)
            elif scenario == "server-first":
                msg = argv[5] if len(argv) > 5 else "hello-after-banner"
                check_server_first(c, p, src, msg)
            else:
                raise CheckError("unknown scenario %r" % scenario)
    except (CheckError, OSError, ValueError, KeyError) as e:
        print(str(e))
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
