#!/usr/bin/env python3
import os, socket, sys, threading, time


def page(addr, port, kb=30, timeout=15.0, gate=None):
    try:
        s = socket.create_connection((addr, port), timeout)
        s.settimeout(timeout)
        if gate:
            gate.wait(timeout)
        s.sendall(b"GET /pg/%d HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n" % kb)
        got = 0
        while d := s.recv(65536):
            got += len(d)
        s.close()
        return "" if got > kb * 1024 else "cut at %d" % got
    except OSError as e:
        return type(e).__name__


def many(addr, port, n, rounds):
    bad = []
    for _ in range(rounds):
        gate = threading.Barrier(n)
        ts = [threading.Thread(target=lambda: bad.append(page(addr, port, 30, 20.0, gate))) for _ in range(n)]
        for t in ts:
            t.start()
        for t in ts:
            t.join()
    why = sorted(set(filter(None, bad)))
    fails = sum(1 for b in bad if b)
    print("burst: %d rounds of %d flows open at once, %d pages ok, %d failed %s" % (rounds, n, len(bad) - fails, fails, why))
    return fails == 0


def recover(addr, port, limit):
    t0, tries = time.monotonic(), []
    while time.monotonic() - t0 < limit:
        tries.append(page(addr, port, 30, 15.0))
        if len(tries) >= 3 and not any(tries[-3:]):
            break
        time.sleep(0.2)
    good = len(tries) >= 3 and not any(tries[-3:])
    print("recover: %.1f s, %d pages, failed before: %s" % (time.monotonic() - t0, len(tries), [t for t in tries if t]))
    return good


def udp_serve(addr, port):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind((addr, port))
    while True:
        d, a = s.recvfrom(65535)
        s.sendto(d, a)


def udp(addr, port, socks, n):
    lost, wrong = [0] * socks, [0] * socks

    def run(i):
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(3)
        for k in range(n):
            p = bytes([i]) + os.urandom((1, 200, 1200, 1400)[k % 4])
            s.sendto(p, (addr, port))
            try:
                if s.recv(65535) != p:
                    wrong[i] += 1
            except socket.timeout:
                lost[i] += 1
        s.settimeout(3)
        out = [b"%c%03d" % (i, k) + os.urandom(996) for k in range(64)]
        for p in out:
            s.sendto(p, (addr, port))
            time.sleep(0.001)
        back = []
        try:
            while len(back) < len(out):
                back.append(s.recv(65535))
        except socket.timeout:
            pass
        lost[i] += len(out) - len(back)
        wrong[i] += back != out[: len(back)] and len(back) == len(out)

    ts = [threading.Thread(target=run, args=(i,)) for i in range(socks)]
    for t in ts:
        t.start()
    for t in ts:
        t.join()
    print("udp: %d sockets, %d datagrams, lost %d, wrong or out of order %d" % (socks, socks * (n + 64), sum(lost), sum(wrong)))
    return not sum(lost) and not sum(wrong)


kind, host, num, rest = sys.argv[1], sys.argv[2], int(sys.argv[3]), [int(x) for x in sys.argv[4:]]
if kind == "udp-serve":
    udp_serve(host, num)
sys.exit(0 if {"many": many, "recover": recover, "udp": udp}[kind](host, num, *rest) else 1)
