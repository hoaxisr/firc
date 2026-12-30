#!/usr/bin/env python3
import os, socket, sys, threading, time


def echo(c):
    with c:
        while d := c.recv(65536):
            c.sendall(d)


def serve(addr, port):
    s = socket.create_server((addr, port), family=socket.AF_INET6 if ":" in addr else socket.AF_INET)
    while True:
        threading.Thread(target=echo, args=(s.accept()[0],), daemon=True).start()


def fail(what):
    print("run-xray: FAIL \u2014 " + what, flush=True)
    sys.exit(1)


def both(addr, port, n):
    data = os.urandom(n)
    s = socket.create_connection((addr, port), 5)
    s.settimeout(30)
    t = threading.Thread(target=lambda: (s.sendall(data), s.shutdown(socket.SHUT_WR)), daemon=True)
    t.start()
    got = bytearray()
    while d := s.recv(65536):
        got += d
    if got != data:
        fail("sent %d bytes, got %d back, the same: %s" % (n, len(got), data.startswith(got)))
    print("run-xray: %d bytes each way, equal" % n, flush=True)


def client(addr, port, n, held):
    both(addr, port, n)
    s = socket.create_connection((addr, port), 5)
    s.sendall(b"held")
    s.settimeout(30)
    if s.recv(4) != b"held":
        fail("the held connection did not echo")
    open(held, "w").close()
    try:
        s.recv(1)
        fail("the held connection ended without a reset")
    except ConnectionResetError:
        print("run-xray: the open flow was reset when the node lost IPv6", flush=True)
    except socket.timeout:
        fail("the held connection was not reset in 30 s")
    t0 = time.monotonic()
    try:
        socket.create_connection((addr, port), 5)
        fail("a new connection opened after the node lost IPv6")
    except ConnectionRefusedError:
        took = time.monotonic() - t0
    except OSError as e:
        fail("a new connection: %s, not refused" % e)
    if took > 1:
        fail("the refusal took %.1f s" % took)
    print("run-xray: a new connection was refused in %d ms" % (took * 1000), flush=True)


if sys.argv[1] == "serve":
    serve(sys.argv[2], int(sys.argv[3]))
elif sys.argv[1] == "both":
    both(sys.argv[2], int(sys.argv[3]), int(sys.argv[4]))
else:
    client(sys.argv[2], int(sys.argv[3]), int(sys.argv[4]), sys.argv[5])
