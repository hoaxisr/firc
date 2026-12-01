#!/usr/bin/env python3
"""Compare the CONTENTS of two ClientHellos (ours and the uTLS reference): cipher suites, the set
of extensions with their lengths, groups, signature algorithms, key_share. Extension order is not
compared: Chrome and uTLS shuffle it on every connection. --ordered compares it too, for Firefox,
whose order is fixed. A P-256 share is checked to be a point on the curve. Exit code 1 — a
mismatch.

    hellostruct.py reference.bin ours.bin [--show] [--ordered]

The reference comes from tests/utls/hello.go, our Hello from `out/tests/hellofreeze --raw-pq file`.
uTLS randomises the ECH and padding lengths within bounds, so extension sizes are compared, not
values. Checked 2026-09-30: uTLS Chrome 133 (HelloChrome_Auto) and our hybrid Hello have the same
17 extensions of the same lengths, 1757 bytes."""
import struct, sys

P256_P = 2**256 - 2**224 + 2**192 + 2**96 - 1
P256_B = 0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b

def on_p256(pt):
    if len(pt) != 65 or pt[0] != 4: return False
    x, y = int.from_bytes(pt[1:33], 'big'), int.from_bytes(pt[33:], 'big')
    return x < P256_P and y < P256_P and (y * y - x * x * x + 3 * x - P256_B) % P256_P == 0

def grease(x): return (x & 0x0f0f) == 0x0a0a and (x >> 8) == (x & 0xff)
def norm(t): return 'GREASE' if grease(t) else '%04x' % t

def parse(b):
    assert b[0] == 0x16 and b[5] == 1
    p = 9 + 2 + 32
    p += 1 + b[p]
    cl = struct.unpack('>H', b[p:p+2])[0]; p += 2
    suites = [norm(struct.unpack('>H', b[p+i:p+i+2])[0]) for i in range(0, cl, 2)]; p += cl
    p += 1 + b[p]
    el = struct.unpack('>H', b[p:p+2])[0]; p += 2
    exts = {}
    order = []
    end = p + el
    while p < end:
        t, l = struct.unpack('>HH', b[p:p+4])
        exts.setdefault(norm(t), []).append(b[p+4:p+4+l]); order.append(norm(t)); p += 4 + l
    return suites, exts, order

def describe(exts):
    out = {}
    for t, lst in exts.items():
        for i, d in enumerate(lst):
            x = ''
            if t == '000a': x = ' '.join(norm(struct.unpack('>H', d[2+k:4+k])[0]) for k in range(0, len(d)-2, 2))
            elif t == '000d': x = d[2:].hex()
            elif t == '002b': x = ' '.join(norm(struct.unpack('>H', d[1+k:3+k])[0]) for k in range(0, len(d)-1, 2))
            elif t == '0033':
                q, ks = 2, []
                while q < len(d):
                    g, l = struct.unpack('>HH', d[q:q+4])
                    tag = '' if g != 0x0017 else (':on-curve' if on_p256(d[q+4:q+4+l]) else ':OFF-CURVE')
                    ks.append('%s:%d%s' % (norm(g), l, tag)); q += 4 + l
                x = ' '.join(ks)
            elif t == '0010': x = d[2:].hex()
            elif t in ('001b', '44cd'): x = d.hex()
            out['%s#%d' % (t, i)] = (len(d), x)
    return out

def on_x25519(u):
    p = 2**255 - 19
    u = int.from_bytes(u, 'little')
    if u >= p: return False
    r = (u * u * u + 486662 * u * u + u) % p
    return r == 0 or pow(r, (p - 1) // 2, p) == 1

def gmask(d, start, step):
    o = bytearray(d)
    for k in range(start, len(d) - 1, step):
        if grease(struct.unpack('>H', d[k:k+2])[0]): o[k:k+2] = b'GG'
    return bytes(o)

def body_key(t, d):
    if t in ('000a', '000d'): return gmask(d, 2, 2)
    if t == '002b': return gmask(d, 1, 2)
    if t == '0033':
        q, ks = 2, []
        while q < len(d):
            g, l = struct.unpack('>HH', d[q:q+4]); ks.append('%s:%d' % (norm(g), l)); q += 4 + l
        return ' '.join(ks).encode()
    if t == 'fe0d': return d[:5] + d[6:8]
    if t == 'GREASE': return b''
    return d

def bodies(refs, ours):
    seen, ech, bad = {}, {}, 0
    for side, files in (('reference', refs), ('ours', ours)):
        for f in files:
            _, exts, order = parse(open(f, 'rb').read())
            if order[0] != 'GREASE' or order[-1] != 'GREASE':
                print('%s %s: GREASE not first and last' % (side, f)); bad = 1
            for t, lst in exts.items():
                for d in lst:
                    seen.setdefault(t, {}).setdefault(side, set()).add(body_key(t, d))
                    if t == 'fe0d':
                        ech.setdefault(side, set()).add(struct.unpack('>H', d[40:42])[0])
                        if not on_x25519(d[8:40]):
                            print('%s %s: ECH enc is not an X25519 key' % (side, f)); bad = 1
    for t in sorted(seen):
        r, o = seen[t].get('reference', set()), seen[t].get('ours', set())
        if r != o:
            print('BODY %s: reference %d form(s), ours %d form(s), shared %d' % (t, len(r), len(o), len(r & o))); bad = 1
    for side in ('reference', 'ours'):
        print('ECH payload sizes %s: %s' % (side, sorted(ech.get(side, ()))))
    if ech.get('reference') != ech.get('ours'):
        print('ECH payload sizes DIFFER'); bad = 1
    print('extension bodies match the reference' if not bad else 'extension bodies DIFFER')
    return bad

if sys.argv[1] == '--bodies':
    cut = sys.argv.index('--')
    sys.exit(bodies(sys.argv[2:cut], sys.argv[cut+1:]))

a = parse(open(sys.argv[1], 'rb').read()); b = parse(open(sys.argv[2], 'rb').read())
bad = 0
if a[0] != b[0]: print('cipher suites DIFFER:\n ', a[0], '\n ', b[0]); bad = 1
da, db = describe(a[1]), describe(b[1])
for k in sorted(set(da) | set(db)):
    if da.get(k) != db.get(k):
        print('MISMATCH %s: reference=%s ours=%s' % (k, da.get(k), db.get(k))); bad = 1
if '--ordered' in sys.argv and a[2] != b[2]:
    print('extension order DIFFERS:\n ', ' '.join(a[2]), '\n ', ' '.join(b[2])); bad = 1
if '--show' in sys.argv:
    for k in sorted(da): print(k, da[k])
print('Hello contents match the reference' if not bad else 'Hello contents DIFFER')
sys.exit(bad)
