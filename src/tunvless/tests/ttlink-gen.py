#!/usr/bin/env python3
import base64
import json
import subprocess
import sys

harness, exported = sys.argv[1], sys.argv[2]


def run(lines):
    out = subprocess.run([harness], input='\n'.join(lines) + '\n', capture_output=True, text=True, check=True)
    return out.stdout.splitlines()


def b64(b):
    return base64.urlsafe_b64encode(b).decode().rstrip('=')


def raw(link):
    p = link.split('://', 1)[1].lstrip('?')
    return base64.urlsafe_b64decode(p + '=' * (-len(p) % 4))


def tlv(tag, val):
    def v(n):
        if n < 64:
            return bytes([n])
        if n < 16384:
            return bytes([0x40 | n >> 8, n & 0xff])
        return bytes([0x80 | n >> 24, n >> 16 & 0xff, n >> 8 & 0xff, n & 0xff])
    return v(tag) + v(len(val)) + val


links = [l.strip() for l in open(exported) if l.strip()]
base = links[0]
cfg = json.loads(run(['D ' + base])[0][3:])
body = raw(base)

variants = []
for change in (
    {'has_ipv6': False},
    {'skip_verification': True},
    {'anti_dpi': True},
    {'upstream_protocol': 'http3'},
    {'custom_sni': ''},
    {'custom_sni': 'front.example.invalid'},
    {'hostname': 'front.example.invalid|vpn.example.invalid'},
    {'username': 'de:mo'},
    {'name': 'Node № 1'},
    {'addresses': ['192.0.2.10:8443', '', '|192.0.2.20:8443', 'vpn.example.invalid:https', '192.0.2.30:8443']},
    {'addresses': ['', '|192.0.2.20:8443']},
    {'client_random_prefix': 'ab/'},
    {'tls_profile': 'chrome_canary'},
    {'tls_profile': 'okhttp'},
    {'hostname': '192.0.2.10'},
    {'hostname': '192.0.2.10', 'custom_sni': 'front.example.invalid'},
    {'hostname': 'vpn.example.invalid|x', 'custom_sni': 'front.example.invalid'},
    {'hostname': 'a' * 128 + '.invalid'},
    {'hostname': 'vpn.example.invalid,x'},
    {'subscription_url': 'https://sub.example.invalid/s', 'addresses': [], 'username': None},
):
    c = dict(cfg)
    c.update(change)
    variants.append(json.dumps(c))
encoded = [l[3:] for l in run(['E ' + j for j in variants]) if l.startswith('OK ')]

p = base.split('?', 1)[1]
crafted = [
    'tt://' + p,
    'tt://?' + p + '=',
    'tt://?' + p.replace('-', '+').replace('_', '/'),
    'tt://?' + p[:40] + ' ' + p[40:],
    'tt://?' + p + '#x',
    'tt://?' + p + 'A',
    'tt://?' + p + 'AB',
    'tt://?' + p[:len(p) - len(p) % 4] + 'A',
    'tt://?',
    'tt://?' + b64(body[:-1]),
    'tt://?' + b64(tlv(0, b'\x03') + body[3:]),
    'tt://?' + b64(tlv(0, b'') + body[3:]),
    'tt://?' + b64(tlv(0, b'\x03') + tlv(0, b'\x02') + body[3:]),
    'tt://?' + b64(body + tlv(4, b'\x02')),
    'tt://?' + b64(body + tlv(4, b'\x02') + tlv(4, b'\x01')),
    'tt://?' + b64(body + tlv(9, b'\x03')),
    'tt://?' + b64(body + tlv(0x10, b'\x07')),
    'tt://?' + b64(body + tlv(0x10, b'\x00\x00')),
    'tt://?' + b64(body + tlv(1, b'\xff\xfe')),
    'tt://?' + b64(body + tlv(0x0b, b'zz')),
    'tt://?' + b64(body + tlv(0x0b, b'ab/zz')),
    'tt://?' + b64(body + tlv(0x0f, b'xyz')),
    'tt://?' + b64(body + tlv(0x0d, b'\x05ab')),
    'tt://?' + b64(body + tlv(0x0e, b'http://sub.example.invalid/s')),
    'tt://?' + b64(body + b'\x40\x01' + bytes([len(b'alt.example.invalid')]) + b'alt.example.invalid'),
    'tt://?' + b64(body + b'\x41\x10\x00'),
    'tt://?' + b64(body + b'\x0c\xc0\x00\x00\x01\x00\x00\x00\x05'),
    'tt://?' + b64(body + tlv(1, b'vpn\x00.example.invalid')),
    'tt://?' + b64(tlv(0, b'\x02') + tlv(5, b'demo') + tlv(6, b'pass')),
    'http://example.invalid/',
]

cases = links + encoded + crafted
decoded = run(['D ' + c for c in cases])


def addr_kept(a):
    if not a or a[0] == '|' or any(ch in a for ch in '\n\r\t ,'):
        return False
    if a[0] == '[':
        h, _, p = a[1:].partition(']:')
    else:
        h, _, p = a.rpartition(':')
    return bool(h) and p.isdigit() and len(p) <= 5 and 1 <= int(p) <= 65535


def kept(c):
    return (not c['dns_upstreams'] and c['subscription_url'] is None and c['upstream_protocol'] == 'http2'
            and c['addresses'] and all(addr_kept(a) for a in c['addresses']) and c['custom_sni'] != ''
            and c['username'] is not None and c['password'] is not None)


oks = [json.loads(r[3:]) if r.startswith('OK ') else None for r in decoded]
want = [i for i, c in enumerate(oks) if c and kept(c)]
enc = dict(zip(want, [l[3:] if l.startswith('OK ') else None for l in run(['E ' + json.dumps(oks[i]) for i in want])]))


def cstr(s):
    if s is None:
        return 'NULL'
    out = []
    for ch in s.encode():
        if ch in (0x22, 0x5c) or ch < 0x20 or ch > 0x7e:
            out.append('\\x%02x""' % ch)
        else:
            out.append(chr(ch))
    return '"' + ''.join(out) + '"'


profiles = ['chrome', 'chrome_canary', 'safari', 'firefox', 'okhttp', 'openssl', 'boringssl']
print('#ifndef TTLINK_VECTORS_H')
print('#define TTLINK_VECTORS_H')
print('struct ttv {')
print('    const char *link, *err, *hostname, *addresses, *username, *password, *crp, *crk, *custom_sni, *name, *sub,')
print('        *cert, *enc;')
print('    int ok, profile, has_ipv6, skip, anti_dpi, upstream, dns_n, nul;')
print('};')
print('static const struct ttv TTV[] = {')
for i, (link, res) in enumerate(zip(cases, decoded)):
    if res.startswith('OK '):
        c = json.loads(res[3:])
        prof = profiles.index(c['tls_profile']) if c['tls_profile'] else -1
        cert = base64.b64encode(bytes(c['certificate'])).decode() if c['certificate'] else None
        nul = any('\x00' in (v or '') for v in [c['hostname'], c['username'], c['password'], c['custom_sni'],
                                                 c['name'], c['client_random_prefix'], c['client_random_auth_key']]
                  + c['addresses'])
        print('    { %s, NULL, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, 1, %d, %d, %d, %d, %d, %d, %d },' % (
            cstr(link), cstr(c['hostname']), cstr('\n'.join(c['addresses'])), cstr(c['username']),
            cstr(c['password']), cstr(c['client_random_prefix']), cstr(c['client_random_auth_key']),
            cstr(c['custom_sni']), cstr(c['name']), cstr(c['subscription_url']), cstr(cert), cstr(enc.get(i)), prof,
            int(c['has_ipv6']), int(c['skip_verification']), int(c['anti_dpi']),
            2 if c['upstream_protocol'] == 'http3' else 1, len(c['dns_upstreams']), int(nul)))
    else:
        err = res[4:].split('(')[0].split(' ')[0]
        print('    { %s, %s, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, 0, -1, 0, 0, 0, 0, 0, 0 },' % (
            cstr(link), cstr(err)))
print('};')
print('#endif')
