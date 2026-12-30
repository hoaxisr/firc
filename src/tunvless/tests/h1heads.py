#!/usr/bin/env python3
import re, sys

method, path, files = sys.argv[1], sys.argv[2].encode(), sys.argv[3:]
start = re.compile(rb'(?:%s) %s\S* HTTP/1\.1\r\n' % (method.encode(), re.escape(path)))
for f in files:
    b = open(f, 'rb').read()
    m = start.search(b)
    if not m:
        continue
    h = b[m.start():b.index(b'\r\n\r\n', m.start())].decode('latin-1')
    h = re.sub(r'[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}', 'SESSION', h)
    h = re.sub(r'/SESSION/\d+', '/SESSION/SEQ', h)
    h = re.sub(r'X{100,1000}\b', 'PADDING', h)
    h = re.sub(r'(?m)^(Content-Length: )[1-9]\d*', r'\1N', h)
    print(h.replace('\r\n', '\n'))
    sys.exit(0)
sys.exit(1)
