#ifndef TUNVLESS_WS_VECTORS_H
#define TUNVLESS_WS_VECTORS_H

static const char V_WS_CHROME[] =
    "GET /w HTTP/1.1\r\n"
    "Host: cdn.example.com\r\n"
    "Connection: Upgrade\r\n"
    "Pragma: no-cache\r\n"
    "Cache-Control: no-cache\r\n"
    "User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36\r\n"
    "Upgrade: websocket\r\n"
    "Origin: http://cdn.example.com\r\n"
    "Sec-WebSocket-Version: 13\r\n"
    "Accept-Encoding: gzip, deflate\r\n"
    "Accept-Language: en-US,en;q=0.9\r\n"
    "Sec-WebSocket-Key: AAAAAAAAAAAAAAAAAAAAAA==\r\n"
    "Sec-WebSocket-Extensions: permessage-deflate; client_max_window_bits\r\n"
    "\r\n";

static const char V_WSS_CHROME[] =
    "GET /w HTTP/1.1\r\n"
    "Host: cdn.example.com\r\n"
    "Connection: Upgrade\r\n"
    "Pragma: no-cache\r\n"
    "Cache-Control: no-cache\r\n"
    "User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36\r\n"
    "Upgrade: websocket\r\n"
    "Origin: https://cdn.example.com\r\n"
    "Sec-WebSocket-Version: 13\r\n"
    "Accept-Encoding: gzip, deflate, br, zstd\r\n"
    "Accept-Language: en-US,en;q=0.9\r\n"
    "Sec-WebSocket-Key: AAAAAAAAAAAAAAAAAAAAAA==\r\n"
    "Sec-WebSocket-Extensions: permessage-deflate; client_max_window_bits\r\n"
    "\r\n";

static const char V_WSS_FIREFOX[] =
    "GET /w HTTP/1.1\r\n"
    "Host: cdn.example.com\r\n"
    "User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:161.0) Gecko/20100101 Firefox/161.0\r\n"
    "Accept: */*\r\n"
    "Accept-Language: en-US,en;q=0.9\r\n"
    "Accept-Encoding: gzip, deflate, br, zstd\r\n"
    "Sec-WebSocket-Version: 13\r\n"
    "Origin: https://cdn.example.com\r\n"
    "Sec-WebSocket-Extensions: permessage-deflate\r\n"
    "Sec-WebSocket-Key: AAAAAAAAAAAAAAAAAAAAAA==\r\n"
    "Connection: Upgrade\r\n"
    "Sec-Fetch-Dest: empty\r\n"
    "Sec-Fetch-Mode: websocket\r\n"
    "Sec-Fetch-Site: same-origin\r\n"
    "Pragma: no-cache\r\n"
    "Cache-Control: no-cache\r\n"
    "Upgrade: websocket\r\n"
    "\r\n";

static const char V_WSS_FIREFOX_ED[] =
    "GET /w HTTP/1.1\r\n"
    "Host: cdn.example.com\r\n"
    "User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:161.0) Gecko/20100101 Firefox/161.0\r\n"
    "Accept: */*\r\n"
    "Accept-Language: en-US,en;q=0.9\r\n"
    "Accept-Encoding: gzip, deflate, br, zstd\r\n"
    "Sec-WebSocket-Version: 13\r\n"
    "Origin: https://cdn.example.com\r\n"
    "Sec-WebSocket-Protocol: aGVsbG8sIGVhcmx5IGRhdGGA_w\r\n"
    "Sec-WebSocket-Extensions: permessage-deflate\r\n"
    "Sec-WebSocket-Key: AAAAAAAAAAAAAAAAAAAAAA==\r\n"
    "Connection: Upgrade\r\n"
    "Sec-Fetch-Dest: empty\r\n"
    "Sec-Fetch-Mode: websocket\r\n"
    "Sec-Fetch-Site: same-origin\r\n"
    "Pragma: no-cache\r\n"
    "Cache-Control: no-cache\r\n"
    "Upgrade: websocket\r\n"
    "\r\n";

static const char V_WSS_CHROME_ED[] =
    "GET /w HTTP/1.1\r\n"
    "Host: cdn.example.com\r\n"
    "Connection: Upgrade\r\n"
    "Pragma: no-cache\r\n"
    "Cache-Control: no-cache\r\n"
    "User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36\r\n"
    "Upgrade: websocket\r\n"
    "Origin: https://cdn.example.com\r\n"
    "Sec-WebSocket-Version: 13\r\n"
    "Accept-Encoding: gzip, deflate, br, zstd\r\n"
    "Accept-Language: en-US,en;q=0.9\r\n"
    "Sec-WebSocket-Key: AAAAAAAAAAAAAAAAAAAAAA==\r\n"
    "Sec-WebSocket-Extensions: permessage-deflate; client_max_window_bits\r\n"
    "Sec-WebSocket-Protocol: aGVsbG8sIGVhcmx5IGRhdGGA_w\r\n"
    "\r\n";

static const char V_WSS_CHROME_OWN[] =
    "GET /w HTTP/1.1\r\n"
    "Host: cdn.example.com\r\n"
    "Connection: Upgrade\r\n"
    "Pragma: no-cache\r\n"
    "Cache-Control: max-age=1\r\n"
    "User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36\r\n"
    "Upgrade: websocket\r\n"
    "Origin: https://o.example\r\n"
    "Sec-WebSocket-Version: 13\r\n"
    "Accept-Encoding: br\r\n"
    "Accept-Language: en-US,en;q=0.9\r\n"
    "Accept: text/x\r\n"
    "Dnt: 0\r\n"
    "Sec-Ch-Ua: q\r\n"
    "X-A: 2\r\n"
    "X-Custom: v1\r\n"
    "Cookie: a=b\r\n"
    "Sec-WebSocket-Key: AAAAAAAAAAAAAAAAAAAAAA==\r\n"
    "Sec-WebSocket-Extensions: permessage-deflate; client_max_window_bits\r\n"
    "Sec-WebSocket-Protocol: p1\r\n"
    "\r\n";

static const char V_WSS_FIREFOX_OWN[] =
    "GET /w HTTP/1.1\r\n"
    "Host: cdn.example.com\r\n"
    "User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:161.0) Gecko/20100101 Firefox/161.0\r\n"
    "Accept: text/x\r\n"
    "Accept-Language: en-US,en;q=0.9\r\n"
    "Accept-Encoding: gzip, deflate, br, zstd\r\n"
    "Sec-WebSocket-Version: 13\r\n"
    "Origin: https://o.example\r\n"
    "Sec-WebSocket-Protocol: p1\r\n"
    "Sec-WebSocket-Extensions: permessage-deflate\r\n"
    "Dnt: 0\r\n"
    "X-A: 2\r\n"
    "X-Custom: v1\r\n"
    "Sec-WebSocket-Key: AAAAAAAAAAAAAAAAAAAAAA==\r\n"
    "Connection: Upgrade\r\n"
    "Cookie: a=b\r\n"
    "Sec-Fetch-Dest: empty\r\n"
    "Sec-Fetch-Mode: websocket\r\n"
    "Sec-Fetch-Site: same-origin\r\n"
    "Pragma: p\r\n"
    "Cache-Control: no-cache\r\n"
    "Upgrade: websocket\r\n"
    "\r\n";

static const char V_WS_WORD_FIREFOX[] =
    "GET /w HTTP/1.1\r\n"
    "Host: cdn.example.com\r\n"
    "User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:161.0) Gecko/20100101 Firefox/161.0\r\n"
    "Accept: */*\r\n"
    "Accept-Language: en-US,en;q=0.9\r\n"
    "Accept-Encoding: gzip, deflate\r\n"
    "Sec-WebSocket-Version: 13\r\n"
    "Origin: http://cdn.example.com\r\n"
    "Sec-WebSocket-Extensions: permessage-deflate\r\n"
    "Sec-WebSocket-Key: AAAAAAAAAAAAAAAAAAAAAA==\r\n"
    "Connection: Upgrade\r\n"
    "Pragma: no-cache\r\n"
    "Cache-Control: no-cache\r\n"
    "Upgrade: websocket\r\n"
    "\r\n";

static const char V_WSS_WORD_CHROME[] =
    "GET /w HTTP/1.1\r\n"
    "Host: cdn.example.com\r\n"
    "Connection: Upgrade\r\n"
    "Pragma: no-cache\r\n"
    "Cache-Control: no-cache\r\n"
    "User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36\r\n"
    "Upgrade: websocket\r\n"
    "Origin: https://cdn.example.com\r\n"
    "Sec-WebSocket-Version: 13\r\n"
    "Accept-Encoding: gzip, deflate, br, zstd\r\n"
    "Accept-Language: en-US,en;q=0.9\r\n"
    "Sec-WebSocket-Key: AAAAAAAAAAAAAAAAAAAAAA==\r\n"
    "Sec-WebSocket-Extensions: permessage-deflate; client_max_window_bits\r\n"
    "\r\n";

static const char V_WS_WORD_SAFARI[] =
    "GET /w HTTP/1.1\r\n"
    "Host: cdn.example.com\r\n"
    "Origin: http://cdn.example.com\r\n"
    "Pragma: no-cache\r\n"
    "Sec-WebSocket-Version: 13\r\n"
    "User-Agent: Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/27.1 Safari/605.1.15\r\n"
    "Sec-WebSocket-Extensions: permessage-deflate\r\n"
    "Cache-Control: no-cache\r\n"
    "Accept: */*\r\n"
    "Accept-Language: en-US,en;q=0.9\r\n"
    "Priority: u=3, i\r\n"
    "Accept-Encoding: gzip, deflate\r\n"
    "Sec-WebSocket-Key: AAAAAAAAAAAAAAAAAAAAAA==\r\n"
    "Connection: Upgrade\r\n"
    "Upgrade: websocket\r\n"
    "\r\n";

static const char V_WSS_WORD_SAFARI[] =
    "GET /w HTTP/1.1\r\n"
    "Host: cdn.example.com\r\n"
    "Origin: https://cdn.example.com\r\n"
    "Pragma: no-cache\r\n"
    "Sec-Fetch-Site: same-origin\r\n"
    "Sec-WebSocket-Version: 13\r\n"
    "Sec-Fetch-Mode: websocket\r\n"
    "User-Agent: Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/27.1 Safari/605.1.15\r\n"
    "Sec-WebSocket-Extensions: permessage-deflate\r\n"
    "Cache-Control: no-cache\r\n"
    "Sec-Fetch-Dest: websocket\r\n"
    "Accept: */*\r\n"
    "Accept-Language: en-US,en;q=0.9\r\n"
    "Priority: u=3, i\r\n"
    "Accept-Encoding: gzip, deflate, br, zstd\r\n"
    "Sec-WebSocket-Key: AAAAAAAAAAAAAAAAAAAAAA==\r\n"
    "Connection: Upgrade\r\n"
    "Upgrade: websocket\r\n"
    "\r\n";

static const char V_WSS_WORD_EDGE[] =
    "GET /w HTTP/1.1\r\n"
    "Host: cdn.example.com\r\n"
    "Connection: Upgrade\r\n"
    "Pragma: no-cache\r\n"
    "Cache-Control: no-cache\r\n"
    "User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36 Edg/159.0.0.0\r\n"
    "Upgrade: websocket\r\n"
    "Origin: https://cdn.example.com\r\n"
    "Sec-WebSocket-Version: 13\r\n"
    "Accept-Encoding: gzip, deflate, br, zstd\r\n"
    "Accept-Language: en-US,en;q=0.9\r\n"
    "Sec-WebSocket-Key: AAAAAAAAAAAAAAAAAAAAAA==\r\n"
    "Sec-WebSocket-Extensions: permessage-deflate; client_max_window_bits\r\n"
    "\r\n";

static const char V_WS_WORD_CURL[] =
    "GET /w HTTP/1.1\r\n"
    "Host: cdn.example.com\r\n"
    "Connection: Upgrade\r\n"
    "User-Agent: curl/8.22.0\r\n"
    "Upgrade: websocket\r\n"
    "Origin: http://cdn.example.com\r\n"
    "Sec-WebSocket-Version: 13\r\n"
    "Sec-WebSocket-Key: AAAAAAAAAAAAAAAAAAAAAA==\r\n"
    "Sec-WebSocket-Extensions: permessage-deflate; client_max_window_bits\r\n"
    "\r\n";

static const char V_WS_WORD_GOLANG[] =
    "GET /w HTTP/1.1\r\n"
    "Host: cdn.example.com\r\n"
    "Connection: Upgrade\r\n"
    "User-Agent: Go-http-client/1.1\r\n"
    "Upgrade: websocket\r\n"
    "Origin: http://cdn.example.com\r\n"
    "Sec-WebSocket-Version: 13\r\n"
    "Sec-WebSocket-Key: AAAAAAAAAAAAAAAAAAAAAA==\r\n"
    "Sec-WebSocket-Extensions: permessage-deflate; client_max_window_bits\r\n"
    "\r\n";

static const char V_WS_UA_EMPTY[] =
    "GET /w HTTP/1.1\r\n"
    "Host: cdn.example.com\r\n"
    "Connection: Upgrade\r\n"
    "Upgrade: websocket\r\n"
    "Origin: http://cdn.example.com\r\n"
    "Sec-WebSocket-Version: 13\r\n"
    "Sec-WebSocket-Key: AAAAAAAAAAAAAAAAAAAAAA==\r\n"
    "Sec-WebSocket-Extensions: permessage-deflate; client_max_window_bits\r\n"
    "\r\n";

static const char V_WS_UA_OWN[] =
    "GET /w HTTP/1.1\r\n"
    "Host: cdn.example.com\r\n"
    "Connection: Upgrade\r\n"
    "User-Agent: MyUA/1\r\n"
    "Upgrade: websocket\r\n"
    "Origin: http://cdn.example.com\r\n"
    "Sec-WebSocket-Version: 13\r\n"
    "Sec-WebSocket-Key: AAAAAAAAAAAAAAAAAAAAAA==\r\n"
    "Sec-WebSocket-Extensions: permessage-deflate; client_max_window_bits\r\n"
    "\r\n";

static const char V_WS_UA_OWN_FIREFOX[] =
    "GET /w HTTP/1.1\r\n"
    "Host: cdn.example.com\r\n"
    "User-Agent: X Firefox/1.0\r\n"
    "Accept: a\r\n"
    "Sec-WebSocket-Version: 13\r\n"
    "Origin: http://cdn.example.com\r\n"
    "Sec-WebSocket-Extensions: permessage-deflate\r\n"
    "Sec-WebSocket-Key: AAAAAAAAAAAAAAAAAAAAAA==\r\n"
    "Connection: Upgrade\r\n"
    "Upgrade: websocket\r\n"
    "\r\n";

static const char V_WS_UA_OWN_SAFARI[] =
    "GET /w HTTP/1.1\r\n"
    "Host: cdn.example.com\r\n"
    "Origin: http://cdn.example.com\r\n"
    "Sec-WebSocket-Version: 13\r\n"
    "User-Agent: X Safari/1.0\r\n"
    "Sec-WebSocket-Extensions: permessage-deflate\r\n"
    "Accept: a\r\n"
    "Sec-WebSocket-Key: AAAAAAAAAAAAAAAAAAAAAA==\r\n"
    "Connection: Upgrade\r\n"
    "Upgrade: websocket\r\n"
    "\r\n";

static const char V_WS_ORIGIN_EMPTY[] =
    "GET /w HTTP/1.1\r\n"
    "Host: cdn.example.com\r\n"
    "Connection: Upgrade\r\n"
    "Pragma: no-cache\r\n"
    "Cache-Control: no-cache\r\n"
    "User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36\r\n"
    "Upgrade: websocket\r\n"
    "Sec-WebSocket-Version: 13\r\n"
    "Accept-Encoding: gzip, deflate\r\n"
    "Accept-Language: en-US,en;q=0.9\r\n"
    "Sec-WebSocket-Key: AAAAAAAAAAAAAAAAAAAAAA==\r\n"
    "Sec-WebSocket-Extensions: permessage-deflate; client_max_window_bits\r\n"
    "\r\n";

static const char V_HU_CHROME[] =
    "GET /w HTTP/1.1\r\n"
    "Host: cdn.example.com\r\n"
    "User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36\r\n"
    "Accept-Encoding: gzip, deflate\r\n"
    "Accept-Language: en-US,en;q=0.9\r\n"
    "Cache-Control: no-cache\r\n"
    "Connection: Upgrade\r\n"
    "Pragma: no-cache\r\n"
    "Sec-Websocket-Key: AAAAAAAAAAAAAAAAAAAAAA==\r\n"
    "Sec-Websocket-Version: 13\r\n"
    "Upgrade: websocket\r\n"
    "\r\n";

static const char V_HUS_CHROME[] =
    "GET /w HTTP/1.1\r\n"
    "Host: cdn.example.com\r\n"
    "User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36\r\n"
    "Accept-Encoding: gzip, deflate, br, zstd\r\n"
    "Accept-Language: en-US,en;q=0.9\r\n"
    "Cache-Control: no-cache\r\n"
    "Connection: Upgrade\r\n"
    "Pragma: no-cache\r\n"
    "Sec-Websocket-Key: AAAAAAAAAAAAAAAAAAAAAA==\r\n"
    "Sec-Websocket-Version: 13\r\n"
    "Upgrade: websocket\r\n"
    "\r\n";

static const char V_HUS_FIREFOX_FP[] =
    "GET /w HTTP/1.1\r\n"
    "Host: cdn.example.com\r\n"
    "User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36\r\n"
    "Accept-Encoding: gzip, deflate, br, zstd\r\n"
    "Accept-Language: en-US,en;q=0.9\r\n"
    "Cache-Control: no-cache\r\n"
    "Connection: Upgrade\r\n"
    "Pragma: no-cache\r\n"
    "Sec-Websocket-Key: AAAAAAAAAAAAAAAAAAAAAA==\r\n"
    "Sec-Websocket-Version: 13\r\n"
    "Upgrade: websocket\r\n"
    "\r\n";

static const char V_HUS_OWN[] =
    "GET /w HTTP/1.1\r\n"
    "Host: cdn.example.com\r\n"
    "User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36\r\n"
    "Accept-Encoding: br\r\n"
    "Accept-Language: en-US,en;q=0.9\r\n"
    "Cache-Control: no-cache\r\n"
    "Connection: Upgrade\r\n"
    "Pragma: p\r\n"
    "Sec-Websocket-Key: AAAAAAAAAAAAAAAAAAAAAA==\r\n"
    "Sec-Websocket-Version: 13\r\n"
    "Upgrade: websocket\r\n"
    "user-agent: MyUA/1\r\n"
    "x-custom: v1\r\n"
    "\r\n";

static const char V_HU_WORD_FIREFOX[] =
    "GET /w HTTP/1.1\r\n"
    "Host: cdn.example.com\r\n"
    "User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:161.0) Gecko/20100101 Firefox/161.0\r\n"
    "Accept: */*\r\n"
    "Accept-Encoding: gzip, deflate\r\n"
    "Accept-Language: en-US,en;q=0.9\r\n"
    "Cache-Control: no-cache\r\n"
    "Connection: Upgrade\r\n"
    "Pragma: no-cache\r\n"
    "Sec-Websocket-Key: AAAAAAAAAAAAAAAAAAAAAA==\r\n"
    "Sec-Websocket-Version: 13\r\n"
    "Upgrade: websocket\r\n"
    "\r\n";

static const char V_HUS_WORD_FIREFOX[] =
    "GET /w HTTP/1.1\r\n"
    "Host: cdn.example.com\r\n"
    "User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:161.0) Gecko/20100101 Firefox/161.0\r\n"
    "Accept: */*\r\n"
    "Accept-Encoding: gzip, deflate, br, zstd\r\n"
    "Accept-Language: en-US,en;q=0.9\r\n"
    "Cache-Control: no-cache\r\n"
    "Connection: Upgrade\r\n"
    "Pragma: no-cache\r\n"
    "Sec-Fetch-Dest: empty\r\n"
    "Sec-Fetch-Mode: websocket\r\n"
    "Sec-Fetch-Site: same-origin\r\n"
    "Sec-Websocket-Key: AAAAAAAAAAAAAAAAAAAAAA==\r\n"
    "Sec-Websocket-Version: 13\r\n"
    "Upgrade: websocket\r\n"
    "\r\n";

static const char V_HUS_WORD_SAFARI[] =
    "GET /w HTTP/1.1\r\n"
    "Host: cdn.example.com\r\n"
    "User-Agent: Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/27.1 Safari/605.1.15\r\n"
    "Accept: */*\r\n"
    "Accept-Encoding: gzip, deflate, br, zstd\r\n"
    "Accept-Language: en-US,en;q=0.9\r\n"
    "Cache-Control: no-cache\r\n"
    "Connection: Upgrade\r\n"
    "Pragma: no-cache\r\n"
    "Priority: u=3, i\r\n"
    "Sec-Fetch-Dest: websocket\r\n"
    "Sec-Fetch-Mode: websocket\r\n"
    "Sec-Fetch-Site: same-origin\r\n"
    "Sec-Websocket-Key: AAAAAAAAAAAAAAAAAAAAAA==\r\n"
    "Sec-Websocket-Version: 13\r\n"
    "Upgrade: websocket\r\n"
    "\r\n";

static const char V_HU_WORD_EDGE[] =
    "GET /w HTTP/1.1\r\n"
    "Host: cdn.example.com\r\n"
    "User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36 Edg/159.0.0.0\r\n"
    "Accept-Encoding: gzip, deflate\r\n"
    "Accept-Language: en-US,en;q=0.9\r\n"
    "Cache-Control: no-cache\r\n"
    "Connection: Upgrade\r\n"
    "Pragma: no-cache\r\n"
    "Sec-Websocket-Key: AAAAAAAAAAAAAAAAAAAAAA==\r\n"
    "Sec-Websocket-Version: 13\r\n"
    "Upgrade: websocket\r\n"
    "\r\n";

static const char V_HU_WORD_CURL[] =
    "GET /w HTTP/1.1\r\n"
    "Host: cdn.example.com\r\n"
    "User-Agent: curl/8.22.0\r\n"
    "Connection: Upgrade\r\n"
    "Sec-Websocket-Key: AAAAAAAAAAAAAAAAAAAAAA==\r\n"
    "Sec-Websocket-Version: 13\r\n"
    "Upgrade: websocket\r\n"
    "\r\n";

static const char V_HU_OWN_UPGRADE[] =
    "GET /w HTTP/1.1\r\n"
    "Host: cdn.example.com\r\n"
    "User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36\r\n"
    "Accept-Encoding: gzip, deflate\r\n"
    "Accept-Language: en-US,en;q=0.9\r\n"
    "Cache-Control: no-cache\r\n"
    "Connection: Upgrade\r\n"
    "Pragma: no-cache\r\n"
    "Sec-Websocket-Key: AAAAAAAAAAAAAAAAAAAAAA==\r\n"
    "Sec-Websocket-Version: 13\r\n"
    "Upgrade: websocket\r\n"
    "connection: keep-alive\r\n"
    "\r\n";

static const unsigned char V_Z_1[] = {
    20,147,217,13,0,81,8,2,107,85,159,247,217,255,215,102,27,32,192,100,116,177,170,168,88,231,186,209,240,112,149,206,
    76,45,210,59,82,95,145,160,55,203,217,74,37,133,247,75,221,139,184,59,221,231,51,185,154,172,219,49,123,138,0,117,
    232,2,18,253,38,203,131,30,141,94,10,233,243,32,220,38,199,38,21,212,51,141,209,116,22,111,107,172,193,61,8,195,
    186,55,8,35,51,245,102,247,86,157,53,241,61,116,182,74,0,124,23,96,244,4,16,77,72,252,118,163,248,96,98,179,
    20,64,207,90,37,189,11,202,130,233,145,131,168,137,89,3,215,99,210,215,79,98,51,31,76,225,110,180,5,190,92,201,
    215,142,138,37,198,25,119,74,48,40,100,69,178,55,234,13,83,140,93,198,246,134,30,171,32,162,187,29,242,72,193,61,
    225,240,62,197,124,38,69,68,175,65,81,121,40,123,20,227,17,94,165,54,54,121,13,195,147,36,77,245,105,148,21,130,
    119,253,228,213,3,153,85,64,133,135,23,190,17,113,139,24,85,111,238,86,68,106,240,254,20,206,115,53,212,29,92,186,
    199,214,137,175,35,204,115,188,19,112,42,51,124,149,165,160,87,30,14,182,249,3,3,159,136,135,148,54,195,110,249,136,
    66,237,120,243,192,251,40,131,8,104,145,93,227,38,29,11,155,144,198,80,246,85,227,51,28,147,69,148,213,147,31,37,
    111,182,240,162,56,196,53,212,177,74,118,240,244,170,54,161,152,222,225,92,152,205,85,182,141,68,132,64,17,231,18,79,
    238,81,86,137,50,156,104,190,195,73,190,222,35,11,3,235,154,218,106,44,147,231,46,102,16,114,207,53,232,65,214,50,
    83,113,77,137,211,139,35,8,160,18,156,44,237,113,133,71,35,128,160,135,12,26,19,231,54,32,86,247,142,77,249,194,
    175,95,202,97,123,104,133,196,176,195,132,140,245,43,234,51,96,92,127,144,91,220,86,224,187,245,4,222,14,195,177,37,
    19,166,33,2,156,228,72,3,201,0,42,183,223,201,72,75,50,128,159,69,59,60,94,94,140,28,178,10,102,245,42,174,
    3,79,139,253,11,170,71,98,189,174,5,160,100,32,2,165,30,194,177,5,93,154,95,210,140,194,9,95,114,205,170,124,
    249,116,30,238,73,231,152,96,48,131,107,141,178,94,180,132,94,166,30,168,6,18,162,210,208,60,127,109,232,254,108,249,
    71,224,47,235,58,149,46,130,188,171,34,117,66,165,58,80,1,219,167,3,146,16,64,204,47,21,72,192,88,229,78,68,
    124,21,123,152,220,91,235,172,135,173,58,105,11,80,35,109,240,81,155,112,47,111,199,160,57,241,187,199,41,117,142,112,
    193,110,103,125,250,230,130,98,48,218,128,244,176,48,22,78,55,100,133,227,2,198,101,131,255,179,106,59,231,95,182,75,
    234,52,44,90,51,117,193,218,215,220,93,59,154,185,252,108,194,109,249,101,5,238,206,248,189,197,77,32,120,111,146,21,
    119,169,124,180,77,228,218,208,88,181,116,20,107,188,192,224,205,140,191,16,181,68,67,178,122,80,145,43,79,11,51,53,
    140,142,216,38,150,175,91,158,183,184,18,51,67,138,188,115,127,90,17,253,114,165,207,144,155,192,14,202,7,150,231,76,
    21,47,115,138,174,49,9,106,82,246,77,24,74,230,33,167,149,217,235,172,71,248,176,97,164,70,45,20,221,92,207,11,
    120,87,214,149,215,21,92,103,217,8,188,224,3,
};

static const unsigned char V_Z_2[] = {
    236,212,73,13,4,49,12,68,81,172,118,28,239,27,255,211,168,73,204,41,12,74,170,175,247,108,127,182,63,219,159,237,
    207,246,255,218,94,184,167,213,124,136,169,146,138,68,182,88,160,33,120,15,127,91,191,234,14,32,22,144,87,111,223,41,
    42,85,160,69,150,141,194,45,112,208,101,7,4,50,94,106,56,65,220,139,116,53,209,130,242,242,184,140,209,148,170,29,
    16,223,194,82,85,223,173,72,245,214,145,239,127,0,118,163,202,104,111,129,241,153,190,29,72,185,219,103,146,219,252,242,
    134,101,211,50,22,122,15,36,58,10,155,149,9,119,21,120,31,22,193,175,88,189,228,145,172,41,123,122,182,198,143,112,
    74,198,129,214,109,32,113,53,134,227,215,88,32,52,148,55,191,118,245,246,164,114,169,0,161,19,41,155,231,15,
};

static const unsigned char V_Z_3[] = {
    26,77,187,163,105,119,168,166,221,209,246,213,104,251,106,180,125,53,218,190,26,173,163,134,95,223,25,0,
};

static const unsigned char V_Z_ZEROS[] = {
    236,192,49,1,0,0,0,194,32,251,167,54,196,94,24,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
    0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
    0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
    0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
    0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
    0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
    0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
    0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
    0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
    0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
    0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
    0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
    0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
    0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
    0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
    0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
    0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
    0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
    0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
    0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
    0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
    0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
    0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
    0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
    0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
    0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
    0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
    0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
    0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
    0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
    0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
    0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
    0,0,0,0,0,0,64,116,0,
};

static const unsigned char V_Z_FINAL[] = {
    20,147,217,13,0,81,8,2,107,85,159,247,217,255,215,102,27,32,192,100,116,177,170,168,88,231,186,209,240,112,149,206,
    76,45,210,59,82,95,145,160,55,203,217,74,37,133,247,75,221,139,184,59,221,231,51,185,154,172,219,49,123,138,0,117,
    232,2,18,253,38,203,131,30,141,94,10,233,243,32,220,38,199,38,21,212,51,141,209,116,22,111,107,172,193,61,8,195,
    186,55,8,35,51,245,102,247,86,157,53,241,61,116,182,74,0,124,23,96,244,4,16,77,72,252,118,163,248,96,98,179,
    20,64,207,90,37,189,11,202,130,233,145,131,168,137,89,3,215,99,210,215,79,98,51,31,76,225,110,180,5,190,92,201,
    215,142,138,37,198,25,119,74,48,40,100,69,178,55,234,13,83,140,93,198,246,134,30,171,32,162,187,29,242,72,193,61,
    225,240,62,197,124,38,69,68,175,65,81,121,40,123,20,227,17,94,165,54,54,121,13,195,147,36,77,245,105,148,21,130,
    119,253,228,213,3,153,85,64,133,135,23,190,17,113,139,24,85,111,238,86,68,106,240,254,20,206,115,53,212,29,92,186,
    199,214,137,175,35,204,115,188,19,112,42,51,124,149,165,160,87,30,14,182,249,3,3,159,136,135,148,54,195,110,249,136,
    66,237,120,243,192,251,40,131,8,104,145,93,227,38,29,11,155,144,198,80,246,85,227,51,28,147,69,148,213,147,31,37,
    111,182,240,162,56,196,53,212,177,74,118,240,244,170,54,161,152,222,225,92,152,205,85,182,141,68,132,64,17,231,18,79,
    238,81,86,137,50,156,104,190,195,73,190,222,35,11,3,235,154,218,106,44,147,231,46,102,16,114,207,53,232,65,214,50,
    83,113,77,137,211,139,35,8,160,18,156,44,237,113,133,71,35,128,160,135,12,26,19,231,54,32,86,247,142,77,249,194,
    175,95,202,97,123,104,133,196,176,195,132,140,245,43,234,51,96,92,127,144,91,220,86,224,187,245,4,222,14,195,177,37,
    19,166,33,2,156,228,72,3,201,0,42,183,223,201,72,75,50,128,159,69,59,60,94,94,140,28,178,10,102,245,42,174,
    3,79,139,253,11,170,71,98,189,174,5,160,100,32,2,165,30,194,177,5,93,154,95,210,140,194,9,95,114,205,170,124,
    249,116,30,238,73,231,152,96,48,131,107,141,178,94,180,132,94,166,30,168,6,18,162,210,208,60,127,109,232,254,108,249,
    71,224,47,235,58,149,46,130,188,171,34,117,66,165,58,80,1,219,167,3,146,16,64,204,47,21,72,192,88,229,78,68,
    124,21,123,152,220,91,235,172,135,173,58,105,11,80,35,109,240,81,155,112,47,111,199,160,57,241,187,199,41,117,142,112,
    193,110,103,125,250,230,130,98,48,218,128,244,176,48,22,78,55,100,133,227,2,198,101,131,255,179,106,59,231,95,182,75,
    234,52,44,90,51,117,193,218,215,220,93,59,154,185,252,108,194,109,249,101,5,238,206,248,189,197,77,32,120,111,146,21,
    119,169,124,180,77,228,218,208,88,181,116,20,107,188,192,224,205,140,191,16,181,68,67,178,122,80,145,43,79,11,51,53,
    140,142,216,38,150,175,91,158,183,184,18,51,67,138,188,115,127,90,17,253,114,165,207,144,155,192,14,202,7,150,231,76,
    21,47,115,138,174,49,9,106,82,246,77,24,74,230,33,167,149,217,235,172,71,248,176,97,164,70,45,20,221,92,207,11,
    120,87,214,149,215,21,92,103,217,8,188,224,27,0,
};

static const unsigned char V_Z_AFTER_FINAL[] = {
    236,212,73,13,4,49,12,68,81,172,118,28,239,27,255,211,168,73,204,41,12,74,170,175,247,108,127,182,63,219,159,237,
    207,246,255,218,94,184,167,213,124,136,169,146,138,68,182,88,160,33,120,15,127,91,191,234,14,32,22,144,87,111,223,41,
    42,85,160,69,150,141,194,45,112,208,101,7,4,50,94,106,56,65,220,139,116,53,209,130,242,242,184,140,209,148,170,29,
    16,223,194,82,85,223,173,72,245,214,145,239,127,0,118,163,202,104,111,129,241,153,190,29,72,185,219,103,146,219,252,242,
    134,101,211,50,22,122,15,36,58,10,155,149,9,119,21,120,31,22,193,175,88,189,228,145,172,41,123,122,182,198,143,112,
    74,198,129,214,109,32,113,53,134,227,215,88,32,52,148,55,191,118,245,246,164,114,169,0,161,19,41,155,231,15,
};

#endif
