#ifndef STEER_H1REF_H
#define STEER_H1REF_H

#define REF_GET_CHROME \
    "GET /p/SID HTTP/1.1\r\n" \
    "Host: h.example\r\n" \
    "User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36\r\n" \
    "Accept: */*\r\n" \
    "Accept-Language: en-US,en;q=0.9\r\n" \
    "Cache-Control: no-cache\r\n" \
    "DNT: 1\r\n" \
    "Pragma: no-cache\r\n" \
    "Priority: u=1, i\r\n" \
    "Referer: http://h.example/p/?x_padding=XXX\r\n" \
    "Sec-CH-UA: \"Google Chrome\";v=\"159\", \"Not/A)Brand\";v=\"8\", \"Chromium\";v=\"159\"\r\n" \
    "Sec-CH-UA-Mobile: ?0\r\n" \
    "Sec-CH-UA-Platform: \"Windows\"\r\n" \
    "Sec-Fetch-Dest: empty\r\n" \
    "Sec-Fetch-Mode: cors\r\n" \
    "Sec-Fetch-Site: same-origin\r\n" \
    "Accept-Encoding: gzip\r\n" \
    "Connection: close\r\n" \
    "\r\n"

#define REF_ONE_CHROME \
    "POST /p/SID HTTP/1.1\r\n" \
    "Host: h.example\r\n" \
    "User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36\r\n" \
    "Transfer-Encoding: chunked\r\n" \
    "Accept: */*\r\n" \
    "Accept-Language: en-US,en;q=0.9\r\n" \
    "Cache-Control: no-cache\r\n" \
    "Content-Type: application/grpc\r\n" \
    "DNT: 1\r\n" \
    "Pragma: no-cache\r\n" \
    "Priority: u=1, i\r\n" \
    "Referer: http://h.example/p/?x_padding=XXX\r\n" \
    "Sec-CH-UA: \"Google Chrome\";v=\"159\", \"Not/A)Brand\";v=\"8\", \"Chromium\";v=\"159\"\r\n" \
    "Sec-CH-UA-Mobile: ?0\r\n" \
    "Sec-CH-UA-Platform: \"Windows\"\r\n" \
    "Sec-Fetch-Dest: empty\r\n" \
    "Sec-Fetch-Mode: cors\r\n" \
    "Sec-Fetch-Site: same-origin\r\n" \
    "Accept-Encoding: gzip\r\n" \
    "Connection: close\r\n" \
    "\r\n"

#define REF_PKT_CHROME \
    "POST /p/SID/7 HTTP/1.1\r\n" \
    "Host: h.example\r\n" \
    "User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36\r\n" \
    "Content-Length: 5\r\n" \
    "Accept: */*\r\n" \
    "Accept-Language: en-US,en;q=0.9\r\n" \
    "Cache-Control: no-cache\r\n" \
    "DNT: 1\r\n" \
    "Pragma: no-cache\r\n" \
    "Priority: u=1, i\r\n" \
    "Referer: http://h.example/p/?x_padding=XXX\r\n" \
    "Sec-CH-UA: \"Google Chrome\";v=\"159\", \"Not/A)Brand\";v=\"8\", \"Chromium\";v=\"159\"\r\n" \
    "Sec-CH-UA-Mobile: ?0\r\n" \
    "Sec-CH-UA-Platform: \"Windows\"\r\n" \
    "Sec-Fetch-Dest: empty\r\n" \
    "Sec-Fetch-Mode: cors\r\n" \
    "Sec-Fetch-Site: same-origin\r\n" \
    "\r\n" \
    "hello"

#define REF_GET_FIREFOX \
    "GET /p/SID HTTP/1.1\r\n" \
    "Host: h.example\r\n" \
    "User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:161.0) Gecko/20100101 Firefox/161.0\r\n" \
    "Accept: */*\r\n" \
    "Accept-Language: en-US,en;q=0.5\r\n" \
    "Cache-Control: no-cache\r\n" \
    "DNT: 1\r\n" \
    "Pragma: no-cache\r\n" \
    "Priority: u=4\r\n" \
    "Referer: http://h.example/p/?x_padding=XXX\r\n" \
    "Sec-Fetch-Dest: empty\r\n" \
    "Sec-Fetch-Mode: cors\r\n" \
    "Sec-Fetch-Site: same-origin\r\n" \
    "Accept-Encoding: gzip\r\n" \
    "Connection: close\r\n" \
    "\r\n"

#define REF_ONE_FIREFOX \
    "POST /p/SID HTTP/1.1\r\n" \
    "Host: h.example\r\n" \
    "User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:161.0) Gecko/20100101 Firefox/161.0\r\n" \
    "Transfer-Encoding: chunked\r\n" \
    "Accept: */*\r\n" \
    "Accept-Language: en-US,en;q=0.5\r\n" \
    "Cache-Control: no-cache\r\n" \
    "Content-Type: application/grpc\r\n" \
    "DNT: 1\r\n" \
    "Pragma: no-cache\r\n" \
    "Priority: u=4\r\n" \
    "Referer: http://h.example/p/?x_padding=XXX\r\n" \
    "Sec-Fetch-Dest: empty\r\n" \
    "Sec-Fetch-Mode: cors\r\n" \
    "Sec-Fetch-Site: same-origin\r\n" \
    "Accept-Encoding: gzip\r\n" \
    "Connection: close\r\n" \
    "\r\n"

#define REF_PKT_FIREFOX \
    "POST /p/SID/7 HTTP/1.1\r\n" \
    "Host: h.example\r\n" \
    "User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:161.0) Gecko/20100101 Firefox/161.0\r\n" \
    "Content-Length: 5\r\n" \
    "Accept: */*\r\n" \
    "Accept-Language: en-US,en;q=0.5\r\n" \
    "Cache-Control: no-cache\r\n" \
    "DNT: 1\r\n" \
    "Pragma: no-cache\r\n" \
    "Priority: u=4\r\n" \
    "Referer: http://h.example/p/?x_padding=XXX\r\n" \
    "Sec-Fetch-Dest: empty\r\n" \
    "Sec-Fetch-Mode: cors\r\n" \
    "Sec-Fetch-Site: same-origin\r\n" \
    "\r\n" \
    "hello"

#define REF_GET_GOLANG \
    "GET /p/SID HTTP/1.1\r\n" \
    "Host: h.example\r\n" \
    "User-Agent: Go-http-client/1.1\r\n" \
    "Referer: http://h.example/p/?x_padding=XXX\r\n" \
    "Accept-Encoding: gzip\r\n" \
    "Connection: close\r\n" \
    "\r\n"

#define REF_ONE_GOLANG \
    "POST /p/SID HTTP/1.1\r\n" \
    "Host: h.example\r\n" \
    "User-Agent: Go-http-client/1.1\r\n" \
    "Transfer-Encoding: chunked\r\n" \
    "Content-Type: application/grpc\r\n" \
    "Referer: http://h.example/p/?x_padding=XXX\r\n" \
    "Accept-Encoding: gzip\r\n" \
    "Connection: close\r\n" \
    "\r\n"

#define REF_PKT_GOLANG \
    "POST /p/SID/7 HTTP/1.1\r\n" \
    "Host: h.example\r\n" \
    "User-Agent: Go-http-client/1.1\r\n" \
    "Content-Length: 5\r\n" \
    "Referer: http://h.example/p/?x_padding=XXX\r\n" \
    "\r\n" \
    "hello"

#define REF_GET_CURL \
    "GET /p/SID HTTP/1.1\r\n" \
    "Host: h.example\r\n" \
    "User-Agent: curl/8.22.0\r\n" \
    "Referer: http://h.example/p/?x_padding=XXX\r\n" \
    "Accept-Encoding: gzip\r\n" \
    "Connection: close\r\n" \
    "\r\n"

#define REF_ONE_CURL \
    "POST /p/SID HTTP/1.1\r\n" \
    "Host: h.example\r\n" \
    "User-Agent: curl/8.22.0\r\n" \
    "Transfer-Encoding: chunked\r\n" \
    "Content-Type: application/grpc\r\n" \
    "Referer: http://h.example/p/?x_padding=XXX\r\n" \
    "Accept-Encoding: gzip\r\n" \
    "Connection: close\r\n" \
    "\r\n"

#define REF_PKT_CURL \
    "POST /p/SID/7 HTTP/1.1\r\n" \
    "Host: h.example\r\n" \
    "User-Agent: curl/8.22.0\r\n" \
    "Content-Length: 5\r\n" \
    "Referer: http://h.example/p/?x_padding=XXX\r\n" \
    "\r\n" \
    "hello"

#define REF_GET_SAFARI \
    "GET /p/SID HTTP/1.1\r\n" \
    "Host: h.example\r\n" \
    "User-Agent: Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/27.1 Safari/605.1.15\r\n" \
    "Accept: */*\r\n" \
    "Accept-Language: en-US,en;q=0.9\r\n" \
    "Cache-Control: no-cache\r\n" \
    "Pragma: no-cache\r\n" \
    "Priority: u=3, i\r\n" \
    "Referer: http://h.example/p/?x_padding=XXX\r\n" \
    "Sec-Fetch-Dest: empty\r\n" \
    "Sec-Fetch-Mode: cors\r\n" \
    "Sec-Fetch-Site: same-origin\r\n" \
    "Accept-Encoding: gzip\r\n" \
    "Connection: close\r\n" \
    "\r\n"

#define REF_ONE_SAFARI \
    "POST /p/SID HTTP/1.1\r\n" \
    "Host: h.example\r\n" \
    "User-Agent: Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/27.1 Safari/605.1.15\r\n" \
    "Transfer-Encoding: chunked\r\n" \
    "Accept: */*\r\n" \
    "Accept-Language: en-US,en;q=0.9\r\n" \
    "Cache-Control: no-cache\r\n" \
    "Content-Type: application/grpc\r\n" \
    "Pragma: no-cache\r\n" \
    "Priority: u=3, i\r\n" \
    "Referer: http://h.example/p/?x_padding=XXX\r\n" \
    "Sec-Fetch-Dest: empty\r\n" \
    "Sec-Fetch-Mode: cors\r\n" \
    "Sec-Fetch-Site: same-origin\r\n" \
    "Accept-Encoding: gzip\r\n" \
    "Connection: close\r\n" \
    "\r\n"

#define REF_PKT_SAFARI \
    "POST /p/SID/7 HTTP/1.1\r\n" \
    "Host: h.example\r\n" \
    "User-Agent: Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/27.1 Safari/605.1.15\r\n" \
    "Content-Length: 5\r\n" \
    "Accept: */*\r\n" \
    "Accept-Language: en-US,en;q=0.9\r\n" \
    "Cache-Control: no-cache\r\n" \
    "Pragma: no-cache\r\n" \
    "Priority: u=3, i\r\n" \
    "Referer: http://h.example/p/?x_padding=XXX\r\n" \
    "Sec-Fetch-Dest: empty\r\n" \
    "Sec-Fetch-Mode: cors\r\n" \
    "Sec-Fetch-Site: same-origin\r\n" \
    "\r\n" \
    "hello"

#define REF_GET_EDGE \
    "GET /p/SID HTTP/1.1\r\n" \
    "Host: h.example\r\n" \
    "User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36 Edg/159.0.0.0\r\n" \
    "Accept: */*\r\n" \
    "Accept-Language: en-US,en;q=0.9\r\n" \
    "Cache-Control: no-cache\r\n" \
    "DNT: 1\r\n" \
    "Pragma: no-cache\r\n" \
    "Priority: u=1, i\r\n" \
    "Referer: http://h.example/p/?x_padding=XXX\r\n" \
    "Sec-CH-UA: \"Microsoft Edge\";v=\"159\", \"Not/A)Brand\";v=\"8\", \"Chromium\";v=\"159\"\r\n" \
    "Sec-CH-UA-Mobile: ?0\r\n" \
    "Sec-CH-UA-Platform: \"Windows\"\r\n" \
    "Sec-Fetch-Dest: empty\r\n" \
    "Sec-Fetch-Mode: cors\r\n" \
    "Sec-Fetch-Site: same-origin\r\n" \
    "Accept-Encoding: gzip\r\n" \
    "Connection: close\r\n" \
    "\r\n"

#define REF_ONE_EDGE \
    "POST /p/SID HTTP/1.1\r\n" \
    "Host: h.example\r\n" \
    "User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36 Edg/159.0.0.0\r\n" \
    "Transfer-Encoding: chunked\r\n" \
    "Accept: */*\r\n" \
    "Accept-Language: en-US,en;q=0.9\r\n" \
    "Cache-Control: no-cache\r\n" \
    "Content-Type: application/grpc\r\n" \
    "DNT: 1\r\n" \
    "Pragma: no-cache\r\n" \
    "Priority: u=1, i\r\n" \
    "Referer: http://h.example/p/?x_padding=XXX\r\n" \
    "Sec-CH-UA: \"Microsoft Edge\";v=\"159\", \"Not/A)Brand\";v=\"8\", \"Chromium\";v=\"159\"\r\n" \
    "Sec-CH-UA-Mobile: ?0\r\n" \
    "Sec-CH-UA-Platform: \"Windows\"\r\n" \
    "Sec-Fetch-Dest: empty\r\n" \
    "Sec-Fetch-Mode: cors\r\n" \
    "Sec-Fetch-Site: same-origin\r\n" \
    "Accept-Encoding: gzip\r\n" \
    "Connection: close\r\n" \
    "\r\n"

#define REF_PKT_EDGE \
    "POST /p/SID/7 HTTP/1.1\r\n" \
    "Host: h.example\r\n" \
    "User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36 Edg/159.0.0.0\r\n" \
    "Content-Length: 5\r\n" \
    "Accept: */*\r\n" \
    "Accept-Language: en-US,en;q=0.9\r\n" \
    "Cache-Control: no-cache\r\n" \
    "DNT: 1\r\n" \
    "Pragma: no-cache\r\n" \
    "Priority: u=1, i\r\n" \
    "Referer: http://h.example/p/?x_padding=XXX\r\n" \
    "Sec-CH-UA: \"Microsoft Edge\";v=\"159\", \"Not/A)Brand\";v=\"8\", \"Chromium\";v=\"159\"\r\n" \
    "Sec-CH-UA-Mobile: ?0\r\n" \
    "Sec-CH-UA-Platform: \"Windows\"\r\n" \
    "Sec-Fetch-Dest: empty\r\n" \
    "Sec-Fetch-Mode: cors\r\n" \
    "Sec-Fetch-Site: same-origin\r\n" \
    "\r\n" \
    "hello"

#define REF_GET_CUSTOM \
    "GET /p/SID HTTP/1.1\r\n" \
    "Host: h.example\r\n" \
    "User-Agent: custom/1\r\n" \
    "Referer: http://h.example/p/?x_padding=XXX\r\n" \
    "Accept-Encoding: gzip\r\n" \
    "Connection: close\r\n" \
    "\r\n"

#define REF_ONE_CUSTOM \
    "POST /p/SID HTTP/1.1\r\n" \
    "Host: h.example\r\n" \
    "User-Agent: custom/1\r\n" \
    "Transfer-Encoding: chunked\r\n" \
    "Content-Type: application/grpc\r\n" \
    "Referer: http://h.example/p/?x_padding=XXX\r\n" \
    "Accept-Encoding: gzip\r\n" \
    "Connection: close\r\n" \
    "\r\n"

#define REF_PKT_CUSTOM \
    "POST /p/SID/7 HTTP/1.1\r\n" \
    "Host: h.example\r\n" \
    "User-Agent: custom/1\r\n" \
    "Content-Length: 5\r\n" \
    "Referer: http://h.example/p/?x_padding=XXX\r\n" \
    "\r\n" \
    "hello"

#define REF_PKT_COOKIE \
    "POST /p/7 HTTP/1.1\r\n" \
    "Host: h.example\r\n" \
    "User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36\r\n" \
    "Content-Length: 0\r\n" \
    "Accept: */*\r\n" \
    "Accept-Language: en-US,en;q=0.9\r\n" \
    "Cache-Control: no-cache\r\n" \
    "Cookie: x_data_0=aGVsbG8gd29ybGQ; x_session=SID\r\n" \
    "DNT: 1\r\n" \
    "Pragma: no-cache\r\n" \
    "Priority: u=1, i\r\n" \
    "Referer: http://h.example/p/?x_padding=XXX\r\n" \
    "Sec-CH-UA: \"Google Chrome\";v=\"159\", \"Not/A)Brand\";v=\"8\", \"Chromium\";v=\"159\"\r\n" \
    "Sec-CH-UA-Mobile: ?0\r\n" \
    "Sec-CH-UA-Platform: \"Windows\"\r\n" \
    "Sec-Fetch-Dest: empty\r\n" \
    "Sec-Fetch-Mode: cors\r\n" \
    "Sec-Fetch-Site: same-origin\r\n" \
    "\r\n"

#define REF_PKT_HEADER \
    "POST /p/SID/7 HTTP/1.1\r\n" \
    "Host: h.example\r\n" \
    "User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36\r\n" \
    "Content-Length: 0\r\n" \
    "Accept: */*\r\n" \
    "Accept-Language: en-US,en;q=0.9\r\n" \
    "Cache-Control: no-cache\r\n" \
    "DNT: 1\r\n" \
    "Pragma: no-cache\r\n" \
    "Priority: u=1, i\r\n" \
    "Referer: http://h.example/p/?x_padding=XXX\r\n" \
    "Sec-CH-UA: \"Google Chrome\";v=\"159\", \"Not/A)Brand\";v=\"8\", \"Chromium\";v=\"159\"\r\n" \
    "Sec-CH-UA-Mobile: ?0\r\n" \
    "Sec-CH-UA-Platform: \"Windows\"\r\n" \
    "Sec-Fetch-Dest: empty\r\n" \
    "Sec-Fetch-Mode: cors\r\n" \
    "Sec-Fetch-Site: same-origin\r\n" \
    "X-Data-0: aGVsbG8gd29ybGQ\r\n" \
    "\r\n"

#define REF_PKT_HEADER_GET \
    "GET /p/SID/7 HTTP/1.1\r\n" \
    "Host: h.example\r\n" \
    "User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36\r\n" \
    "Accept: */*\r\n" \
    "Accept-Language: en-US,en;q=0.9\r\n" \
    "Cache-Control: no-cache\r\n" \
    "DNT: 1\r\n" \
    "Pragma: no-cache\r\n" \
    "Priority: u=1, i\r\n" \
    "Referer: http://h.example/p/?x_padding=XXX\r\n" \
    "Sec-CH-UA: \"Google Chrome\";v=\"159\", \"Not/A)Brand\";v=\"8\", \"Chromium\";v=\"159\"\r\n" \
    "Sec-CH-UA-Mobile: ?0\r\n" \
    "Sec-CH-UA-Platform: \"Windows\"\r\n" \
    "Sec-Fetch-Dest: empty\r\n" \
    "Sec-Fetch-Mode: cors\r\n" \
    "Sec-Fetch-Site: same-origin\r\n" \
    "X-Data-0: aGVsbG8gd29ybGQ\r\n" \
    "\r\n"

#define REF_ONE_PUT \
    "PUT /p/SID HTTP/1.1\r\n" \
    "Host: h.example\r\n" \
    "User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36\r\n" \
    "Transfer-Encoding: chunked\r\n" \
    "Accept: */*\r\n" \
    "Accept-Language: en-US,en;q=0.9\r\n" \
    "Cache-Control: no-cache\r\n" \
    "DNT: 1\r\n" \
    "Pragma: no-cache\r\n" \
    "Priority: u=1, i\r\n" \
    "Referer: http://h.example/p/?x_padding=XXX\r\n" \
    "Sec-CH-UA: \"Google Chrome\";v=\"159\", \"Not/A)Brand\";v=\"8\", \"Chromium\";v=\"159\"\r\n" \
    "Sec-CH-UA-Mobile: ?0\r\n" \
    "Sec-CH-UA-Platform: \"Windows\"\r\n" \
    "Sec-Fetch-Dest: empty\r\n" \
    "Sec-Fetch-Mode: cors\r\n" \
    "Sec-Fetch-Site: same-origin\r\n" \
    "Accept-Encoding: gzip\r\n" \
    "Connection: close\r\n" \
    "\r\n"

#endif
