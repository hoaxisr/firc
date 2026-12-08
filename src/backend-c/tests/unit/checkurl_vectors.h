#ifndef FIRC_TESTS_CHECKURL_VECTORS_H
#define FIRC_TESTS_CHECKURL_VECTORS_H

#define CUV_X8 "xxxxxxxx"
#define CUV_X64 CUV_X8 CUV_X8 CUV_X8 CUV_X8 CUV_X8 CUV_X8 CUV_X8 CUV_X8
#define CUV_X247 CUV_X64 CUV_X64 CUV_X64 CUV_X8 CUV_X8 CUV_X8 CUV_X8 CUV_X8 CUV_X8 "xxxxxxx"

static const struct {
    const char *url;
    int ok;
} CHECK_URL_VECTORS[] = {
    {"http://cp.cloudflare.com/generate_204", 1},
    {"https://www.google.com/generate_204", 1},
    {"HTTP://A/", 1},
    {"HtTpS://a.b/", 1},
    {"http://a", 1},
    {"http://a?q=1", 1},
    {"http://a:8080/x?y=1", 1},
    {"https://a.b:8443/x?y", 1},
    {"http://a:1/", 1},
    {"http://a:65535/", 1},
    {"http://1.2.3.4/204", 1},
    {"http://a/#frag", 1},
    {"http://a_b-c.example/", 1},
    {"http://a/" CUV_X247, 1},
    {"http://a/" CUV_X247 "x", 0},
    {"http://a:0/", 0},
    {"http://a:65536/", 0},
    {"http://a:/", 0},
    {"http://a:123456/", 0},
    {"http://a:8x/", 0},
    {"http://a:-1/", 0},
    {"ftp://a/", 0},
    {"mailto:a@b", 0},
    {"http:/x", 0},
    {"http://", 0},
    {"http:///x", 0},
    {"http://?q", 0},
    {"http://#f", 0},
    {"http://:80/", 0},
    {"http://u@a/", 0},
    {"http://u:p@a:80/", 0},
    {"http://a/x@y", 1},
    {"http://[::1]/", 0},
    {"https://[2606:4700::1111]/generate_204", 0},
    {"http://a b/", 0},
    {"http://a/b c", 0},
    {"http://a/\t", 0},
    {"http://a/\x7f", 0},
    {"http://a/\xc3\xa9", 0},
    {"http://a%41/", 0},
    {"http://a!/", 0},
    {"", 0},
};

#endif
