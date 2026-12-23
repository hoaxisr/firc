#include "dsyqhdr.h"

#include <string.h>

static uint32_t rd32(const uint8_t *p) {
    return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | (uint32_t)p[3];
}

int dsyq_varint(const uint8_t *d, size_t n, size_t *pos, uint64_t *v) {
    if (*pos >= n) return -1;
    size_t len = (size_t)1 << (d[*pos] >> 6);
    if (n - *pos < len) return -1;
    uint64_t x = d[*pos] & 0x3f;
    for (size_t i = 1; i < len; i++) x = x << 8 | d[*pos + i];
    *pos += len;
    *v = x;
    return 0;
}

int dsyq_initial_type(uint32_t version) { return version == DSYQ_V2 ? 1 : 0; }

int dsyq_hdr(const uint8_t *d, size_t n, struct dsy_qinit *out) {
    memset(out, 0, sizeof *out);
    if (n < 7 || !(d[0] & 0x80)) return -1;
    uint32_t version = rd32(d + 1);
    if (version != DSYQ_V1 && version != DSYQ_V2 && version != DSYQ_D29) return -1;
    if (((d[0] >> 4) & 3) != dsyq_initial_type(version)) return -1;
    size_t p = 5;
    size_t dl = d[p++];
    if (dl > 20 || n - p < dl + 1) return -1;
    memcpy(out->dcid, d + p, dl);
    p += dl;
    size_t sl = d[p++];
    if (sl > 20 || n - p < sl) return -1;
    memcpy(out->scid, d + p, sl);
    p += sl;
    uint64_t tok, len;
    if (dsyq_varint(d, n, &p, &tok) != 0 || tok > n - p) return -1;
    const uint8_t *token = d + p;
    p += (size_t)tok;
    if (dsyq_varint(d, n, &p, &len) != 0 || len > n - p || len < 20) return -1;
    out->version = version;
    out->dcid_len = (uint8_t)dl;
    out->scid_len = (uint8_t)sl;
    out->pn_off = p;
    out->token = tok ? token : NULL;
    out->token_len = (size_t)tok;
    out->pkt_len = p + (size_t)len;
    return 0;
}

int dsyq_is_initial(const uint8_t *d, size_t n) {
    struct dsy_qinit q;
    return dsyq_hdr(d, n, &q) == 0;
}

int dsyq_is_for(const struct dsy_qinit *client, const uint8_t *d, size_t n) {
    return n >= 6 && d[5] == client->scid_len && n - 6 >= d[5] && memcmp(d + 6, client->scid, d[5]) == 0;
}
