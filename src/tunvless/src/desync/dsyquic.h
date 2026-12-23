#ifndef STEER_DSYQUIC_H
#define STEER_DSYQUIC_H
#include <stddef.h>
#include <stdint.h>

#define DSYQ_V1 0x00000001u
#define DSYQ_V2 0x6b3343cfu
#define DSYQ_D29 0xff00001du

struct dsy_qinit {
    uint32_t version;
    uint8_t dcid[20], scid[20];
    uint8_t dcid_len, scid_len;
    size_t pkt_len;
    size_t pn_off;
    uint8_t key[16], iv[12], hp[16];
    const uint8_t *token;
    size_t token_len;
};

struct dsy_qcrypto {
    uint8_t buf[4096];
    uint8_t got[512];
    size_t have;
    uint32_t ch_len;
};

int dsyq_parse(const uint8_t *d, size_t n, struct dsy_qinit *out);
int dsyq_open(const struct dsy_qinit *q, const uint8_t *d, size_t n, uint8_t *plain, size_t cap, size_t *plain_len, uint64_t *pn);
int dsyq_seal(const struct dsy_qinit *q, uint64_t pn, const uint8_t *plain, size_t plain_len, size_t pad_to, uint8_t *out, size_t cap, size_t *out_len);
int dsyq_crypto_add(struct dsy_qcrypto *c, const uint8_t *plain, size_t n);
int dsyq_client_keys(struct dsy_qinit *q, uint32_t version, const uint8_t *dcid, uint8_t dcid_len, const uint8_t *scid, uint8_t scid_len);
int dsyq_heard(const struct dsy_qinit *client, const uint8_t *d, size_t n);
int dsyq_server_answer(const struct dsy_qinit *probe, const uint8_t *d, size_t n);

#endif
