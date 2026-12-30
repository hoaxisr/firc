#ifndef STEER_H1MUX_H
#define STEER_H1MUX_H
#include <stddef.h>
#include <stdint.h>

#include "h2mux.h"

#define H1_HEAD_MAX 65536
#define H1_WINDOW   (1 << 30)
#define H1_CHUNK    16376

int  h1m_start(struct h2m *m, const struct h2m_cb *cb, const struct h2m_conf *c);
int  h1m_open(struct h2m *m, const struct h2w_list *l, const struct h2_req *r);
int  h1m_send_begin(struct h2m *m, size_t n, int end);
int  h1m_send_put(struct h2m *m, const unsigned char *d, size_t k);
int  h1m_reset(struct h2m *m);
int  h1m_feed(struct h2m *m, const unsigned char *d, size_t n);

#endif
