/* Synchronous TCP byte stream opened through a candidate node for probes and bandwidth checks. */
#ifndef TUNVLESS_PSTREAM_H
#define TUNVLESS_PSTREAM_H
#include <stddef.h>
#include <stdint.h>

#define PSTREAM_ETIMEOUT (-90)
#define PSTREAM_ECANCEL  (-91)

struct vless_node;
struct pstream;

typedef int (*pstream_stop_fn)(void *ud);

struct pstream_ops {
    int  (*write)(struct pstream *s, const unsigned char *buf, size_t n, uint64_t dl_ms,
                  pstream_stop_fn stop, void *ud);
    int  (*read)(struct pstream *s, unsigned char *buf, size_t cap, size_t *got, uint64_t dl_ms,
                 pstream_stop_fn stop, void *ud);
    void (*close)(struct pstream *s);
};

struct pstream {
    const struct pstream_ops *ops;
};

int pstream_open(const struct vless_node *node, const char *host, uint16_t port,
                 uint64_t dl_ms, pstream_stop_fn stop, void *ud,
                 struct pstream **out, int *handshake_ms, char *why, size_t why_n);

static inline int pstream_write(struct pstream *s, const unsigned char *buf, size_t n,
                                uint64_t dl_ms, pstream_stop_fn stop, void *ud) {
    return s->ops->write(s, buf, n, dl_ms, stop, ud);
}
/* 0 with *got == 0 means clean EOF; negative return is an error, timeout or cancellation. */
static inline int pstream_read(struct pstream *s, unsigned char *buf, size_t cap, size_t *got,
                               uint64_t dl_ms, pstream_stop_fn stop, void *ud) {
    return s->ops->read(s, buf, cap, got, dl_ms, stop, ud);
}
static inline void pstream_close(struct pstream *s) {
    if (s) s->ops->close(s);
}

int vless_pstream_open(const struct vless_node *node, const char *host, uint16_t port,
                       uint64_t dl_ms, pstream_stop_fn stop, void *ud,
                       struct pstream **out, int *handshake_ms, char *why, size_t why_n);
int hy2_pstream_open(const struct vless_node *node, const char *host, uint16_t port,
                     uint64_t dl_ms, pstream_stop_fn stop, void *ud,
                     struct pstream **out, int *handshake_ms, char *why, size_t why_n);
int tt_pstream_open(const struct vless_node *node, const char *host, uint16_t port,
                    uint64_t dl_ms, pstream_stop_fn stop, void *ud,
                    struct pstream **out, int *handshake_ms, char *why, size_t why_n);

#endif
