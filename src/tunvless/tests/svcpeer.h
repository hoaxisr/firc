#ifndef STEER_TESTS_SVCPEER_H
#define STEER_TESTS_SVCPEER_H
#include <pthread.h>
#include <stddef.h>

#define SVP_HOST "svc.example"
#define SVP_TLS_HYBRID 2

struct svp {
    int fd, peer, tls, accepted;
    const char *answer;
    char req[512];
    char alpn[16];
    pthread_t th;
};

int svp_init(void);
const char *svp_roots(void);
void svp_done(void);
int svp_start(struct svp *s, int tls, const char *answer);
void svp_join(struct svp *s);
int svp_relay(int a, int b, int ms);
#endif
