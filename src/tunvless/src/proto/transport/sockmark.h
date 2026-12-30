#ifndef STEER_SOCKMARK_H
#define STEER_SOCKMARK_H
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <stdint.h>
#include <sys/socket.h>

/* SO_MARK on sockets to the node, set before connect (--mark): policy routing can then keep them
 * out of the tunnel. 0: no mark. A socket the mark cannot be set on is not used. */
void transport_set_sock_mark(uint32_t mark);

/* SO_BINDTODEVICE on sockets to the node (--bind-dev); NULL or "": none. */
void transport_set_bind_dev(const char *ifname);

/* Marks and binds a socket to the node before its connect. 0, or -1 when the mark or the bind
 * is refused: the socket must not be used. */
int tr_sock_prepare(int fd);

static inline void sock_silence(int fd, int s) {
    unsigned ms = (unsigned)s * 1000u;
    if (s <= 0 || fd < 0 || setsockopt(fd, IPPROTO_TCP, TCP_USER_TIMEOUT, &ms, sizeof ms) != 0) return;
    int one = 1, intvl = s / 4 ? s / 4 : 1;
    setsockopt(fd, SOL_SOCKET, SO_KEEPALIVE, &one, sizeof one);
    setsockopt(fd, IPPROTO_TCP, TCP_KEEPIDLE, &s, sizeof s);
    setsockopt(fd, IPPROTO_TCP, TCP_KEEPINTVL, &intvl, sizeof intvl);
}

#endif
