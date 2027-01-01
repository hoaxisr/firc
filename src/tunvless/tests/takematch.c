/* Spare sessions: a connection set up ahead of time is moved into the client's session, and the
 * pointers the transport keeps to itself must follow it.
 *
 * Needs the crypto library: the VLESS dialer pulls in the transport, TLS 1.3 and Reality. */
#define _GNU_SOURCE
#include <stddef.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#include "stack.h"
#include "vldial.h"
#include "xconn.h"

static int fails;

static void check(const char *what, long want, long got) {
    printf("%-66s %s\n", what, want == got ? "ok" : "FAIL");
    if (want != got) {
        printf("     want: %ld\n     got:  %ld\n", want, got);
        fails++;
    }
}

struct conn_job { struct vless_node *n; struct vl_sess *s; int rc; };

static void *conn_run(void *a) {
    struct conn_job *j = a;
    j->rc = vless_dialer.connect(j->n, j->s, 1);
    return NULL;
}

/* catches: a connector's failure reason read back on the loop's thread, where it is not set */
static void t_why_from_connector(void) {
    printf("\n== a connector's failure text reaches the loop ==\n");
    static struct vless_node n;
    static struct vl_sess s;
    memset(&n, 0, sizeof n);
    memset(&s, 0, sizeof s);
    snprintf(n.host, sizeof n.host, "%s", "node.invalid");
    n.port = 443;
    snprintf(n.type, sizeof n.type, "%s", "tcp");
    snprintf(n.security, sizeof n.security, "%s", "none");
    n.fm = "{\"tcp\":[";
    struct conn_job j = { &n, &s, 0 };
    pthread_t th;
    if (pthread_create(&th, NULL, conn_run, &j)) { check("connector thread", 0, -1); return; }
    pthread_join(th, NULL);
    check("the connector failed on the mask", TR_EMASK, j.rc);
    check("the loop thread holds no mask reason of its own", 0,
          strstr(vless_dialer.strerror(j.rc), "does not parse") != NULL);
    const char *w = vless_dialer.why(&s, j.rc);
    check("the loop's text is the connector's reason", 1,
          w && !strcmp(w, "finalmask: the node's mask does not parse"));
    check("another code gets its own text", 1, !strcmp(vless_dialer.why(&s, TR_ECLOSED), "server closed the connection"));
}

static void t_rest_after_the_switch(void) {
    printf("\n== the bytes after the last record go raw behind the direct frame ==\n");
    static struct vless_node n;
    static struct vl_sess s;
    static const unsigned char uuid[16] = {1, 2, 3};
    int sv[2];
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv)) { check("rest: a socket pair", 0, -1); return; }
    memset(&n, 0, sizeof n);
    memset(&s, 0, sizeof s);
    snprintf(n.flow, sizeof n.flow, "%s", "xtls-rprx-vision");
    s.header_sent = 1;
    vision_init(&s.vis, uuid);
    s.vis.need_uuid = 0;
    s.vis.filter_left = 0;
    s.vis.is_tls = s.vis.tls12_or_above = s.vis.enable_xtls = 1;
    s.t.fr = &tr_tcp;
    s.t.link.fd = s.t.link.tls.fd = sv[0];
    s.t.link.tls.ready = 1;
    s.t.link.tls.wr.aead = TLS13_AEAD_AES128;
    s.t.link.tls.wr.key_n = 16;
    check("rest: keys", 0, tls13_keys_setup(&s.t.link.tls.wr));
    unsigned char d[95], in[4096];
    memset(d, 0x5a, sizeof d);
    memcpy(d, "\x17\x03\x03\x00\x32", 5);
    memcpy(d + 55, "\x17\x03\x03\x01\x00", 5);
    for (size_t i = 60; i < sizeof d; i++) d[i] = (unsigned char)i;
    struct flow_key k;
    memset(&k, 0, sizeof k);
    check("rest: the write is taken", SEND_OK, vless_dialer.send(&n, &s, &k, 0, d, sizeof d));
    check("rest: the link is direct", 1, s.t.link.tx_direct && !s.vis.tx_switch);
    shutdown(sv[0], SHUT_WR);
    size_t got = 0;
    for (ssize_t r; got < sizeof in && (r = read(sv[1], in + got, sizeof in - got)) > 0;) got += (size_t)r;
    size_t rec = got > 5 ? 5 + ((size_t)in[3] << 8 | in[4]) : 0;
    check("rest: one record, then 40 raw bytes", (long)rec + 40, (long)got);
    check("rest: the raw bytes are the rest", 1, rec && got == rec + 40 && !memcmp(in + rec, d + 55, 40));
    tls13_keys_free(&s.t.link.tls.wr);
    close(sv[0]);
    close(sv[1]);
}

int main(void) {
    t_why_from_connector();
    t_rest_after_the_switch();
    static const struct { const struct transport_ops *ops; const char *what; } take[] = {
        { &tr_xhttp, "xhttp" }, { &tr_grpc, "grpc" },
    };
    for (size_t k = 0; k < 2; k++) {
        static struct vl_sess spare, out;
        char what[96];
        unsigned char *b = (unsigned char *)&spare, *o = (unsigned char *)&out;
        for (size_t i = 0; i < sizeof(spare); i++) b[i] = (unsigned char)(i * 31 + 7);
        for (size_t i = 0; i < sizeof(out); i++) o[i] = (unsigned char)(i * 17 + 3);
        spare.t.fr = take[k].ops;
        vless_dialer.take(&out, &spare);
        size_t used = offsetof(struct transport, xh) + sizeof(struct xh_state);
        int tail = 1, head = 1;
        const unsigned char *ot = (const unsigned char *)&out.t;
        for (size_t i = used; i < sizeof(out.t); i++)
            if (ot[i] != (unsigned char)((offsetof(struct vl_sess, t) + i) * 17 + 3)) tail = 0;
        for (size_t i = 0; i < offsetof(struct vl_sess, t); i++)
            if (o[i] != (unsigned char)(i * 17 + 3)) head = 0;
        snprintf(what, sizeof what, "%s: the flow state moved, byte for byte", take[k].what);
        check(what, 1, memcmp(&out.t, &spare.t, used) == 0);
        snprintf(what, sizeof what, "%s: the bytes past it untouched", take[k].what);
        check(what, 1, tail);
        snprintf(what, sizeof what, "%s: UUID, Vision and the other flow fields kept", take[k].what);
        check(what, 1, head);
    }

    {
        static struct vl_sess sess;
        memset(&sess, 0, sizeof(sess));
        sess.t.fr = &tr_xhttp;
        sess.t.xh.mode = XH_PACKET_UP;
        vless_dialer.clear(&sess);
        /* catches: a cleared xhttp session's state overwritten by the main link's descriptor */
        check("xhttp: clearing the session leaves its mode", XH_PACKET_UP, sess.t.xh.mode);
    }

    printf(fails ? "\nFAILED: %d\n" : "\nall checks passed\n", fails);
    return fails ? 1 : 0;
}
