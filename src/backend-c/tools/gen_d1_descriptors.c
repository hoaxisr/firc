/*
 * Build-time generator for the compact built-in Desync1 descriptor table.
 *
 * It calls the real dsy_golden()/dsy_qgolden() tables and hashes a neutral
 * semantic model (protocol + behavior, excluding slot/name/family).  The
 * generated table contains only protocol, slot and 32-byte digest: no Desync1
 * profile strings or blob bytes are copied into fircd.
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "d1_fingerprint.h"
#include "dsyblob.h"
#include "dsygolden.h"
#include "dsyqgold.h"
#include "firc/hash.h"
#include "firc/strategy.h"

static int map_tcp_kind(uint8_t kind) {
    switch (kind) {
    case DSY_FAKE: return FIRC_D1_FP_FAKE;
    case DSY_MULTISPLIT: return FIRC_D1_FP_MULTISPLIT;
    case DSY_MULTIDISORDER: return FIRC_D1_FP_MULTIDISORDER;
    case DSY_HOSTFAKESPLIT: return FIRC_D1_FP_HOSTFAKESPLIT;
    default: return -1;
    }
}

static int map_qfake(uint8_t fake) {
    switch (fake) {
    case QF_NONE: return FIRC_D1_FP_QF_NONE;
    case QF_GEN: return FIRC_D1_FP_QF_GEN;
    case QF_SNI: return FIRC_D1_FP_QF_SNI;
    default: return -1;
    }
}

static int map_stage(const struct dsy_stage *s, struct firc_d1_fp_tcp_stage *out) {
    memset(out, 0, sizeof *out);
    int kind = map_tcp_kind((uint8_t)s->kind);
    if (kind < 0) { return -1; }
    out->kind = (uint8_t)kind;
    if (s->blob[0] != '\0') {
        if (strcmp(s->blob, "fake_default_tls") == 0) {
            out->blob_kind = FIRC_D1_FP_BLOB_FIXED;
            out->blob_len = (uint32_t)dsy_fake_default_tls_len;
            firc_sha256(dsy_fake_default_tls, dsy_fake_default_tls_len, out->blob_digest);
        } else if (strcmp(s->blob, "reasm_data") == 0) {
            out->blob_kind = FIRC_D1_FP_BLOB_REASM_DATA;
        } else {
            fprintf(stderr, "unknown Desync1 blob \"%s\"\n", s->blob);
            return -1;
        }
    }
    out->sni = s->sni;
    out->pos = s->pos;
    out->host = s->host;
    out->tcp_seq = s->tcp_seq;
    out->tcp_ts = s->tcp_ts;
    out->tcp_md5 = s->tcp_md5;
    out->nodrop = s->nodrop;
    out->seqovl = s->seqovl;
    out->repeats = s->repeats != 0 ? s->repeats : 1;
    return 0;
}

static void print_digest(const uint8_t digest[32]) {
    for (int i = 0; i < 32; i++) {
        printf("%s0x%02x", i == 0 ? "" : ",", (unsigned)digest[i]);
    }
}

static void print_manifest_digest(const uint8_t digest[32]) {
    for (int i = 0; i < 32; i++) { printf("%02x", (unsigned)digest[i]); }
}

int main(int argc, char **argv) {
    int manifest = argc == 2 && strcmp(argv[1], "--manifest") == 0;
    if (argc > 2 || (argc == 2 && !manifest)) {
        fprintf(stderr, "usage: %s [--manifest]\n", argv[0]);
        return 2;
    }
    uint8_t noop_tcp[32], noop_quic[32];
    firc_d1_fp_noop((uint8_t)FIRC_PROTO_TCP, noop_tcp);
    firc_d1_fp_noop((uint8_t)FIRC_PROTO_QUIC, noop_quic);
    uint8_t tcp_digest[45][32];
    for (int n = 1; n <= 45; n++) {
        struct dsy_profile p;
        if (dsy_golden(n, &p) != 0) {
            fprintf(stderr, "dsy_golden(%d) failed\n", n);
            return 1;
        }
        struct firc_d1_fp_tcp model;
        memset(&model, 0, sizeof model);
        model.nstages = p.nstages;
        if (model.nstages < 1 || model.nstages > 2) {
            fprintf(stderr, "Desync1 profile %d has bad stage count %u\n", n,
                    (unsigned)model.nstages);
            return 1;
        }
        for (unsigned i = 0; i < model.nstages; i++) {
            if (map_stage(&p.stage[i], &model.stage[i]) != 0) {
                fprintf(stderr, "Desync1 profile %d stage %u cannot be fingerprinted\n", n, i);
                return 1;
            }
        }
        firc_d1_fp_tcp(&model, tcp_digest[n - 1]);
    }
    uint8_t quic_digest[DSY_QCAT_MAX][32];
    for (int n = 1; n <= DSY_QCAT_MAX; n++) {
        struct dsy_qprofile q;
        if (dsy_qgolden(n, &q) != 0) {
            fprintf(stderr, "dsy_qgolden(%d) failed\n", n);
            return 1;
        }
        struct firc_d1_fp_quic model;
        memset(&model, 0, sizeof model);
        int fake = map_qfake((uint8_t)q.fake);
        if (fake < 0) {
            fprintf(stderr, "Desync1 QUIC profile %d has unknown fake mode\n", n);
            return 1;
        }
        model.fake = (uint8_t)fake;
        model.fake_ttl = q.fake_ttl;
        model.repeats = q.repeats;
        model.out_range = q.out_range;
        model.resize = q.resize;
        model.split = q.split;
        model.order = q.order;
        firc_d1_fp_quic(&model, quic_digest[n - 1]);
    }

    if (manifest) {
        printf("tcp 0 "); print_manifest_digest(noop_tcp); printf("\n");
        for (int n = 0; n < 45; n++) {
            printf("tcp %d ", n + 1);
            print_manifest_digest(tcp_digest[n]);
            printf("\n");
        }
        printf("quic 0 "); print_manifest_digest(noop_quic); printf("\n");
        for (int n = 0; n < DSY_QCAT_MAX; n++) {
            printf("quic %d ", n + 1);
            print_manifest_digest(quic_digest[n]);
            printf("\n");
        }
        return 0;
    }
    printf("/* Generated by tools/gen_d1_descriptors.c; do not edit. */\n");
    printf("#include <stddef.h>\n");
    printf("#include \"firc/strategy.h\"\n\n");
    printf("const firc_d1_descriptor_t firc_d1_builtin_descriptors[] = {\n");
    printf("    {(uint8_t)FIRC_PROTO_TCP, 0, {");
    print_digest(noop_tcp);
    printf("}},\n");
    for (int n = 0; n < 45; n++) {
        printf("    {(uint8_t)FIRC_PROTO_TCP, %d, {", n + 1);
        print_digest(tcp_digest[n]);
        printf("}},\n");
    }
    printf("    {(uint8_t)FIRC_PROTO_QUIC, 0, {");
    print_digest(noop_quic);
    printf("}},\n");
    for (int n = 0; n < DSY_QCAT_MAX; n++) {
        printf("    {(uint8_t)FIRC_PROTO_QUIC, %d, {", n + 1);
        print_digest(quic_digest[n]);
        printf("}},\n");
    }
    printf("};\n");
    printf("const size_t firc_d1_builtin_descriptor_count =\n");
    printf("    sizeof(firc_d1_builtin_descriptors) / sizeof(firc_d1_builtin_descriptors[0]);\n");
    return 0;
}
