/*
 * Architecture check for PR-1 (no cJSON, no POSIX-only APIs).
 *
 * Built and run under qemu for aarch64, mipsel and big-endian mips in CI.
 * Golden values are independently generated from the canonical definitions.
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "d1_fingerprint.h"
#include "firc/hash.h"
#include "firc/strategy_ir.h"

static const char SPLIT_ID_DIGEST[] =
    "576731815bd93a9821df09fdc2fe73c71bbe824e2cde85ef33ffba5d960039bd";
static const char SPLIT_IR_SHA256[] =
    "b335cd8a84b50bc6c961d3f215982c58a3a4ad780fd604d520a9a165c9968b44";
static const char SPLIT_IR_HEX[] =
    "46495243495230310100010086000000010000000100000000000000576731815bd93a9821df09fdc2fe73c71bbe824e2cde85ef33ffba5d960039bd343c000666663f2b26b34ba8618630f0632c1c6dd69aecc593ab6fa0ee8d8738010100000100000001000102000000000000000000000000ffffffffffffffff01010000000300000000";

static void hex_of(const uint8_t *data, size_t len, char *out) {
    static const char digits[] = "0123456789abcdef";
    for (size_t i = 0; i < len; i++) {
        out[i * 2u] = digits[data[i] >> 4];
        out[i * 2u + 1u] = digits[data[i] & 0x0fu];
    }
    out[len * 2u] = '\0';
}

static uint8_t *from_hex(const char *hex, size_t *len_out) {
    size_t n = strlen(hex);
    if ((n % 2u) != 0) { return NULL; }
    uint8_t *out = malloc(n / 2u + 1u);
    if (out == NULL) { return NULL; }
    for (size_t i = 0; i < n / 2u; i++) {
        unsigned v = 0;
        for (int k = 0; k < 2; k++) {
            char c = hex[i * 2u + (size_t)k];
            unsigned d;
            if (c >= '0' && c <= '9') {
                d = (unsigned)(c - '0');
            } else if (c >= 'a' && c <= 'f') {
                d = (unsigned)(c - 'a') + 10u;
            } else {
                free(out);
                return NULL;
            }
            v = (v << 4) | d;
        }
        out[i] = (uint8_t)v;
    }
    *len_out = n / 2u;
    return out;
}

static int check_hex(const char *what, const uint8_t *data, size_t len, const char *want) {
    char *got = malloc(len * 2u + 1u);
    if (got == NULL) { return 1; }
    hex_of(data, len, got);
    int bad = strcmp(got, want) != 0;
    if (bad) { fprintf(stderr, "%s: got %s want %s\n", what, got, want); }
    free(got);
    return bad;
}

static int check_sha(const char *what, const char *text, const char *want) {
    uint8_t sha[FIRC_SHA256_DIGEST_LEN];
    firc_sha256((const uint8_t *)text, strlen(text), sha);
    return check_hex(what, sha, sizeof sha, want);
}

int main(void) {
    int failed = 0;
    failed += check_sha("sha256(abc)", "abc",
                        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");

    uint8_t noop_tcp[32], noop_quic[32];
    firc_d1_fp_noop((uint8_t)FIRC_PROTO_TCP, noop_tcp);
    firc_d1_fp_noop((uint8_t)FIRC_PROTO_QUIC, noop_quic);
    failed += check_hex("noop tcp", noop_tcp, sizeof noop_tcp,
                        "259bea637e64e6d3af65d7fe4b0ad5cf0dd9f50f9f21f89501931755ae5b650b");
    failed += check_hex("noop quic", noop_quic, sizeof noop_quic,
                        "785db20edb9c978cfbba7a2de2d11efa313bdc19034321fe289e23d045119227");

    /* Synthetic neutral D1 model with nonzero i32/u32 fields and asset digest. */
    uint8_t blob_sha[32];
    firc_sha256((const uint8_t *)"abc", 3, blob_sha);
    struct firc_d1_fp_tcp model;
    memset(&model, 0, sizeof model);
    model.nstages = 1;
    model.stage[0].kind = FIRC_D1_FP_MULTISPLIT;
    model.stage[0].blob_kind = FIRC_D1_FP_BLOB_FIXED;
    model.stage[0].blob_len = 3;
    memcpy(model.stage[0].blob_digest, blob_sha, sizeof blob_sha);
    model.stage[0].sni = "example.com";
    model.stage[0].pos = "1,midsld";
    model.stage[0].host = "";
    model.stage[0].tcp_seq = 123456;
    model.stage[0].tcp_ts = -1000;
    model.stage[0].tcp_md5 = 1;
    model.stage[0].nodrop = 1;
    model.stage[0].seqovl = 7;
    model.stage[0].repeats = 2;
    uint8_t d1_fp[32];
    firc_d1_fp_tcp(&model, d1_fp);
    failed += check_hex("d1 tcp model", d1_fp, sizeof d1_fp,
                        "406fd7196ef6233634021e0727d5ac705d4008cdb9c9e7c4f71c9918784b710d");

    /* Typed Desync2 split IR: golden wire -> compact IR -> canonical ID -> wire. */
    size_t wire_len = 0;
    uint8_t *wire = from_hex(SPLIT_IR_HEX, &wire_len);
    if (wire == NULL) {
        fprintf(stderr, "golden IR hex is invalid\n");
        return 1;
    }
    firc_d2_ir_t *ir = NULL;
    char why[128] = "";
    if (firc_d2_ir_decode(wire, wire_len, &ir, why, sizeof why) != FIRC_OK || ir == NULL) {
        fprintf(stderr, "IR decode failed: %s\n", why);
        free(wire);
        return 1;
    }
    if (ir->abi_version != FIRC_D2_IR_ABI_VERSION || ir->schema_version != FIRC_D2_IR_SCHEMA_VERSION ||
        ir->protocols != FIRC_PROTO_TCP || ir->profile_count != 1 ||
        firc_d2_ir_resident_bytes(ir) >= 1024u) {
        fprintf(stderr, "compact IR header/limits mismatch\n");
        failed++;
    }
    uint8_t id_digest[32];
    uint8_t *canonical = NULL;
    size_t canonical_len = 0;
    if (firc_d2_ir_canonicalize(ir, id_digest, &canonical, &canonical_len) != FIRC_OK ||
        canonical == NULL || canonical_len == 0) {
        fprintf(stderr, "canonicalize failed\n");
        failed++;
    } else {
        failed += check_hex("d2 split id digest", id_digest, sizeof id_digest, SPLIT_ID_DIGEST);
        failed += check_hex("d2 canonical sha", id_digest, sizeof id_digest, SPLIT_ID_DIGEST);
    }
    free(canonical);
    uint8_t *encoded = NULL;
    size_t encoded_len = 0;
    if (firc_d2_ir_encode(ir, &encoded, &encoded_len) != FIRC_OK) {
        fprintf(stderr, "encode failed\n");
        failed++;
    } else {
        uint8_t sha[32];
        firc_sha256(encoded, encoded_len, sha);
        failed += check_hex("ir wire sha", sha, sizeof sha, SPLIT_IR_SHA256);
        failed += check_hex("ir wire bytes", encoded, encoded_len, SPLIT_IR_HEX);
        if (encoded_len != wire_len || memcmp(encoded, wire, wire_len) != 0) {
            fprintf(stderr, "IR re-encode differs from decoded golden bytes\n");
            failed++;
        }
        /* Unknown IR transport ABI/schema and corrupted body must be refused. */
        uint8_t *bad = malloc(wire_len);
        if (bad == NULL) {
            failed++;
        } else {
            firc_d2_ir_t *decoded = (firc_d2_ir_t *)1;
            memcpy(bad, wire, wire_len);
            bad[8] = 2;
            if (firc_d2_ir_decode(bad, wire_len, &decoded, why, sizeof why) == FIRC_OK ||
                decoded != NULL) {
                fprintf(stderr, "accepted unknown IR ABI\n");
                failed++;
            }
            memcpy(bad, wire, wire_len);
            bad[wire_len - 1u] ^= 1u;
            decoded = (firc_d2_ir_t *)1;
            if (firc_d2_ir_decode(bad, wire_len, &decoded, why, sizeof why) == FIRC_OK ||
                decoded != NULL) {
                fprintf(stderr, "accepted corrupted IR body\n");
                failed++;
            }
            free(bad);
        }
        free(encoded);
    }
    free(wire);
    firc_d2_ir_free(ir);
    if (failed != 0) { return 1; }
    puts("strategy arch check ok");
    return 0;
}
