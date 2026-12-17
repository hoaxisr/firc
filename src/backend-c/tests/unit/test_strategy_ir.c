#include "greatest.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "firc/hash.h"
#include "firc/strategy.h"

#define GOLDEN_SPLIT_IR_SHA256 "b335cd8a84b50bc6c961d3f215982c58a3a4ad780fd604d520a9a165c9968b44"
#define GOLDEN_SPLIT_IR_HEX "46495243495230310100010086000000010000000100000000000000576731815bd93a9821df09fdc2fe73c71bbe824e2cde85ef33ffba5d960039bd343c000666663f2b26b34ba8618630f0632c1c6dd69aecc593ab6fa0ee8d8738010100000100000001000102000000000000000000000000ffffffffffffffff01010000000300000000"

static const char SPLIT_DOC[] =
    "{\"format\":\"firc.strategy/v1\",\"engine\":\"desync2\","
    "\"metadata\":{\"name\":\"Test\"},\"assets\":{},"
    "\"definition\":{\"schema\":\"desync2/v1\",\"profiles\":[{\"network\":\"tcp\","
    "\"stages\":[{\"kind\":\"split\",\"pos\":\"1,midsld\"}]}]}}";

static const char COMPLEX_DOC[] =
    "{\"format\":\"firc.strategy/v1\",\"engine\":\"desync2\","
    "\"metadata\":{\"name\":\"Complex\"},"
    "\"assets\":{\"fake\":\"hex:1603010001\",\"pat\":\"base64:AQID\"},"
    "\"definition\":{\"schema\":\"desync2/v1\",\"profiles\":[{\"network\":\"tcp\","
    "\"ports\":[\"443\",\"8000-8100\"],\"payload\":[\"tls_client_hello\",\"http_req\"],"
    "\"stages\":[{\"kind\":\"tlsrec\",\"pos\":\"1,midsld\"},"
    "{\"kind\":\"fake\",\"blob\":\"fake\",\"delay\":5,\"repeats\":2,\"tcp_ts\":-1000,"
    "\"tcp_seq\":1000000,\"tcp_md5\":true},"
    "{\"kind\":\"multidisorder\",\"pos\":\"sni+1,2,midsld\",\"blob\":\"fake\","
    "\"seqovl\":1,\"seqovl_pattern\":\"pat\",\"nodrop\":true}]}]}}";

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

static firc_d2_strategy_t *compile(const char *doc) {
    firc_d2_strategy_t *s = NULL;
    firc_strategy_error_t err;
    firc_err_t r = firc_d2_strategy_compile(doc, strlen(doc), &s, &err);
    if (r != FIRC_OK) {
        fprintf(stderr, "compile failed r=%d field=%s why=%s\n", (int)r, err.field, err.why);
        return NULL;
    }
    return s;
}

static firc_d2_ir_t *clone_ir(const firc_d2_ir_t *ir) {
    firc_d2_ir_t *copy = malloc(sizeof *copy);
    if (copy != NULL) { *copy = *ir; }
    return copy;
}

static bool ir_invalid_after(const firc_d2_ir_t *base, void (*mutate)(firc_d2_ir_t *)) {
    firc_d2_ir_t *ir = clone_ir(base);
    if (ir == NULL) { return false; }
    mutate(ir);
    char why[128] = "";
    firc_err_t r = firc_d2_ir_validate(ir, why, sizeof why);
    if (r == FIRC_OK) {
        fprintf(stderr, "mutation unexpectedly validated\n");
    }
    free(ir);
    return r != FIRC_OK;
}

static void m_abi(firc_d2_ir_t *ir) { ir->abi_version = 2; }
static void m_schema(firc_d2_ir_t *ir) { ir->schema_version = 2; }
static void m_proto_udp(firc_d2_ir_t *ir) { ir->protocols = FIRC_PROTO_UDP; }
static void m_proto_zero(firc_d2_ir_t *ir) { ir->protocols = 0; }
static void m_proto_mix(firc_d2_ir_t *ir) { ir->protocols = FIRC_PROTO_TCP | FIRC_PROTO_QUIC; }
static void m_profiles0(firc_d2_ir_t *ir) { ir->profile_count = 0; }
static void m_profiles33(firc_d2_ir_t *ir) { ir->profile_count = 33; }
static void m_assets65(firc_d2_ir_t *ir) { ir->asset_count = 65; }
static void m_asset_len_big(firc_d2_ir_t *ir) { ir->asset_data_len = FIRC_D2_MAX_TOTAL_ASSET_BYTES + 1u; }
static void m_digest_zero(firc_d2_ir_t *ir) { memset(ir->id_digest, 0, sizeof ir->id_digest); }
static void m_net_bad(firc_d2_ir_t *ir) { ir->profiles[0].network = 2; }
static void m_stages0(firc_d2_ir_t *ir) { ir->profiles[0].stage_count = 0; }
static void m_stages17(firc_d2_ir_t *ir) { ir->profiles[0].stage_count = 17; }
static void m_payload0(firc_d2_ir_t *ir) { ir->profiles[0].payload_mask = 0; }
static void m_payload_mix(firc_d2_ir_t *ir) {
    ir->profiles[0].payload_mask = FIRC_D2_PAYLOAD_ALL | FIRC_D2_PAYLOAD_HTTP_REQ;
}
static void m_payload_unknown(firc_d2_ir_t *ir) { ir->profiles[0].payload_mask = 0x10; }
static void m_ports65(firc_d2_ir_t *ir) { ir->profiles[0].port_range_count = 65; }
static void m_port_zero(firc_d2_ir_t *ir) {
    ir->profiles[0].port_range_count = 1;
    ir->profiles[0].ports[0].first = 0;
    ir->profiles[0].ports[0].last = 0;
}
static void m_port_reverse(firc_d2_ir_t *ir) {
    ir->profiles[0].port_range_count = 2;
    ir->profiles[0].ports[0].first = 1;
    ir->profiles[0].ports[0].last = 10;
    ir->profiles[0].ports[1].first = 5;
    ir->profiles[0].ports[1].last = 20;
}
static void m_port_adjacent(firc_d2_ir_t *ir) {
    ir->profiles[0].port_range_count = 2;
    ir->profiles[0].ports[0].first = 1;
    ir->profiles[0].ports[0].last = 10;
    ir->profiles[0].ports[1].first = 11;
    ir->profiles[0].ports[1].last = 20;
}
static void m_port_all(firc_d2_ir_t *ir) {
    ir->profiles[0].port_range_count = 1;
    ir->profiles[0].ports[0].first = 1;
    ir->profiles[0].ports[0].last = 65535;
}
static void m_kind0(firc_d2_ir_t *ir) { ir->profiles[0].stages[0].kind = 0; }
static void m_kind6(firc_d2_ir_t *ir) { ir->profiles[0].stages[0].kind = 6; }
static void m_flags(firc_d2_ir_t *ir) { ir->profiles[0].stages[0].flags = 4; }
static void m_repeats0(firc_d2_ir_t *ir) { ir->profiles[0].stages[0].repeats = 0; }
static void m_repeats17(firc_d2_ir_t *ir) { ir->profiles[0].stages[0].repeats = 17; }
static void m_delay(firc_d2_ir_t *ir) { ir->profiles[0].stages[0].delay_ms = 10001; }
static void m_blob_ref(firc_d2_ir_t *ir) { ir->profiles[0].stages[0].blob_asset = 0; }
static void m_blob_neg(firc_d2_ir_t *ir) { ir->profiles[0].stages[0].blob_asset = -2; }
static void m_pattern_ref(firc_d2_ir_t *ir) { ir->profiles[0].stages[0].pattern_asset = 0; }
static void m_split_pos0(firc_d2_ir_t *ir) { ir->profiles[0].stages[0].pos_count = 0; }
static void m_split_pos_oob(firc_d2_ir_t *ir) { ir->profiles[0].stages[0].pos[0].value = 65536; }
static void m_split_pos_zero(firc_d2_ir_t *ir) { ir->profiles[0].stages[0].pos[0].value = 0; }
static void m_split_pos_base(firc_d2_ir_t *ir) { ir->profiles[0].stages[0].pos[0].base = 9; }
static void m_split_pos_unsorted(firc_d2_ir_t *ir) {
    firc_d2_pos_t t = ir->profiles[0].stages[0].pos[0];
    ir->profiles[0].stages[0].pos[0] = ir->profiles[0].stages[0].pos[1];
    ir->profiles[0].stages[0].pos[1] = t;
}
static void m_split_pos_dup(firc_d2_ir_t *ir) {
    ir->profiles[0].stages[0].pos[1] = ir->profiles[0].stages[0].pos[0];
}
static void m_split_flags(firc_d2_ir_t *ir) { ir->profiles[0].stages[0].flags = FIRC_D2_STAGE_FLAG_TCP_MD5; }
static void m_split_seq(firc_d2_ir_t *ir) { ir->profiles[0].stages[0].tcp_seq = 1; }
static void m_asset_data(firc_d2_ir_t *ir) { ir->asset_data[0] ^= 1u; }
static void m_asset_len0(firc_d2_ir_t *ir) { ir->assets[0].len = 0; }
static void m_asset_offset(firc_d2_ir_t *ir) { ir->assets[0].offset = 1; }
static void m_asset_dup(firc_d2_ir_t *ir) {
    memcpy(ir->assets[1].sha256, ir->assets[0].sha256, 32);
}
static void m_fake_pos(firc_d2_ir_t *ir) {
    ir->profiles[0].stages[1].pos_count = 1;
    ir->profiles[0].stages[1].pos[0].base = FIRC_D2_POS_NUM;
    ir->profiles[0].stages[1].pos[0].value = 1;
}
static void m_fake_no_blob(firc_d2_ir_t *ir) { ir->profiles[0].stages[1].blob_asset = -1; }
static void m_fake_seqovl(firc_d2_ir_t *ir) { ir->profiles[0].stages[1].seqovl = 1; }
static void m_fake_nodrop(firc_d2_ir_t *ir) { ir->profiles[0].stages[1].flags |= FIRC_D2_STAGE_FLAG_NODROP; }
static void m_multi_nopos(firc_d2_ir_t *ir) { ir->profiles[0].stages[2].pos_count = 0; }
static void m_multi_pattern_no_seqovl(firc_d2_ir_t *ir) { ir->profiles[0].stages[2].seqovl = 0; }
static void m_tlsrec_not_first(firc_d2_ir_t *ir) {
    ir->profiles[0].stages[1] = ir->profiles[0].stages[0];
}
static void m_split_not_last(firc_d2_ir_t *ir) {
    ir->profiles[0].stages[0] = ir->profiles[0].stages[2];
    ir->profiles[0].stage_count = 1;
    ir->profiles[0].stages[0].kind = FIRC_D2_OP_SPLIT;
}

TEST ir_encodes_deterministically_and_with_a_golden_digest(void) {
    firc_d2_strategy_t *s = compile(SPLIT_DOC);
    ASSERT(s != NULL);
    uint8_t *enc1 = NULL, *enc2 = NULL;
    size_t n1 = 0, n2 = 0;
    ASSERT_EQ(FIRC_OK, firc_d2_ir_encode(&s->ir, &enc1, &n1));
    ASSERT_EQ(FIRC_OK, firc_d2_ir_encode(&s->ir, &enc2, &n2));
    ASSERT_EQ(n1, n2);
    ASSERT_EQ(0, memcmp(enc1, enc2, n1));
    ASSERT_EQ(0, memcmp(enc1, "FIRCIR01", 8));
    uint8_t sha[32];
    firc_sha256(enc1, n1, sha);
    char hex[65];
    hex_of(sha, sizeof sha, hex);
    ASSERT_STR_EQ(GOLDEN_SPLIT_IR_SHA256, hex);
    size_t hexlen = 0;
    uint8_t *gold = from_hex(GOLDEN_SPLIT_IR_HEX, &hexlen);
    ASSERT(gold != NULL);
    ASSERT_EQ(hexlen, n1);
    ASSERT_EQ(0, memcmp(gold, enc1, n1));
    firc_d2_ir_t *dec = calloc(1, sizeof *dec);
    ASSERT(dec != NULL);
    char why[128] = "";
    ASSERT_EQ(FIRC_OK, firc_d2_ir_decode(gold, hexlen, dec, why, sizeof why));
    ASSERT_EQ(0, memcmp(dec, &s->ir, sizeof *dec));
    uint8_t *re = NULL;
    size_t relen = 0;
    ASSERT_EQ(FIRC_OK, firc_d2_ir_encode(dec, &re, &relen));
    ASSERT_EQ(n1, relen);
    ASSERT_EQ(0, memcmp(enc1, re, n1));
    free(re);
    free(dec);
    free(gold);
    free(enc1);
    free(enc2);
    firc_d2_strategy_free(s);
    PASS();
}

TEST ir_canonical_digest_matches_sha256_and_canonical_bytes(void) {
    firc_d2_strategy_t *s = compile(COMPLEX_DOC);
    ASSERT(s != NULL);
    uint8_t digest[32];
    uint8_t *canonical = NULL;
    size_t clen = 0;
    ASSERT_EQ(FIRC_OK, firc_d2_ir_canonicalize(&s->ir, digest, &canonical, &clen));
    ASSERT(canonical != NULL && clen > 0);
    ASSERT_EQ(0, memcmp(digest, s->ir.id_digest, 32));
    uint8_t check[32];
    firc_sha256(canonical, clen, check);
    ASSERT_EQ(0, memcmp(check, digest, 32));
    uint8_t digest2[32];
    ASSERT_EQ(FIRC_OK, firc_d2_ir_canonicalize(&s->ir, digest2, NULL, NULL));
    ASSERT_EQ(0, memcmp(digest, digest2, 32));
    free(canonical);
    firc_d2_strategy_free(s);
    PASS();
}

TEST ir_validator_rejects_mutated_fields(void) {
    firc_d2_strategy_t *split = compile(SPLIT_DOC);
    firc_d2_strategy_t *complex = compile(COMPLEX_DOC);
    ASSERT(split != NULL && complex != NULL);
    const firc_d2_ir_t *b = &split->ir;
    ASSERT(ir_invalid_after(b, m_abi));
    ASSERT(ir_invalid_after(b, m_schema));
    ASSERT(ir_invalid_after(b, m_proto_udp));
    ASSERT(ir_invalid_after(b, m_proto_zero));
    ASSERT(ir_invalid_after(b, m_proto_mix));
    ASSERT(ir_invalid_after(b, m_profiles0));
    ASSERT(ir_invalid_after(b, m_profiles33));
    ASSERT(ir_invalid_after(b, m_assets65));
    ASSERT(ir_invalid_after(b, m_asset_len_big));
    ASSERT(ir_invalid_after(b, m_digest_zero));
    ASSERT(ir_invalid_after(b, m_net_bad));
    ASSERT(ir_invalid_after(b, m_stages0));
    ASSERT(ir_invalid_after(b, m_stages17));
    ASSERT(ir_invalid_after(b, m_payload0));
    ASSERT(ir_invalid_after(b, m_payload_mix));
    ASSERT(ir_invalid_after(b, m_payload_unknown));
    ASSERT(ir_invalid_after(b, m_ports65));
    ASSERT(ir_invalid_after(b, m_port_zero));
    ASSERT(ir_invalid_after(b, m_port_reverse));
    ASSERT(ir_invalid_after(b, m_port_adjacent));
    ASSERT(ir_invalid_after(b, m_port_all));
    ASSERT(ir_invalid_after(b, m_kind0));
    ASSERT(ir_invalid_after(b, m_kind6));
    ASSERT(ir_invalid_after(b, m_flags));
    ASSERT(ir_invalid_after(b, m_repeats0));
    ASSERT(ir_invalid_after(b, m_repeats17));
    ASSERT(ir_invalid_after(b, m_delay));
    ASSERT(ir_invalid_after(b, m_blob_ref));
    ASSERT(ir_invalid_after(b, m_blob_neg));
    ASSERT(ir_invalid_after(b, m_pattern_ref));
    ASSERT(ir_invalid_after(b, m_split_pos0));
    ASSERT(ir_invalid_after(b, m_split_pos_oob));
    ASSERT(ir_invalid_after(b, m_split_pos_zero));
    ASSERT(ir_invalid_after(b, m_split_pos_base));
    ASSERT(ir_invalid_after(b, m_split_pos_unsorted));
    ASSERT(ir_invalid_after(b, m_split_pos_dup));
    ASSERT(ir_invalid_after(b, m_split_flags));
    ASSERT(ir_invalid_after(b, m_split_seq));

    const firc_d2_ir_t *c = &complex->ir;
    ASSERT(ir_invalid_after(c, m_asset_data));
    ASSERT(ir_invalid_after(c, m_asset_len0));
    ASSERT(ir_invalid_after(c, m_asset_offset));
    ASSERT(ir_invalid_after(c, m_asset_dup));
    ASSERT(ir_invalid_after(c, m_fake_pos));
    ASSERT(ir_invalid_after(c, m_fake_no_blob));
    ASSERT(ir_invalid_after(c, m_fake_seqovl));
    ASSERT(ir_invalid_after(c, m_fake_nodrop));
    ASSERT(ir_invalid_after(c, m_multi_nopos));
    ASSERT(ir_invalid_after(c, m_multi_pattern_no_seqovl));
    ASSERT(ir_invalid_after(c, m_tlsrec_not_first));
    ASSERT(ir_invalid_after(c, m_split_not_last));

    /* A valid mutation sanity check: changing an allowed numeric field still validates. */
    firc_d2_ir_t *ok = clone_ir(b);
    ASSERT(ok != NULL);
    ok->profiles[0].stages[0].delay_ms = 10000;
    ASSERT_EQ(FIRC_OK, firc_d2_ir_validate(ok, NULL, 0));
    free(ok);
    firc_d2_strategy_free(split);
    firc_d2_strategy_free(complex);
    PASS();
}

TEST ir_decode_rejects_bad_wire_data(void) {
    firc_d2_strategy_t *s = compile(SPLIT_DOC);
    ASSERT(s != NULL);
    uint8_t *enc = NULL;
    size_t len = 0;
    ASSERT_EQ(FIRC_OK, firc_d2_ir_encode(&s->ir, &enc, &len));
    firc_d2_ir_t *out = calloc(1, sizeof *out);
    ASSERT(out != NULL);
    char why[128] = "";
    ASSERT_EQ(FIRC_ERR_INVAL, firc_d2_ir_decode(NULL, len, out, why, sizeof why));
    ASSERT_EQ(FIRC_ERR_INVAL, firc_d2_ir_decode(enc, len, NULL, why, sizeof why));
    ASSERT_EQ(FIRC_ERR_INVAL, firc_d2_ir_decode(enc, 8, out, why, sizeof why));
    uint8_t *bad = malloc(len + 8u);
    ASSERT(bad != NULL);
    memcpy(bad, enc, len);
    bad[0] = 'X';
    ASSERT_EQ(FIRC_ERR_INVAL, firc_d2_ir_decode(bad, len, out, why, sizeof why));
    ASSERT_EQ(0u, out->profile_count);
    memcpy(bad, enc, len);
    bad[8] = 2; /* ABI */
    ASSERT_EQ(FIRC_ERR_INVAL, firc_d2_ir_decode(bad, len, out, why, sizeof why));
    memcpy(bad, enc, len);
    bad[10] = 2; /* schema */
    ASSERT_EQ(FIRC_ERR_INVAL, firc_d2_ir_decode(bad, len, out, why, sizeof why));
    memcpy(bad, enc, len);
    bad[12] ^= 1u; /* total length */
    ASSERT_EQ(FIRC_ERR_INVAL, firc_d2_ir_decode(bad, len, out, why, sizeof why));
    memcpy(bad, enc, len + 1u);
    ASSERT_EQ(FIRC_ERR_INVAL, firc_d2_ir_decode(bad, len + 1u, out, why, sizeof why));
    memcpy(bad, enc, len);
    bad[len - 1u] ^= 1u; /* body digest mismatch */
    ASSERT_EQ(FIRC_ERR_PROTO, firc_d2_ir_decode(bad, len, out, why, sizeof why));
    /* Corrupting body plus recomputing its digest reaches structural validation. */
    memcpy(bad, enc, len);
    bad[FIRC_D2_IR_HEADER_LEN] ^= 0xffu;
    uint8_t body_sha[32];
    firc_sha256(bad + FIRC_D2_IR_HEADER_LEN, len - FIRC_D2_IR_HEADER_LEN, body_sha);
    memcpy(bad + 60, body_sha, 32);
    ASSERT(firc_d2_ir_decode(bad, len, out, why, sizeof why) != FIRC_OK);
    free(bad);
    free(out);
    free(enc);
    firc_d2_strategy_free(s);
    PASS();
}

GREATEST_MAIN_DEFS();

int main(int argc, char **argv) {
    GREATEST_MAIN_BEGIN();
    RUN_TEST(ir_encodes_deterministically_and_with_a_golden_digest);
    RUN_TEST(ir_canonical_digest_matches_sha256_and_canonical_bytes);
    RUN_TEST(ir_validator_rejects_mutated_fields);
    RUN_TEST(ir_decode_rejects_bad_wire_data);
    GREATEST_MAIN_END();
}
