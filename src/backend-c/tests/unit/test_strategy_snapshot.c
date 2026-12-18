#include "greatest.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "firc/hash.h"
#include "firc/strategy.h"
#include "firc/strategy_snapshot.h"

static const char DOC_A[] =
    "{\"format\":\"firc.strategy/v1\",\"engine\":\"desync2\","
    "\"metadata\":{\"name\":\"Strategy A\",\"description\":\"first\",\"tags\":[\"one\",\"two\"]},"
    "\"assets\":{},\"definition\":{\"schema\":\"desync2/v1\",\"profiles\":["
    "{\"network\":\"tcp\",\"stages\":[{\"kind\":\"split\",\"pos\":\"1,midsld\"}]}]}}";

static const char DOC_B[] =
    "{\"format\":\"firc.strategy/v1\",\"engine\":\"desync2\","
    "\"metadata\":{\"name\":\"Strategy B\"},"
    "\"assets\":{\"f\":\"hex:1603010001\"},"
    "\"definition\":{\"schema\":\"desync2/v1\",\"profiles\":["
    "{\"network\":\"tcp\",\"stages\":[{\"kind\":\"fake\",\"blob\":\"f\"}]}]}}";

static uint16_t rd16(const uint8_t *p) {
    return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
}

static uint32_t rd32(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

static firc_strategy_catalog_t *build_catalog(void) {
    firc_strategy_catalog_t *cat = firc_strategy_catalog_new();
    if (cat == NULL) { return NULL; }
    firc_strategy_error_t err;
    if (firc_strategy_catalog_add_builtin_d1(cat, &err) != FIRC_OK ||
        firc_strategy_catalog_add_d2_json(cat, DOC_A, strlen(DOC_A), "a.json", &err) != FIRC_OK ||
        firc_strategy_catalog_add_d2_json(cat, DOC_B, strlen(DOC_B), "b.json", &err) != FIRC_OK) {
        firc_strategy_catalog_free(cat);
        return NULL;
    }
    return cat;
}

TEST snapshot_roundtrip_preserves_catalog_and_ir(void) {
    firc_strategy_catalog_t *cat = build_catalog();
    ASSERT(cat != NULL);
    uint8_t *snap = NULL;
    size_t snap_len = 0;
    char why[192] = "";
    ASSERT_EQ(FIRC_OK, firc_strategy_snapshot_encode(cat, &snap, &snap_len, why, sizeof why));
    ASSERT(snap != NULL && snap_len >= FIRC_STRATEGY_SNAPSHOT_HEADER_LEN);
    ASSERT_EQ(0, memcmp(snap, "FIRCSN01", 8));
    ASSERT_EQ((uint16_t)FIRC_STRATEGY_SNAPSHOT_ABI_VERSION, rd16(snap + 8));
    ASSERT_EQ(0u, rd16(snap + 10));
    ASSERT_EQ(snap_len, rd32(snap + 12));
    ASSERT_EQ(73u, rd32(snap + 16));
    ASSERT_EQ(2u, rd32(snap + 20));

    uint8_t *snap2 = NULL;
    size_t snap2_len = 0;
    ASSERT_EQ(FIRC_OK, firc_strategy_snapshot_encode(cat, &snap2, &snap2_len, why, sizeof why));
    ASSERT_EQ(snap_len, snap2_len);
    ASSERT_EQ(0, memcmp(snap, snap2, snap_len));

    firc_snapshot_t decoded;
    ASSERT_EQ(FIRC_OK, firc_strategy_snapshot_decode(snap, snap_len, &decoded, why, sizeof why));
    ASSERT_EQ((uint16_t)FIRC_STRATEGY_SNAPSHOT_ABI_VERSION, decoded.abi_version);
    ASSERT_EQ(73u, decoded.count);
    ASSERT_EQ(firc_strategy_catalog_count(cat), decoded.count);
    size_t d1 = 0, d2 = 0;
    for (size_t i = 0; i < decoded.count; i++) {
        const firc_snapshot_entry_t *se = &decoded.entries[i];
        const firc_strategy_entry_t *ce = firc_strategy_catalog_at(cat, i);
        ASSERT(ce != NULL);
        ASSERT_STR_EQ(ce->id, se->id);
        ASSERT_EQ(0, memcmp(ce->id_digest, se->id_digest, 32));
        ASSERT_EQ((int)ce->source, (int)se->source);
        ASSERT_EQ((int)ce->engine, (int)se->engine);
        ASSERT_EQ(ce->protocols, se->protocols);
        ASSERT_EQ(ce->valid, se->valid);
        ASSERT_EQ(ce->compatible, se->compatible);
        ASSERT_STR_EQ(ce->name, se->name);
        ASSERT_STR_EQ(ce->description, se->description);
        ASSERT_EQ(ce->n_tags, se->n_tags);
        for (size_t t = 0; t < ce->n_tags; t++) { ASSERT_STR_EQ(ce->tags[t], se->tags[t]); }
        if (se->source == FIRC_SOURCE_BUILTIN_D1) {
            d1++;
            const firc_d1_descriptor_t *cd = ce->handle;
            ASSERT_EQ(cd->protocols, se->d1.protocols);
            ASSERT_EQ(cd->slot, se->d1.slot);
            ASSERT_EQ(0, memcmp(cd->digest, se->d1.digest, 32));
            ASSERT(se->ir == NULL && se->canonical == NULL);
        } else {
            d2++;
            const firc_d2_strategy_t *cs = ce->handle;
            ASSERT(se->ir != NULL);
            ASSERT_EQ(0, memcmp(cs->canonical, se->canonical, cs->canonical_len));
            ASSERT_EQ(cs->canonical_len, se->canonical_len);
            ASSERT_EQ(0, memcmp(cs->ir->id_digest, se->ir->id_digest, 32));
            ASSERT_EQ(cs->ir->profile_count, se->ir->profile_count);
            const firc_d2_profile_t *cp = firc_d2_ir_profile(cs->ir, 0);
            const firc_d2_profile_t *sp = firc_d2_ir_profile(se->ir, 0);
            ASSERT(cp != NULL && sp != NULL);
            ASSERT_EQ(cp->stage_count, sp->stage_count);
            const firc_d2_stage_t *cst = firc_d2_ir_stage(cs->ir, 0, 0);
            const firc_d2_stage_t *sst = firc_d2_ir_stage(se->ir, 0, 0);
            ASSERT(cst != NULL && sst != NULL);
            ASSERT_EQ(cst->kind, sst->kind);
            ASSERT_EQ(FIRC_OK, firc_d2_ir_validate(se->ir, why, sizeof why));
            uint8_t digest[32];
            uint8_t *canon = NULL;
            size_t clen = 0;
            ASSERT_EQ(FIRC_OK, firc_d2_ir_canonicalize(se->ir, digest, &canon, &clen));
            ASSERT_EQ(0, memcmp(digest, se->id_digest, 32));
            ASSERT_EQ(clen, se->canonical_len);
            ASSERT_EQ(0, memcmp(canon, se->canonical, clen));
            free(canon);
        }
    }
    ASSERT_EQ(71u, d1);
    ASSERT_EQ(2u, d2);
    firc_snapshot_free(&decoded);
    free(snap);
    free(snap2);
    firc_strategy_catalog_free(cat);
    PASS();
}

TEST snapshot_rejects_malformed_and_tampered_data(void) {
    firc_strategy_catalog_t *cat = build_catalog();
    ASSERT(cat != NULL);
    uint8_t *snap = NULL;
    size_t snap_len = 0;
    char why[192] = "";
    ASSERT_EQ(FIRC_OK, firc_strategy_snapshot_encode(cat, &snap, &snap_len, why, sizeof why));
    firc_snapshot_t d;
    ASSERT_EQ(FIRC_ERR_INVAL, firc_strategy_snapshot_decode(NULL, snap_len, &d, why, sizeof why));
    ASSERT_EQ(FIRC_ERR_INVAL, firc_strategy_snapshot_decode(snap, snap_len, NULL, why, sizeof why));
    ASSERT_EQ(FIRC_ERR_INVAL, firc_strategy_snapshot_decode(snap, 8, &d, why, sizeof why));

    uint8_t *bad = malloc(snap_len + 4);
    ASSERT(bad != NULL);
    memcpy(bad, snap, snap_len);
    bad[0] = 'X';
    ASSERT_EQ(FIRC_ERR_INVAL, firc_strategy_snapshot_decode(bad, snap_len, &d, why, sizeof why));
    memcpy(bad, snap, snap_len);
    bad[8] = 2;
    ASSERT_EQ(FIRC_ERR_INVAL, firc_strategy_snapshot_decode(bad, snap_len, &d, why, sizeof why));
    memcpy(bad, snap, snap_len);
    bad[10] = 1;
    ASSERT_EQ(FIRC_ERR_INVAL, firc_strategy_snapshot_decode(bad, snap_len, &d, why, sizeof why));
    memcpy(bad, snap, snap_len);
    bad[12] ^= 1u;
    ASSERT_EQ(FIRC_ERR_INVAL, firc_strategy_snapshot_decode(bad, snap_len, &d, why, sizeof why));
    memcpy(bad, snap, snap_len);
    bad[16] = 104; /* entry count > 103 */
    ASSERT_EQ(FIRC_ERR_LIMIT, firc_strategy_snapshot_decode(bad, snap_len, &d, why, sizeof why));
    memcpy(bad, snap, snap_len);
    bad[20] = 33; /* D2 docs > 32 */
    ASSERT_EQ(FIRC_ERR_LIMIT, firc_strategy_snapshot_decode(bad, snap_len, &d, why, sizeof why));
    memcpy(bad, snap, snap_len);
    bad[12] = 0; /* total length header mismatch */
    ASSERT_EQ(FIRC_ERR_INVAL, firc_strategy_snapshot_decode(bad, snap_len, &d, why, sizeof why));
    memcpy(bad, snap, snap_len);
    bad[snap_len - 1u] ^= 1u;
    ASSERT_EQ(FIRC_ERR_PROTO, firc_strategy_snapshot_decode(bad, snap_len, &d, why, sizeof why));
    /* Body tamper with a recomputed hash reaches entry validation. */
    memcpy(bad, snap, snap_len);
    size_t body_at = FIRC_STRATEGY_SNAPSHOT_HEADER_LEN;
    bad[body_at + 6] ^= 1u; /* corrupt metadata name byte, keep hash valid */
    uint8_t sha[32];
    firc_sha256(bad + FIRC_STRATEGY_SNAPSHOT_HEADER_LEN, snap_len - FIRC_STRATEGY_SNAPSHOT_HEADER_LEN, sha);
    memcpy(bad + 24, sha, 32);
    ASSERT(firc_strategy_snapshot_decode(bad, snap_len, &d, why, sizeof why) != FIRC_OK);
    /* Trailing bytes. */
    memcpy(bad, snap, snap_len);
    bad[snap_len] = 0;
    ASSERT_EQ(FIRC_ERR_INVAL, firc_strategy_snapshot_decode(bad, snap_len + 1u, &d, why, sizeof why));
    /* Truncated body with a resealed length/hash must still be rejected. */
    memcpy(bad, snap, snap_len);
    size_t short_len = snap_len - 4u;
    uint8_t short_sha[32];
    firc_sha256(bad + FIRC_STRATEGY_SNAPSHOT_HEADER_LEN,
                short_len - FIRC_STRATEGY_SNAPSHOT_HEADER_LEN, short_sha);
    bad[12] = (uint8_t)short_len;
    bad[13] = (uint8_t)(short_len >> 8);
    bad[14] = (uint8_t)(short_len >> 16);
    bad[15] = (uint8_t)(short_len >> 24);
    memcpy(bad + 24, short_sha, 32);
    ASSERT_EQ(FIRC_ERR_INVAL, firc_strategy_snapshot_decode(bad, short_len, &d, why, sizeof why));
    /* Entry with an oversized name length, with valid body hash, is refused. */
    memcpy(bad, snap, snap_len);
    bad[FIRC_STRATEGY_SNAPSHOT_HEADER_LEN + 110u] = 0xffu;
    bad[FIRC_STRATEGY_SNAPSHOT_HEADER_LEN + 111u] = 0xffu;
    uint8_t name_sha[32];
    firc_sha256(bad + FIRC_STRATEGY_SNAPSHOT_HEADER_LEN,
                snap_len - FIRC_STRATEGY_SNAPSHOT_HEADER_LEN, name_sha);
    memcpy(bad + 24, name_sha, 32);
    ASSERT_EQ(FIRC_ERR_INVAL, firc_strategy_snapshot_decode(bad, snap_len, &d, why, sizeof why));
    /* Header with one entry but zero body bytes. */
    uint8_t empty_snap[FIRC_STRATEGY_SNAPSHOT_HEADER_LEN] = {0};
    memcpy(empty_snap, "FIRCSN01", 8);
    empty_snap[8] = 1;
    empty_snap[12] = FIRC_STRATEGY_SNAPSHOT_HEADER_LEN;
    empty_snap[16] = 1;
    uint8_t empty_sha[32];
    firc_sha256(empty_snap + FIRC_STRATEGY_SNAPSHOT_HEADER_LEN, 0, empty_sha);
    memcpy(empty_snap + 24, empty_sha, 32);
    ASSERT_EQ(FIRC_ERR_INVAL,
              firc_strategy_snapshot_decode(empty_snap, sizeof empty_snap, &d, why, sizeof why));
    free(bad);

    /* Oversized snapshot input is refused by limit before parsing. */
    size_t huge = FIRC_STRATEGY_SERIALIZED_MAX_BYTES + 1u;
    uint8_t *huge_buf = calloc(1, huge);
    ASSERT(huge_buf != NULL);
    ASSERT_EQ(FIRC_ERR_LIMIT, firc_strategy_snapshot_decode(huge_buf, huge, &d, why, sizeof why));
    free(huge_buf);

    free(snap);
    firc_strategy_catalog_free(cat);
    PASS();
}

GREATEST_MAIN_DEFS();

int main(int argc, char **argv) {
    GREATEST_MAIN_BEGIN();
    RUN_TEST(snapshot_roundtrip_preserves_catalog_and_ir);
    RUN_TEST(snapshot_rejects_malformed_and_tampered_data);
    GREATEST_MAIN_END();
}
