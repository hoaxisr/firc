#include "greatest.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "firc/strategy.h"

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

static void hex_id(const char *prefix, const uint8_t digest[32], char out[FIRC_STRATEGY_ID_BUF]) {
    static const char hex[] = "0123456789abcdef";
    memcpy(out, prefix, 3);
    for (unsigned i = 0; i < 32; i++) {
        out[3 + i * 2u] = hex[digest[i] >> 4];
        out[4 + i * 2u] = hex[digest[i] & 0x0fu];
    }
    out[FIRC_STRATEGY_ID_LEN] = '\0';
}

TEST builtin_d1_descriptors_are_complete_unique_and_golden(void) {
    ASSERT_EQ(71u, firc_d1_builtin_count());
    ASSERT(firc_d1_builtin_at(71) == NULL);
    unsigned tcp_seen[46] = {0};
    unsigned quic_seen[25] = {0};
    for (size_t i = 0; i < firc_d1_builtin_count(); i++) {
        const firc_d1_descriptor_t *d = firc_d1_builtin_at(i);
        ASSERT(d != NULL);
        if (d->protocols == FIRC_PROTO_TCP) {
            ASSERT(d->slot <= 45);
            tcp_seen[d->slot]++;
        } else {
            ASSERT_EQ((uint8_t)FIRC_PROTO_QUIC, d->protocols);
            ASSERT(d->slot <= 24);
            quic_seen[d->slot]++;
        }
        for (size_t j = 0; j < i; j++) {
            ASSERT(memcmp(d->digest, firc_d1_builtin_at(j)->digest, 32) != 0);
        }
    }
    for (unsigned s = 0; s <= 45; s++) { ASSERT_EQ(1u, tcp_seen[s]); }
    for (unsigned s = 0; s <= 24; s++) { ASSERT_EQ(1u, quic_seen[s]); }

    /* Golden digests: independent of slot/name and identical across architectures. */
    const firc_d1_descriptor_t *d0 = NULL, *d1 = NULL, *d2 = NULL;
    const firc_d1_descriptor_t *q0 = NULL, *q1 = NULL, *q24 = NULL;
    for (size_t i = 0; i < firc_d1_builtin_count(); i++) {
        const firc_d1_descriptor_t *d = firc_d1_builtin_at(i);
        if (d->protocols == FIRC_PROTO_TCP && d->slot == 0) { d0 = d; }
        if (d->protocols == FIRC_PROTO_TCP && d->slot == 1) { d1 = d; }
        if (d->protocols == FIRC_PROTO_TCP && d->slot == 45) { d2 = d; }
        if (d->protocols == FIRC_PROTO_QUIC && d->slot == 0) { q0 = d; }
        if (d->protocols == FIRC_PROTO_QUIC && d->slot == 1) { q1 = d; }
        if (d->protocols == FIRC_PROTO_QUIC && d->slot == 24) { q24 = d; }
    }
    ASSERT(d0 != NULL && d1 != NULL && d2 != NULL && q0 != NULL && q1 != NULL && q24 != NULL);
    char id[FIRC_STRATEGY_ID_BUF];
    hex_id("d1:", d0->digest, id);
    ASSERT_STR_EQ("d1:259bea637e64e6d3af65d7fe4b0ad5cf0dd9f50f9f21f89501931755ae5b650b", id);
    hex_id("d1:", d1->digest, id);
    ASSERT_STR_EQ("d1:586e3cfb42982b159ef50bd88e58aeb883fc64f05f5cb0ecfd04277dfad866cc", id);
    hex_id("d1:", d2->digest, id);
    ASSERT_STR_EQ("d1:77b5d1257d06a0609f09aecfcb4707d0c4be1c265ae7c308d4264a6df7f07477", id);
    hex_id("d1:", q0->digest, id);
    ASSERT_STR_EQ("d1:785db20edb9c978cfbba7a2de2d11efa313bdc19034321fe289e23d045119227", id);
    hex_id("d1:", q1->digest, id);
    ASSERT_STR_EQ("d1:6650ce7d09e0567b4155a16ce7e3283282d04c9dd46f481233a34aac66bdb580", id);
    hex_id("d1:", q24->digest, id);
    ASSERT_STR_EQ("d1:abde0cc1c2bd9611fdfece17c41a1f2759e0735a291f853f16ccc9323cf27253", id);

    /* Gold manifest checked into tests/ is regenerated from the tunvless sources by CI. */
    FILE *f = fopen("tests/unit/desync1-descriptors.golden.txt", "rb");
    ASSERT(f != NULL);
    size_t at = 0;
    char line[160];
    while (fgets(line, sizeof line, f) != NULL) {
        char proto[8];
        unsigned slot = 999;
        char digest[65];
        if (sscanf(line, "%7s %u %64s", proto, &slot, digest) != 3) { continue; }
        const firc_d1_descriptor_t *d = NULL;
        for (size_t i = 0; i < firc_d1_builtin_count(); i++) {
            const firc_d1_descriptor_t *cand = firc_d1_builtin_at(i);
            bool p = strcmp(proto, "tcp") == 0 ? cand->protocols == FIRC_PROTO_TCP
                                                : cand->protocols == FIRC_PROTO_QUIC;
            if (p && cand->slot == slot) { d = cand; break; }
        }
        ASSERT(d != NULL);
        char got[65];
        char full[FIRC_STRATEGY_ID_BUF];
        hex_id("d1:", d->digest, full);
        memcpy(got, full + 3, 64);
        got[64] = '\0';
        ASSERT_STR_EQ(digest, got);
        at++;
    }
    fclose(f);
    ASSERT_EQ(71u, at);
    PASS();
}

TEST catalog_combines_builtin_and_external_without_duplication(void) {
    firc_strategy_catalog_t *cat = firc_strategy_catalog_new();
    ASSERT(cat != NULL);
    firc_strategy_error_t err;
    ASSERT_EQ(FIRC_OK, firc_strategy_catalog_add_builtin_d1(cat, &err));
    ASSERT_EQ(71u, firc_strategy_catalog_count(cat));
    ASSERT_EQ(FIRC_ERR_EXIST, firc_strategy_catalog_add_builtin_d1(cat, &err));
    ASSERT_EQ(71u, firc_strategy_catalog_count(cat));

    /* Entries are sorted by ID and every D1 slot/name is present. */
    const char *prev = "";
    size_t tcp_entries = 0, quic_entries = 0;
    for (size_t i = 0; i < firc_strategy_catalog_count(cat); i++) {
        const firc_strategy_entry_t *e = firc_strategy_catalog_at(cat, i);
        ASSERT(e != NULL);
        ASSERT(strcmp(prev, e->id) < 0);
        prev = e->id;
        ASSERT_EQ((int)FIRC_ENGINE_DESYNC1, (int)e->engine);
        ASSERT_EQ((int)FIRC_SOURCE_BUILTIN_D1, (int)e->source);
        ASSERT(e->valid && e->compatible);
        ASSERT_STR_EQ("", e->unavailable_reason);
        ASSERT(e->name != NULL && e->description != NULL);
        ASSERT_EQ(3u, e->n_tags);
        ASSERT_STR_EQ("builtin", e->tags[0]);
        ASSERT_STR_EQ("desync1", e->tags[1]);
        const firc_d1_descriptor_t *d = e->handle;
        ASSERT(d != NULL);
        char want_id[FIRC_STRATEGY_ID_BUF];
        hex_id("d1:", d->digest, want_id);
        ASSERT_STR_EQ(want_id, e->id);
        ASSERT_EQ(0, memcmp(e->id_digest, d->digest, 32));
        ASSERT_EQ((uint32_t)d->protocols, e->protocols);
        if (d->protocols == FIRC_PROTO_TCP) {
            tcp_entries++;
            char name[32];
            if (d->slot == 0) {
                snprintf(name, sizeof name, "None (TCP)");
            } else {
                snprintf(name, sizeof name, "Golden #%u", (unsigned)d->slot);
            }
            ASSERT_STR_EQ(name, e->name);
            ASSERT_STR_EQ("tcp", e->tags[2]);
            ASSERT((e->protocols & FIRC_PROTO_UDP) == 0);
            ASSERT(firc_strategy_protocol_covers(e->protocols, FIRC_PROTO_TCP));
            ASSERT(!firc_strategy_protocol_covers(e->protocols, FIRC_PROTO_UDP));
            ASSERT(!firc_strategy_protocol_covers(e->protocols, FIRC_PROTO_QUIC));
        } else {
            quic_entries++;
            char name[32];
            if (d->slot == 0) {
                snprintf(name, sizeof name, "None (QUIC)");
            } else {
                snprintf(name, sizeof name, "QUIC #%u", (unsigned)d->slot);
            }
            ASSERT_STR_EQ(name, e->name);
            ASSERT_STR_EQ("quic", e->tags[2]);
            /* QUIC-only: it must not be advertised as generic UDP transport. */
            ASSERT_EQ((uint32_t)FIRC_PROTO_QUIC, e->protocols);
            ASSERT((e->protocols & FIRC_PROTO_UDP) == 0);
            ASSERT(firc_strategy_protocol_covers(e->protocols, FIRC_PROTO_QUIC));
            ASSERT(!firc_strategy_protocol_covers(e->protocols, FIRC_PROTO_UDP));
        }
        ASSERT(firc_strategy_catalog_find(cat, e->id) == e);
    }
    ASSERT_EQ(46u, tcp_entries);
    ASSERT_EQ(25u, quic_entries);

    /* Add external D2 documents and verify the mixed view. */
    ASSERT_EQ(FIRC_OK, firc_strategy_catalog_add_d2_json(cat, DOC_A, strlen(DOC_A), "a.json", &err));
    ASSERT_EQ(FIRC_OK, firc_strategy_catalog_add_d2_json(cat, DOC_B, strlen(DOC_B), "b.json", &err));
    ASSERT_EQ(73u, firc_strategy_catalog_count(cat));
    const char *prev2 = "";
    size_t d2_count = 0;
    const firc_strategy_entry_t *ea = NULL, *eb = NULL;
    for (size_t i = 0; i < firc_strategy_catalog_count(cat); i++) {
        const firc_strategy_entry_t *e = firc_strategy_catalog_at(cat, i);
        ASSERT(strcmp(prev2, e->id) < 0);
        prev2 = e->id;
        if (e->engine == FIRC_ENGINE_DESYNC2) {
            d2_count++;
            ASSERT_EQ((int)FIRC_SOURCE_EXTERNAL_D2, (int)e->source);
            ASSERT_EQ((uint32_t)FIRC_PROTO_TCP, e->protocols);
            ASSERT(e->valid && e->compatible);
            const firc_d2_strategy_t *s = e->handle;
            ASSERT(s != NULL);
            ASSERT_STR_EQ(s->id, e->id);
            ASSERT_EQ(0, memcmp(s->id_digest, e->id_digest, 32));
            if (strcmp(s->name, "Strategy A") == 0) { ea = e; }
            if (strcmp(s->name, "Strategy B") == 0) { eb = e; }
        }
    }
    ASSERT_EQ(2u, d2_count);
    ASSERT(ea != NULL && eb != NULL);
    ASSERT_STR_EQ("first", ea->description);
    ASSERT_EQ(2u, ea->n_tags);
    ASSERT_STR_EQ("one", ea->tags[0]);
    ASSERT_STR_EQ("two", ea->tags[1]);
    ASSERT_STR_EQ("", eb->description);
    ASSERT_EQ(0u, eb->n_tags);

    /* Identical semantics (formatting/metadata/asset-name changes) is the same ID. */
    const char *doc_a_variant =
        "{\"definition\":{\"profiles\":[{\"stages\":[{\"pos\":\"1,midsld\",\"kind\":\"split\"}],"
        "\"network\":\"tcp\"}],\"schema\":\"desync2/v1\"},\"assets\":{},"
        "\"metadata\":{\"name\":\"Another name\",\"tags\":[\"x\"]},"
        "\"engine\":\"desync2\",\"format\":\"firc.strategy/v1\"}";
    ASSERT_EQ(FIRC_ERR_EXIST,
              firc_strategy_catalog_add_d2_json(cat, doc_a_variant, strlen(doc_a_variant), "dup.json",
                                                &err));
    ASSERT_EQ(73u, firc_strategy_catalog_count(cat));

    /* Invalid document does not alter the catalog and D1 stays intact. */
    const char *bad = "{\"format\":\"firc.strategy/v1\",\"engine\":\"desync2\",\"metadata\":{},\"assets\":{},\"definition\":{\"schema\":\"desync2/v1\",\"profiles\":[]}}";
    ASSERT_EQ(FIRC_ERR_INVAL,
              firc_strategy_catalog_add_d2_json(cat, bad, strlen(bad), "bad.json", &err));
    ASSERT_EQ(73u, firc_strategy_catalog_count(cat));
    firc_strategy_catalog_free(cat);
    PASS();
}

TEST catalog_rejects_tampered_d2_identity_and_integrity(void) {
    firc_strategy_catalog_t *cat = firc_strategy_catalog_new();
    ASSERT(cat != NULL);
    firc_strategy_error_t err;
    ASSERT_EQ(FIRC_OK, firc_strategy_catalog_add_builtin_d1(cat, &err));
    ASSERT_EQ(FIRC_OK, firc_strategy_catalog_add_d2_json(cat, DOC_A, strlen(DOC_A), "a.json", &err));
    const firc_strategy_entry_t *ea = NULL;
    for (size_t i = 0; i < firc_strategy_catalog_count(cat); i++) {
        const firc_strategy_entry_t *e = firc_strategy_catalog_at(cat, i);
        if (e->engine == FIRC_ENGINE_DESYNC2) { ea = e; }
    }
    ASSERT(ea != NULL);
    const firc_d2_strategy_t *orig = ea->handle;
    ASSERT(orig != NULL);

    /* Compile a fresh copy and verify it. */
    firc_d2_strategy_t *copy = NULL;
    ASSERT_EQ(FIRC_OK, firc_d2_strategy_compile(DOC_A, strlen(DOC_A), &copy, &err));
    char why[128] = "";
    ASSERT_EQ(FIRC_OK, firc_d2_strategy_verify(copy, why, sizeof why));

    /* Corrupt canonical bytes: must fail integrity before entering catalog. */
    copy->canonical[0] ^= 0x01u;
    ASSERT_EQ(FIRC_ERR_PROTO, firc_d2_strategy_verify(copy, why, sizeof why));
    ASSERT_EQ(FIRC_ERR_PROTO, firc_strategy_catalog_add_d2(cat, copy, "tampered.json", &err));
    ASSERT(strstr(err.why, "integrity") != NULL || strstr(err.why, "canonical") != NULL);
    ASSERT_EQ(72u, firc_strategy_catalog_count(cat));

    /* Corrupt ID string with intact canonical bytes. */
    firc_d2_strategy_free(copy);
    copy = NULL;
    ASSERT_EQ(FIRC_OK, firc_d2_strategy_compile(DOC_A, strlen(DOC_A), &copy, &err));
    copy->id[3] = copy->id[3] == '0' ? '1' : '0';
    ASSERT_EQ(FIRC_ERR_PROTO, firc_d2_strategy_verify(copy, why, sizeof why));
    ASSERT_EQ(FIRC_ERR_PROTO, firc_strategy_catalog_add_d2(cat, copy, "tampered-id.json", &err));

    /* Same ID forced onto a different canonical recipe: integrity error. */
    firc_d2_strategy_free(copy);
    copy = NULL;
    ASSERT_EQ(FIRC_OK, firc_d2_strategy_compile(DOC_B, strlen(DOC_B), &copy, &err));
    memcpy(copy->id, orig->id, sizeof copy->id);
    memcpy(copy->id_digest, orig->id_digest, sizeof copy->id_digest);
    memcpy(copy->ir->id_digest, orig->id_digest, sizeof copy->ir->id_digest);
    ASSERT_EQ(FIRC_ERR_PROTO, firc_d2_strategy_verify(copy, why, sizeof why));
    ASSERT_EQ(FIRC_ERR_PROTO, firc_strategy_catalog_add_d2(cat, copy, "collision.json", &err));
    ASSERT_EQ(72u, firc_strategy_catalog_count(cat));

    /* Corrupt IR asset data / drop IR validation. */
    firc_d2_strategy_free(copy);
    copy = NULL;
    ASSERT_EQ(FIRC_OK, firc_d2_strategy_compile(DOC_B, strlen(DOC_B), &copy, &err));
    ((uint8_t *)(uintptr_t)firc_d2_ir_asset_data(copy->ir))[0] ^= 0x55u;
    ASSERT_EQ(FIRC_ERR_PROTO, firc_d2_strategy_verify(copy, why, sizeof why));
    ASSERT_EQ(FIRC_ERR_PROTO, firc_strategy_catalog_add_d2(cat, copy, "tampered-ir.json", &err));
    firc_d2_strategy_free(copy);
    firc_strategy_catalog_free(cat);
    PASS();
}

TEST protocol_applicability_helpers_do_not_conflate_udp_and_quic(void) {
    ASSERT(firc_strategy_protocol_covers(FIRC_PROTO_TCP, FIRC_PROTO_TCP));
    ASSERT(firc_strategy_protocol_covers(FIRC_PROTO_UDP, FIRC_PROTO_UDP));
    ASSERT(firc_strategy_protocol_covers(FIRC_PROTO_QUIC, FIRC_PROTO_QUIC));
    ASSERT(!firc_strategy_protocol_covers(FIRC_PROTO_QUIC, FIRC_PROTO_UDP));
    ASSERT(!firc_strategy_protocol_covers(FIRC_PROTO_UDP, FIRC_PROTO_QUIC));
    ASSERT(!firc_strategy_protocol_covers(FIRC_PROTO_TCP | FIRC_PROTO_UDP,
                                           FIRC_PROTO_TCP | FIRC_PROTO_UDP));
    ASSERT(!firc_strategy_protocol_covers(FIRC_PROTO_TCP, 0));
    ASSERT(!firc_strategy_protocol_covers(FIRC_PROTO_TCP, 0x80u));
    PASS();
}

TEST catalog_enforces_document_and_entry_limits(void) {
    firc_strategy_catalog_t *cat = firc_strategy_catalog_new();
    ASSERT(cat != NULL);
    firc_strategy_error_t err;
    ASSERT_EQ(FIRC_OK, firc_strategy_catalog_add_builtin_d1(cat, &err));
    for (unsigned i = 1; i <= FIRC_STRATEGY_MAX_D2_DOCUMENTS; i++) {
        char doc[512];
        snprintf(doc, sizeof doc,
                 "{\"format\":\"firc.strategy/v1\",\"engine\":\"desync2\","
                 "\"metadata\":{\"name\":\"N%u\"},\"assets\":{},"
                 "\"definition\":{\"schema\":\"desync2/v1\",\"profiles\":[{\"network\":\"tcp\","
                 "\"stages\":[{\"kind\":\"split\",\"pos\":\"%u\"}]}]}}",
                 i, i);
        ASSERT_EQ(FIRC_OK, firc_strategy_catalog_add_d2_json(cat, doc, strlen(doc), "n.json", &err));
    }
    ASSERT_EQ((size_t)FIRC_STRATEGY_MAX_ENTRIES, firc_strategy_catalog_count(cat));
    const char *extra =
        "{\"format\":\"firc.strategy/v1\",\"engine\":\"desync2\","
        "\"metadata\":{\"name\":\"N33\"},\"assets\":{},"
        "\"definition\":{\"schema\":\"desync2/v1\",\"profiles\":[{\"network\":\"tcp\","
        "\"stages\":[{\"kind\":\"split\",\"pos\":\"33\"}]}]}}";
    ASSERT_EQ(FIRC_ERR_LIMIT,
              firc_strategy_catalog_add_d2_json(cat, extra, strlen(extra), "n33.json", &err));
    ASSERT(strstr(err.why, "32") != NULL || strstr(err.why, "documents") != NULL);
    ASSERT_EQ((size_t)FIRC_STRATEGY_MAX_ENTRIES, firc_strategy_catalog_count(cat));
    firc_strategy_catalog_free(cat);
    PASS();
}

GREATEST_MAIN_DEFS();

int main(int argc, char **argv) {
    GREATEST_MAIN_BEGIN();
    RUN_TEST(builtin_d1_descriptors_are_complete_unique_and_golden);
    RUN_TEST(catalog_combines_builtin_and_external_without_duplication);
    RUN_TEST(catalog_rejects_tampered_d2_identity_and_integrity);
    RUN_TEST(protocol_applicability_helpers_do_not_conflate_udp_and_quic);
    RUN_TEST(catalog_enforces_document_and_entry_limits);
    GREATEST_MAIN_END();
}
