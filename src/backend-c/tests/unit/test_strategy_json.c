#include "greatest.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "firc/strategy.h"

#define M_MIN "{\"name\":\"Test\",\"tags\":[\"test\"]}"
#define A_NONE "{}"
#define D_SPLIT "{\"schema\":\"desync2/v1\",\"profiles\":[{\"network\":\"tcp\",\"stages\":[{\"kind\":\"split\",\"pos\":\"1,midsld\"}]}]}"

#define GOLDEN_SPLIT_ID "d2:576731815bd93a9821df09fdc2fe73c71bbe824e2cde85ef33ffba5d960039bd"
#define GOLDEN_COMPLEX_ID "d2:c6ed9109ad81b54cb223981db265c8ea1ea95b9eb5c30ab2aeeb136479baa063"

static const char COMPLEX_DOC[] =
    "{\n"
    "  \"format\": \"firc.strategy/v1\",\n"
    "  \"engine\": \"desync2\",\n"
    "  \"metadata\": {\"name\": \"Split test\", \"description\": \"minimal\", \"tags\": [\"test\",\"tcp\"]},\n"
    "  \"assets\": {\n"
    "    \"fake\": \"hex:1603010001\",\n"
    "    \"pat\": \"base64:AQID\"\n"
    "  },\n"
    "  \"definition\": {\n"
    "    \"schema\": \"desync2/v1\",\n"
    "    \"profiles\": [\n"
    "      {\n"
    "        \"network\": \"tcp\",\n"
    "        \"ports\": [\"443\", \"8000-8100\"],\n"
    "        \"payload\": [\"tls_client_hello\", \"http_req\"],\n"
    "        \"stages\": [\n"
    "          {\"kind\": \"tlsrec\", \"pos\": \"1,midsld\"},\n"
    "          {\"kind\": \"fake\", \"blob\": \"fake\", \"delay\": 5, \"repeats\": 2, \"tcp_ts\": -1000, \"tcp_seq\": 1000000, \"tcp_md5\": true},\n"
    "          {\"kind\": \"multidisorder\", \"pos\": \"sni+1,2,midsld\", \"blob\": \"fake\", \"seqovl\": 1, \"seqovl_pattern\": \"pat\", \"nodrop\": true}\n"
    "        ]\n"
    "      }\n"
    "    ]\n"
    "  }\n"
    "}\n";

static bool build_parts(char *buf, size_t cap, const char *meta, const char *assets,
                        const char *definition) {
    int n = snprintf(buf, cap,
                     "{\"format\":\"firc.strategy/v1\",\"engine\":\"desync2\","
                     "\"metadata\":%s,\"assets\":%s,\"definition\":%s}",
                     meta, assets, definition);
    return n > 0 && (size_t)n < cap;
}

static bool compile_ok(const char *doc, firc_d2_strategy_t **out) {
    firc_strategy_error_t err;
    firc_err_t r = firc_d2_strategy_compile(doc, strlen(doc), out, &err);
    if (r != FIRC_OK) {
        fprintf(stderr, "expected OK, got r=%d field=\"%s\" why=\"%s\"\n", (int)r, err.field, err.why);
        return false;
    }
    return true;
}

static bool refused(const char *doc, size_t len, const char *field_part, const char *why_part) {
    firc_d2_strategy_t *s = NULL;
    firc_strategy_error_t err;
    firc_err_t r = firc_d2_strategy_compile(doc, len, &s, &err);
    bool ok = r != FIRC_OK && s == NULL &&
              err.kind == FIRC_STRATEGY_ERROR_DOC_LIMIT &&
              (field_part == NULL || strstr(err.field, field_part) != NULL) &&
              (why_part == NULL || strstr(err.why, why_part) != NULL);
    if (!ok) {
        fprintf(stderr,
                "expected refusal kind=DOC_LIMIT (field~%s why~%s), got r=%d kind=%d field=\"%s\" why=\"%s\"\n",
                field_part != NULL ? field_part : "*", why_part != NULL ? why_part : "*", (int)r,
                (int)err.kind, err.field, err.why);
    }
    firc_d2_strategy_free(s);
    return ok;
}

static bool parts_refused(const char *meta, const char *assets, const char *definition,
                          const char *field_part, const char *why_part) {
    char buf[16384];
    if (!build_parts(buf, sizeof buf, meta, assets, definition)) { return false; }
    return refused(buf, strlen(buf), field_part, why_part);
}

static bool same_id_parts(const char *meta1, const char *assets1, const char *def1,
                          const char *meta2, const char *assets2, const char *def2) {
    char a[16384], b[16384];
    if (!build_parts(a, sizeof a, meta1, assets1, def1) ||
        !build_parts(b, sizeof b, meta2, assets2, def2)) {
        return false;
    }
    firc_d2_strategy_t *sa = NULL, *sb = NULL;
    if (!compile_ok(a, &sa) || !compile_ok(b, &sb)) {
        firc_d2_strategy_free(sa);
        firc_d2_strategy_free(sb);
        return false;
    }
    bool ok = strcmp(sa->id, sb->id) == 0 && sa->canonical_len == sb->canonical_len &&
              memcmp(sa->canonical, sb->canonical, sa->canonical_len) == 0;
    if (!ok) {
        fprintf(stderr, "IDs differ: %s vs %s\n", sa->id, sb->id);
    }
    firc_d2_strategy_free(sa);
    firc_d2_strategy_free(sb);
    return ok;
}

static bool ids_differ_parts(const char *meta1, const char *assets1, const char *def1,
                             const char *meta2, const char *assets2, const char *def2) {
    char a[16384], b[16384];
    if (!build_parts(a, sizeof a, meta1, assets1, def1) ||
        !build_parts(b, sizeof b, meta2, assets2, def2)) {
        return false;
    }
    firc_d2_strategy_t *sa = NULL, *sb = NULL;
    if (!compile_ok(a, &sa) || !compile_ok(b, &sb)) {
        firc_d2_strategy_free(sa);
        firc_d2_strategy_free(sb);
        return false;
    }
    bool ok = strcmp(sa->id, sb->id) != 0;
    firc_d2_strategy_free(sa);
    firc_d2_strategy_free(sb);
    return ok;
}

TEST minimal_document_compiles_to_typed_ir(void) {
    char buf[4096];
    ASSERT(build_parts(buf, sizeof buf, M_MIN, A_NONE, D_SPLIT));
    firc_d2_strategy_t *s = NULL;
    ASSERT(compile_ok(buf, &s));
    ASSERT_EQ(1u, s->n_tags);
    ASSERT_STR_EQ("Test", s->name);
    ASSERT_STR_EQ("", s->description);
    ASSERT_STR_EQ("test", s->tags[0]);
    ASSERT_EQ((uint32_t)FIRC_PROTO_TCP, s->protocols);
    ASSERT_EQ(67u, strlen(s->id));
    ASSERT(strncmp(s->id, "d2:", 3) == 0);
    char why[128] = "";
    ASSERT_EQ(FIRC_OK, firc_d2_strategy_verify(s, why, sizeof why));
    ASSERT_EQ((uint16_t)FIRC_D2_IR_ABI_VERSION, s->ir->abi_version);
    ASSERT_EQ((uint16_t)FIRC_D2_IR_SCHEMA_VERSION, s->ir->schema_version);
    ASSERT_EQ(1u, s->ir->profile_count);
    ASSERT_EQ(0u, s->ir->asset_count);
    ASSERT_EQ(0u, s->ir->asset_data_len);
    const firc_d2_profile_t *p = firc_d2_ir_profile(s->ir, 0);
    ASSERT(p != NULL);
    ASSERT_EQ((uint8_t)FIRC_D2_NET_TCP, p->network);
    ASSERT_EQ(1u, p->stage_count);
    ASSERT_EQ(0u, p->port_range_count);
    ASSERT_EQ((uint32_t)FIRC_D2_PAYLOAD_ALL, p->payload_mask);
    const firc_d2_stage_t *st = firc_d2_ir_stage(s->ir, 0, 0);
    ASSERT(st != NULL);
    ASSERT_EQ((uint8_t)FIRC_D2_OP_SPLIT, st->kind);
    ASSERT_EQ(0u, st->flags);
    ASSERT_EQ(1u, st->repeats);
    ASSERT_EQ(2u, st->pos_count);
    const firc_d2_pos_t *pos0 = firc_d2_ir_pos(s->ir, 0, 0, 0);
    const firc_d2_pos_t *pos1 = firc_d2_ir_pos(s->ir, 0, 0, 1);
    ASSERT(pos0 != NULL && pos1 != NULL);
    ASSERT_EQ((uint8_t)FIRC_D2_POS_NUM, pos0->base);
    ASSERT_EQ(1, pos0->value);
    ASSERT_EQ((uint8_t)FIRC_D2_POS_MIDSLD, pos1->base);
    ASSERT_EQ(0, pos1->value);
    ASSERT_EQ(-1, st->blob_asset);
    ASSERT_EQ(-1, st->pattern_asset);
    ASSERT_STR_EQ(GOLDEN_SPLIT_ID, s->id);
    firc_d2_strategy_free(s);
    PASS();
}

TEST golden_complex_id_is_stable(void) {
    firc_d2_strategy_t *s = NULL;
    ASSERT(compile_ok(COMPLEX_DOC, &s));
    ASSERT_STR_EQ(GOLDEN_COMPLEX_ID, s->id);
    ASSERT_EQ(2u, s->ir->asset_count);
    const firc_d2_profile_t *p = firc_d2_ir_profile(s->ir, 0);
    ASSERT(p != NULL);
    ASSERT_EQ(2u, p->port_range_count);
    const firc_d2_port_range_t *pr0 = firc_d2_ir_port(s->ir, 0, 0);
    const firc_d2_port_range_t *pr1 = firc_d2_ir_port(s->ir, 0, 1);
    ASSERT(pr0 != NULL && pr1 != NULL);
    ASSERT_EQ((uint16_t)443u, pr0->first);
    ASSERT_EQ((uint16_t)443u, pr0->last);
    ASSERT_EQ((uint16_t)8000u, pr1->first);
    ASSERT_EQ((uint16_t)8100u, pr1->last);
    ASSERT_EQ((uint32_t)(FIRC_D2_PAYLOAD_TLS_CLIENT_HELLO | FIRC_D2_PAYLOAD_HTTP_REQ),
              p->payload_mask);
    ASSERT_EQ(3u, p->stage_count);
    const firc_d2_stage_t *st0 = firc_d2_ir_stage(s->ir, 0, 0);
    const firc_d2_stage_t *st1 = firc_d2_ir_stage(s->ir, 0, 1);
    const firc_d2_stage_t *st2 = firc_d2_ir_stage(s->ir, 0, 2);
    ASSERT(st0 != NULL && st1 != NULL && st2 != NULL);
    ASSERT_EQ((uint8_t)FIRC_D2_OP_TLSREC, st0->kind);
    ASSERT_EQ((uint8_t)FIRC_D2_OP_FAKE, st1->kind);
    ASSERT_EQ((uint8_t)FIRC_D2_OP_MULTIDISORDER, st2->kind);
    ASSERT_EQ(2u, st1->repeats);
    ASSERT_EQ((uint16_t)5u, st1->delay_ms);
    ASSERT_EQ(-1000, st1->tcp_ts);
    ASSERT_EQ(1000000, st1->tcp_seq);
    ASSERT((st1->flags & FIRC_D2_STAGE_FLAG_TCP_MD5) != 0);
    ASSERT_EQ((uint16_t)1u, st2->seqovl);
    ASSERT((st2->flags & FIRC_D2_STAGE_FLAG_NODROP) != 0);
    ASSERT(st2->pattern_asset >= 0);
    firc_d2_strategy_free(s);
    PASS();
}

TEST canonicalization_ignores_formatting_metadata_and_names(void) {
    const char *def_a = "{\"profiles\":[{\"stages\":[{\"pos\":\"1,midsld\",\"kind\":\"split\"}],\"network\":\"tcp\"}],\"schema\":\"desync2/v1\"}";
    const char *def_b = "{\n  \"schema\": \"desync2/v1\",\n  \"profiles\": [\n    {\n      \"network\": \"tcp\",\n      \"stages\": [ { \"kind\": \"split\", \"pos\": \"1,midsld\" } ]\n    }\n  ]\n}";
    ASSERT(same_id_parts(M_MIN, A_NONE, def_a, M_MIN, A_NONE, def_b));
    ASSERT(same_id_parts(M_MIN, A_NONE, def_a,
                         "{\"name\":\"Renamed\",\"description\":\"other\",\"tags\":[\"x\",\"y\"]}",
                         A_NONE, def_a));

    const char *assets_a = "{\"blob\":\"hex:1603010001\",\"pattern\":\"base64:AQID\"}";
    const char *assets_b = "{\"otherBlob\":\"base64:FgMBAAE=\",\"otherPattern\":\"hex:010203\"}";
    const char *def_assets_a =
        "{\"schema\":\"desync2/v1\",\"profiles\":[{\"network\":\"tcp\",\"stages\":["
        "{\"kind\":\"fake\",\"blob\":\"blob\"},"
        "{\"kind\":\"multisplit\",\"pos\":\"1,midsld\",\"blob\":\"blob\",\"seqovl\":2,\"seqovl_pattern\":\"pattern\"}]}]}";
    const char *def_assets_b =
        "{\"schema\":\"desync2/v1\",\"profiles\":[{\"network\":\"tcp\",\"stages\":["
        "{\"kind\":\"fake\",\"blob\":\"otherBlob\"},"
        "{\"kind\":\"multisplit\",\"pos\":\"1,midsld\",\"blob\":\"otherBlob\",\"seqovl\":2,\"seqovl_pattern\":\"otherPattern\"}]}]}";
    ASSERT(same_id_parts(M_MIN, assets_a, def_assets_a, M_MIN, assets_b, def_assets_b));
    /* Extra unreferenced, invalid-if-used assets still validate but do not affect the ID. */
    const char *assets_extra = "{\"blob\":\"hex:1603010001\",\"pattern\":\"base64:AQID\",\"unused\":\"hex:ff\"}";
    ASSERT(same_id_parts(M_MIN, assets_a, def_assets_a, M_MIN, assets_extra, def_assets_a));

    /* Position order, duplicate tokens, sni/host alias. */
    const char *def_pos_a =
        "{\"schema\":\"desync2/v1\",\"profiles\":[{\"network\":\"tcp\",\"stages\":["
        "{\"kind\":\"multisplit\",\"pos\":\"midsld,sni+1,2,host+1,2\"}]}]}";
    const char *def_pos_b =
        "{\"schema\":\"desync2/v1\",\"profiles\":[{\"network\":\"tcp\",\"stages\":["
        "{\"kind\":\"multisplit\",\"pos\":\"2,midsld,sni+1\"}]}]}";
    ASSERT(same_id_parts(M_MIN, A_NONE, def_pos_a, M_MIN, A_NONE, def_pos_b));

    /* Ports union order/merge/all-port normalization, payload order. */
    const char *def_ports_ok_a =
        "{\"schema\":\"desync2/v1\",\"profiles\":[{\"network\":\"tcp\",\"ports\":[\"8100-8105\",\"443\",\"8000-8002\",\"8003-8100\"],\"payload\":[\"http_req\",\"tls_client_hello\"],\"stages\":[{\"kind\":\"split\",\"pos\":\"1\"}]}]}";
    const char *def_ports_ok_b =
        "{\"schema\":\"desync2/v1\",\"profiles\":[{\"network\":\"tcp\",\"ports\":[\"443\",\"8000-8105\"],\"payload\":[\"tls_client_hello\",\"http_req\"],\"stages\":[{\"kind\":\"split\",\"pos\":\"1\"}]}]}";
    ASSERT(same_id_parts(M_MIN, A_NONE, def_ports_ok_a, M_MIN, A_NONE, def_ports_ok_b));
    const char *def_all_a = "{\"schema\":\"desync2/v1\",\"profiles\":[{\"network\":\"tcp\",\"ports\":[\"1-65535\"],\"payload\":[\"all\"],\"stages\":[{\"kind\":\"split\",\"pos\":\"1\"}]}]}";
    const char *def_all_b = "{\"schema\":\"desync2/v1\",\"profiles\":[{\"network\":\"tcp\",\"stages\":[{\"kind\":\"split\",\"pos\":\"1\"}]}]}";
    ASSERT(same_id_parts(M_MIN, A_NONE, def_all_a, M_MIN, A_NONE, def_all_b));

    /* Defaults and repeats=0/1 normalization. */
    const char *def_def_a =
        "{\"schema\":\"desync2/v1\",\"profiles\":[{\"network\":\"tcp\",\"stages\":["
        "{\"kind\":\"fake\",\"blob\":\"b\",\"repeats\":0,\"delay\":0,\"tcp_seq\":0,\"tcp_ts\":0,\"tcp_md5\":false}]}]}";
    const char *def_def_b =
        "{\"schema\":\"desync2/v1\",\"profiles\":[{\"network\":\"tcp\",\"stages\":["
        "{\"kind\":\"fake\",\"blob\":\"b\",\"repeats\":1}]}]}";
    ASSERT(same_id_parts(M_MIN, "{\"b\":\"hex:00\"}", def_def_a, M_MIN, "{\"b\":\"hex:00\"}", def_def_b));
    PASS();
}

TEST canonicalization_tracks_semantics(void) {
    const char *def_split = "{\"schema\":\"desync2/v1\",\"profiles\":[{\"network\":\"tcp\",\"stages\":[{\"kind\":\"split\",\"pos\":\"1\"}]}]}";
    const char *def_split2 = "{\"schema\":\"desync2/v1\",\"profiles\":[{\"network\":\"tcp\",\"stages\":[{\"kind\":\"split\",\"pos\":\"2\"}]}]}";
    ASSERT(ids_differ_parts(M_MIN, A_NONE, def_split, M_MIN, A_NONE, def_split2));

    const char *def_stage_a = "{\"schema\":\"desync2/v1\",\"profiles\":[{\"network\":\"tcp\",\"stages\":[{\"kind\":\"fake\",\"blob\":\"b\"},{\"kind\":\"split\",\"pos\":\"1\"}]}]}";
    const char *def_stage_b = "{\"schema\":\"desync2/v1\",\"profiles\":[{\"network\":\"tcp\",\"stages\":[{\"kind\":\"fake\",\"blob\":\"b\",\"repeats\":2},{\"kind\":\"split\",\"pos\":\"1\"}]}]}";
    ASSERT(ids_differ_parts(M_MIN, "{\"b\":\"hex:00\"}", def_stage_a, M_MIN, "{\"b\":\"hex:00\"}", def_stage_b));
    ASSERT(ids_differ_parts(M_MIN, "{\"b\":\"hex:00\"}", def_stage_a, M_MIN, "{\"b\":\"hex:01\"}", def_stage_a));

    const char *def_prof_a = "{\"schema\":\"desync2/v1\",\"profiles\":[{\"network\":\"tcp\",\"ports\":[\"443\"],\"stages\":[{\"kind\":\"split\",\"pos\":\"1\"}]}]}";
    const char *def_prof_b = "{\"schema\":\"desync2/v1\",\"profiles\":[{\"network\":\"tcp\",\"ports\":[\"444\"],\"stages\":[{\"kind\":\"split\",\"pos\":\"1\"}]}]}";
    ASSERT(ids_differ_parts(M_MIN, A_NONE, def_prof_a, M_MIN, A_NONE, def_prof_b));
    const char *def_two = "{\"schema\":\"desync2/v1\",\"profiles\":[{\"network\":\"tcp\",\"stages\":[{\"kind\":\"split\",\"pos\":\"1\"}]},{\"network\":\"tcp\",\"stages\":[{\"kind\":\"split\",\"pos\":\"2\"}]}]}";
    const char *def_two_swapped = "{\"schema\":\"desync2/v1\",\"profiles\":[{\"network\":\"tcp\",\"stages\":[{\"kind\":\"split\",\"pos\":\"2\"}]},{\"network\":\"tcp\",\"stages\":[{\"kind\":\"split\",\"pos\":\"1\"}]}]}";
    ASSERT(ids_differ_parts(M_MIN, A_NONE, def_two, M_MIN, A_NONE, def_two_swapped));
    PASS();
}

TEST schemas_and_names_are_strict(void) {
    char buf[4096];
    ASSERT(build_parts(buf, sizeof buf, M_MIN, A_NONE, D_SPLIT));
    ASSERT(refused(buf, strlen(buf) - 1, "document", "invalid JSON"));
    ASSERT(refused("[]", 2, "document", "must be a JSON object"));
    ASSERT(refused("", 0, "document", "empty"));
    const char *trailing = "{\"format\":\"firc.strategy/v1\"} x";
    ASSERT(refused(trailing, strlen(trailing), NULL, NULL));
    const char *two_vals = "{\"format\":\"firc.strategy/v1\"}{\"format\":\"firc.strategy/v1\"}";
    ASSERT(refused(two_vals, strlen(two_vals), NULL, NULL));
    const char *bom = "\xef\xbb\xbf{\"format\":\"firc.strategy/v1\"}";
    ASSERT(refused(bom, strlen(bom), "document", "BOM"));
    const char *empty_profiles = "{\"format\":\"firc.strategy/v1\",\"engine\":\"desync2\",\"metadata\":{\"name\":\"T\"},\"assets\":{},\"definition\":{\"schema\":\"desync2/v1\",\"profiles\":[]}}";
    ASSERT(refused(empty_profiles, strlen(empty_profiles), "definition.profiles", NULL));
    const char *dup_top = "{\"format\":\"firc.strategy/v1\",\"format\":\"firc.strategy/v1\",\"engine\":\"desync2\",\"metadata\":{\"name\":\"T\"},\"assets\":{},\"definition\":{\"schema\":\"desync2/v1\",\"profiles\":[{\"network\":\"tcp\",\"stages\":[{\"kind\":\"split\",\"pos\":\"1\"}]}]}}";
    ASSERT(refused(dup_top, strlen(dup_top), "document", "duplicate"));
    const char *dup_stage = "{\"format\":\"firc.strategy/v1\",\"engine\":\"desync2\",\"metadata\":{\"name\":\"T\"},\"assets\":{},\"definition\":{\"schema\":\"desync2/v1\",\"profiles\":[{\"network\":\"tcp\",\"stages\":[{\"kind\":\"split\",\"kind\":\"split\",\"pos\":\"1\"}]}]}}";
    ASSERT(refused(dup_stage, strlen(dup_stage), "definition.profiles[0].stages[0]", "duplicate"));

    /* Missing top-level fields. */
    ASSERT(parts_refused("{}", A_NONE, D_SPLIT, "metadata", NULL));
    ASSERT(parts_refused("{\"description\":\"x\"}", A_NONE, D_SPLIT, "metadata.name", "required"));
    ASSERT(parts_refused("{\"name\":\"\"}", A_NONE, D_SPLIT, "metadata.name", "empty"));
    ASSERT(parts_refused("{\"name\":null}", A_NONE, D_SPLIT, "metadata", "null"));
    ASSERT(parts_refused("{\"name\":5}", A_NONE, D_SPLIT, "metadata.name", "string"));
    ASSERT(parts_refused("{\"name\":\"T\",\"Name\":\"T\"}", A_NONE, D_SPLIT, "metadata", "unknown field"));
    ASSERT(parts_refused("{\"name\":\"T\",\"name\":\"T\"}", A_NONE, D_SPLIT, "metadata", "duplicate"));
    ASSERT(parts_refused("{\"name\":\"T\",\"description\":null}", A_NONE, D_SPLIT, "metadata", "null"));
    ASSERT(parts_refused("{\"name\":\"T\",\"tags\":\"x\"}", A_NONE, D_SPLIT, "metadata.tags", "array"));
    ASSERT(parts_refused("{\"name\":\"T\",\"tags\":[1]}", A_NONE, D_SPLIT, "metadata.tags[0]", "string"));
    ASSERT(parts_refused("{\"name\":\"T\",\"tags\":[\"a\",\"a\"]}", A_NONE, D_SPLIT, "metadata.tags[1]", "duplicate"));
    ASSERT(parts_refused("{\"name\":\"T\",\"tags\":[\"a\\u0000b\"]}", A_NONE, D_SPLIT, "document", "NUL"));
    ASSERT(parts_refused("{\"name\":\"T\",\"tags\":[\"a\\nb\"]}", A_NONE, D_SPLIT, "metadata.tags[0]", "control"));
    ASSERT(parts_refused("{\"name\":\"T\",\"tags\":[\"a\\u007fb\"]}", A_NONE, D_SPLIT, "metadata.tags[0]", "control"));

    /* Definition/schema/network/profile/stage strictness. */
    ASSERT(parts_refused(M_MIN, A_NONE, "{\"schema\":\"desync2/v1\"}", "definition.profiles", "required"));
    ASSERT(parts_refused(M_MIN, A_NONE, "{\"schema\":\"desync2/v2\",\"profiles\":[{\"network\":\"tcp\",\"stages\":[{\"kind\":\"split\",\"pos\":\"1\"}]}]}", "definition.schema", "must be"));
    ASSERT(parts_refused(M_MIN, A_NONE, "{\"schema\":\"desync2/v1\",\"profiles\":[],\"extra\":1}", "definition", "unknown field"));
    ASSERT(parts_refused(M_MIN, A_NONE, "{\"Schema\":\"desync2/v1\",\"profiles\":[]}", "definition", "unknown field"));
    ASSERT(parts_refused(M_MIN, A_NONE, "{\"schema\":\"desync2/v1\",\"profiles\":[{\"network\":\"tcp\",\"stages\":[{\"kind\":\"split\",\"pos\":\"1\"}]}],\"profiles\":[]}", "definition", "duplicate"));
    ASSERT(parts_refused(M_MIN, A_NONE, "{\"schema\":\"desync2/v1\",\"profiles\":[]}", "definition.profiles", "1..32"));
    ASSERT(parts_refused(M_MIN, A_NONE, "{\"schema\":\"desync2/v1\",\"profiles\":[null]}", "definition.profiles[0]", "object"));
    ASSERT(parts_refused(M_MIN, A_NONE, "{\"schema\":\"desync2/v1\",\"profiles\":[{\"network\":\"udp\",\"stages\":[{\"kind\":\"split\",\"pos\":\"1\"}]}]}", "definition.profiles[0].network", "unsupported"));
    ASSERT(parts_refused(M_MIN, A_NONE, "{\"schema\":\"desync2/v1\",\"profiles\":[{\"network\":\"tcp\",\"out_range\":\"1:2\",\"stages\":[{\"kind\":\"split\",\"pos\":\"1\"}]}]}", "definition.profiles[0]", "unknown field"));
    ASSERT(parts_refused(M_MIN, A_NONE, "{\"schema\":\"desync2/v1\",\"profiles\":[{\"network\":\"tcp\",\"stages\":[]}]}", "definition.profiles[0].stages", "1..16"));
    ASSERT(parts_refused(M_MIN, A_NONE, "{\"schema\":\"desync2/v1\",\"profiles\":[{\"network\":\"tcp\",\"stages\":[null]}]}", "definition.profiles[0].stages[0]", "object"));
    ASSERT(parts_refused(M_MIN, A_NONE, "{\"schema\":\"desync2/v1\",\"profiles\":[{\"network\":\"tcp\",\"stages\":[{\"kind\":\"nope\",\"pos\":\"1\"}]}]}", "definition.profiles[0].stages[0].kind", "unsupported"));
    ASSERT(parts_refused(M_MIN, A_NONE, "{\"schema\":\"desync2/v1\",\"profiles\":[{\"network\":\"tcp\",\"stages\":[{\"pos\":\"1\"}]}]}", "definition.profiles[0].stages[0]", "kind"));
    ASSERT(parts_refused(M_MIN, A_NONE, "{\"schema\":\"desync2/v1\",\"profiles\":[{\"network\":\"tcp\",\"stages\":[{\"kind\":\"split\",\"pos\":\"1\"},{\"kind\":\"split\",\"pos\":\"2\"}]}]}", "definition.profiles[0].stages[0]", "last"));
    ASSERT(parts_refused(M_MIN, A_NONE, "{\"schema\":\"desync2/v1\",\"profiles\":[{\"network\":\"tcp\",\"stages\":[{\"kind\":\"multisplit\",\"pos\":\"1\"},{\"kind\":\"tlsrec\",\"pos\":\"1\"}]}]}", "definition.profiles[0].stages[1]", "first"));

    /* Kind-specific required/allowed fields. */
    ASSERT(parts_refused(M_MIN, A_NONE, "{\"schema\":\"desync2/v1\",\"profiles\":[{\"network\":\"tcp\",\"stages\":[{\"kind\":\"fake\"}]}]}", "definition.profiles[0].stages[0].blob", "required"));
    ASSERT(parts_refused(M_MIN, "{\"b\":\"hex:00\"}", "{\"schema\":\"desync2/v1\",\"profiles\":[{\"network\":\"tcp\",\"stages\":[{\"kind\":\"fake\",\"blob\":\"b\",\"pos\":\"1\"}]}]}", "definition.profiles[0].stages[0]", "unknown field"));
    ASSERT(parts_refused(M_MIN, "{\"b\":\"hex:00\"}", "{\"schema\":\"desync2/v1\",\"profiles\":[{\"network\":\"tcp\",\"stages\":[{\"kind\":\"fake\",\"blob\":\"b\",\"nodrop\":true}]}]}", "definition.profiles[0].stages[0]", "unknown field"));
    ASSERT(parts_refused(M_MIN, "{\"b\":\"hex:00\"}", "{\"schema\":\"desync2/v1\",\"profiles\":[{\"network\":\"tcp\",\"stages\":[{\"kind\":\"split\",\"pos\":\"1\",\"blob\":\"b\"}]}]}", "definition.profiles[0].stages[0]", "unknown field"));
    ASSERT(parts_refused(M_MIN, A_NONE, "{\"schema\":\"desync2/v1\",\"profiles\":[{\"network\":\"tcp\",\"stages\":[{\"kind\":\"split\"}]}]}", "definition.profiles[0].stages[0].pos", "required"));
    ASSERT(parts_refused(M_MIN, A_NONE, "{\"schema\":\"desync2/v1\",\"profiles\":[{\"network\":\"tcp\",\"stages\":[{\"kind\":\"split\",\"pos\":\"1\",\"repeats\":2}]}]}", "definition.profiles[0].stages[0]", "unknown field"));
    ASSERT(parts_refused(M_MIN, A_NONE, "{\"schema\":\"desync2/v1\",\"profiles\":[{\"network\":\"tcp\",\"stages\":[{\"kind\":\"split\",\"pos\":\"1\",\"tcp_seq\":1}]}]}", "definition.profiles[0].stages[0]", "unknown field"));
    ASSERT(parts_refused(M_MIN, A_NONE, "{\"schema\":\"desync2/v1\",\"profiles\":[{\"network\":\"tcp\",\"stages\":[{\"kind\":\"tlsrec\",\"pos\":\"1\",\"delay\":1}]}]}", "definition.profiles[0].stages[0]", "unknown field"));
    ASSERT(parts_refused(M_MIN, A_NONE, "{\"schema\":\"desync2/v1\",\"profiles\":[{\"network\":\"tcp\",\"stages\":[{\"kind\":\"multisplit\",\"pos\":\"1\",\"seqovl_pattern\":\"x\"}]}]}", NULL, "seqovl_pattern"));
    ASSERT(parts_refused(M_MIN, A_NONE, "{\"schema\":\"desync2/v1\",\"profiles\":[{\"network\":\"tcp\",\"stages\":[{\"kind\":\"multisplit\"}]}]}", "definition.profiles[0].stages[0].pos", "required"));
    ASSERT(parts_refused(M_MIN, A_NONE, "{\"schema\":\"desync2/v1\",\"profiles\":[{\"network\":\"tcp\",\"stages\":[{\"kind\":\"multisplit\",\"pos\":\"1\",\"blob\":\"missing\"}]}]}", NULL, "unknown asset"));
    ASSERT(parts_refused(M_MIN, A_NONE, "{\"schema\":\"desync2/v1\",\"profiles\":[{\"network\":\"tcp\",\"stages\":[{\"kind\":\"multisplit\",\"pos\":\"1\",\"bogus\":1}]}]}", "definition.profiles[0].stages[0]", "unknown field"));
    ASSERT(parts_refused(M_MIN, A_NONE, "{\"schema\":\"desync2/v1\",\"profiles\":[{\"network\":\"tcp\",\"stages\":[{\"kind\":\"multisplit\",\"pos\":\"0\"}]}]}", "definition.profiles[0].stages[0].pos", "invalid position"));
    ASSERT(parts_refused(M_MIN, A_NONE, "{\"schema\":\"desync2/v1\",\"profiles\":[{\"network\":\"tcp\",\"stages\":[{\"kind\":\"multisplit\",\"pos\":\"1,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17\"}]}]}", "definition.profiles[0].stages[0].pos", "more than"));
    ASSERT(parts_refused(M_MIN, A_NONE, "{\"schema\":\"desync2/v1\",\"profiles\":[{\"network\":\"tcp\",\"stages\":[{\"kind\":\"multisplit\",\"pos\":\"1,\"}]}]}", "definition.profiles[0].stages[0].pos", "trailing"));
    ASSERT(parts_refused(M_MIN, A_NONE, "{\"schema\":\"desync2/v1\",\"profiles\":[{\"network\":\"tcp\",\"stages\":[{\"kind\":\"multisplit\",\"pos\":\"sni+0\"}]}]}", "definition.profiles[0].stages[0].pos", "invalid position"));
    ASSERT(parts_refused(M_MIN, A_NONE, "{\"schema\":\"desync2/v1\",\"profiles\":[{\"network\":\"tcp\",\"stages\":[{\"kind\":\"multisplit\",\"pos\":\"65536\"}]}]}", "definition.profiles[0].stages[0].pos", "invalid position"));
    ASSERT(parts_refused(M_MIN, A_NONE, "{\"schema\":\"desync2/v1\",\"profiles\":[{\"network\":\"tcp\",\"stages\":[{\"kind\":\"multisplit\",\"pos\":\"sni-65536\"}]}]}", "definition.profiles[0].stages[0].pos", "invalid position"));
    ASSERT(parts_refused(M_MIN, A_NONE, "{\"schema\":\"desync2/v1\",\"profiles\":[{\"network\":\"tcp\",\"stages\":[{\"kind\":\"multisplit\",\"pos\":\"1\",\"KIND\":\"multisplit\"}]}]}", "definition.profiles[0].stages[0]", "unknown field"));
    PASS();
}

#define NUM_DEF_FMT \
    "{\"schema\":\"desync2/v1\",\"profiles\":[{\"network\":\"tcp\",\"stages\":[" \
    "{\"kind\":\"fake\",\"blob\":\"b\",\"delay\":%s,\"repeats\":%s,\"tcp_seq\":%s,\"tcp_ts\":%s}]}]}"

TEST numbers_and_bounds_are_exact(void) {
    char def[512];
    char buf[4096];
    const char *assets = "{\"b\":\"hex:00\"}";
    static const struct { const char *num; const char *why; } bad_num[] = {
        {"1.0", "integers"}, {"1e2", "integers"}, {"1E2", "integers"},
        {"-0", "zero"}, {"0.0", "integers"}, {"01", "zero"},
        {"+1", "invalid JSON"}, {"-01", "zero"}
    };
    for (size_t i = 0; i < sizeof bad_num / sizeof bad_num[0]; i++) {
        snprintf(def, sizeof def, NUM_DEF_FMT, bad_num[i].num, "1", "0", "0");
        char full[4096];
        if (!build_parts(full, sizeof full, M_MIN, assets, def)) { FAIL(); }
        ASSERTm(bad_num[i].num, refused(full, strlen(full), "document", bad_num[i].why));
    }
    snprintf(def, sizeof def, NUM_DEF_FMT, "-1", "1", "0", "0");
    ASSERT(parts_refused(M_MIN, assets, def, "delay", "range"));
    snprintf(def, sizeof def, NUM_DEF_FMT, "10001", "1", "0", "0");
    ASSERT(parts_refused(M_MIN, assets, def, "delay", "range"));
    snprintf(def, sizeof def, NUM_DEF_FMT, "0", "-1", "0", "0");
    ASSERT(parts_refused(M_MIN, assets, def, "repeats", "range"));
    snprintf(def, sizeof def, NUM_DEF_FMT, "0", "17", "0", "0");
    ASSERT(parts_refused(M_MIN, assets, def, "repeats", "range"));
    snprintf(def, sizeof def, NUM_DEF_FMT, "0", "1", "2147483648", "0");
    ASSERT(parts_refused(M_MIN, assets, def, "tcp_seq", "range"));
    snprintf(def, sizeof def, NUM_DEF_FMT, "0", "1", "-2147483649", "0");
    ASSERT(parts_refused(M_MIN, assets, def, "tcp_seq", "range"));
    snprintf(def, sizeof def, NUM_DEF_FMT, "0", "1", "0", "2147483648");
    ASSERT(parts_refused(M_MIN, assets, def, "tcp_ts", "range"));
    snprintf(def, sizeof def, NUM_DEF_FMT, "0", "1", "0", "-2147483649");
    ASSERT(parts_refused(M_MIN, assets, def, "tcp_ts", "range"));
    snprintf(def, sizeof def, NUM_DEF_FMT, "0", "1", "999999999999999999999999999999", "0");
    ASSERT(parts_refused(M_MIN, assets, def, "tcp_seq", "range"));
    snprintf(def, sizeof def, NUM_DEF_FMT, "0", "1", "9007199254740993", "0");
    ASSERT(parts_refused(M_MIN, assets, def, "tcp_seq", "range"));

    snprintf(def, sizeof def, NUM_DEF_FMT, "10000", "16", "-2147483648", "2147483647");
    if (!build_parts(buf, sizeof buf, M_MIN, assets, def)) { FAIL(); }
    firc_d2_strategy_t *s = NULL;
    ASSERT(compile_ok(buf, &s));
    const firc_d2_stage_t *bst = firc_d2_ir_stage(s->ir, 0, 0);
    ASSERT(bst != NULL);
    ASSERT_EQ((uint16_t)10000u, bst->delay_ms);
    ASSERT_EQ((uint8_t)16u, bst->repeats);
    ASSERT_EQ(INT32_MIN, bst->tcp_seq);
    ASSERT_EQ(INT32_MAX, bst->tcp_ts);
    firc_d2_strategy_free(s);

    /* seqovl and port boundaries */
    const char *def_seq =
        "{\"schema\":\"desync2/v1\",\"profiles\":[{\"network\":\"tcp\",\"stages\":["
        "{\"kind\":\"multisplit\",\"pos\":\"1\",\"seqovl\":65535}]}]}";
    if (!build_parts(buf, sizeof buf, M_MIN, A_NONE, def_seq)) { FAIL(); }
    ASSERT(compile_ok(buf, &s));
    const firc_d2_stage_t *sst = firc_d2_ir_stage(s->ir, 0, 0);
    ASSERT(sst != NULL);
    ASSERT_EQ((uint16_t)65535u, sst->seqovl);
    firc_d2_strategy_free(s);
    const char *def_seq_bad =
        "{\"schema\":\"desync2/v1\",\"profiles\":[{\"network\":\"tcp\",\"stages\":["
        "{\"kind\":\"multisplit\",\"pos\":\"1\",\"seqovl\":65536}]}]}";
    ASSERT(parts_refused(M_MIN, A_NONE, def_seq_bad, "seqovl", "range"));
    const char *def_port_bad =
        "{\"schema\":\"desync2/v1\",\"profiles\":[{\"network\":\"tcp\",\"ports\":[\"0\"],\"stages\":[{\"kind\":\"split\",\"pos\":\"1\"}]}]}";
    ASSERT(parts_refused(M_MIN, A_NONE, def_port_bad, "ports", "invalid port"));
    const char *def_port_bad2 =
        "{\"schema\":\"desync2/v1\",\"profiles\":[{\"network\":\"tcp\",\"ports\":[\"65536\"],\"stages\":[{\"kind\":\"split\",\"pos\":\"1\"}]}]}";
    ASSERT(parts_refused(M_MIN, A_NONE, def_port_bad2, "ports", "invalid port"));
    const char *def_port_bad3 =
        "{\"schema\":\"desync2/v1\",\"profiles\":[{\"network\":\"tcp\",\"ports\":[\"0443\"],\"stages\":[{\"kind\":\"split\",\"pos\":\"1\"}]}]}";
    ASSERT(parts_refused(M_MIN, A_NONE, def_port_bad3, "ports", "invalid port"));
    const char *def_port_bad4 =
        "{\"schema\":\"desync2/v1\",\"profiles\":[{\"network\":\"tcp\",\"ports\":[\"443-400\"],\"stages\":[{\"kind\":\"split\",\"pos\":\"1\"}]}]}";
    ASSERT(parts_refused(M_MIN, A_NONE, def_port_bad4, "ports", "invalid port"));
    const char *def_payload_bad =
        "{\"schema\":\"desync2/v1\",\"profiles\":[{\"network\":\"tcp\",\"payload\":[\"all\",\"http_req\"],\"stages\":[{\"kind\":\"split\",\"pos\":\"1\"}]}]}";
    ASSERT(parts_refused(M_MIN, A_NONE, def_payload_bad, "payload", "combined"));
    const char *def_payload_dup =
        "{\"schema\":\"desync2/v1\",\"profiles\":[{\"network\":\"tcp\",\"payload\":[\"http_req\",\"http_req\"],\"stages\":[{\"kind\":\"split\",\"pos\":\"1\"}]}]}";
    ASSERT(parts_refused(M_MIN, A_NONE, def_payload_dup, "payload", "duplicate"));
    PASS();
}

TEST escaped_nul_case_and_unicode_attacks_are_refused(void) {
    ASSERT(parts_refused("{\"name\":\"a\\u0000b\"}", A_NONE, D_SPLIT, "document", "NUL"));
    ASSERT(parts_refused("{\"name\":\"T\",\"desc\\u0000ription\":\"x\"}", A_NONE, D_SPLIT, "document", "NUL"));
    /* Escaped 'name' decodes to the same key and is caught as a duplicate. */
    ASSERT(parts_refused("{\"name\":\"T\",\"\\u006eame\":\"T\"}", A_NONE, D_SPLIT, "metadata", "duplicate"));
    ASSERT(parts_refused("{\"name\":\"T\"}", "{\"a\\u0000b\":\"hex:00\"}", D_SPLIT, "document", "NUL"));
    const char *def_nul =
        "{\"schema\":\"desync2/v1\",\"profiles\":[{\"network\":\"tcp\",\"stages\":[{\"kind\":\"multisplit\",\"pos\":\"\\u0000\"}]}]}";
    ASSERT(parts_refused(M_MIN, A_NONE, def_nul, "document", "NUL"));
    ASSERT(parts_refused("{\"name\":\"T\",\"description\":\"\\uD800\"}", A_NONE, D_SPLIT, NULL, NULL));
    ASSERT(parts_refused("{\"name\":\"T\",\"description\":\"\\uDC00\"}", A_NONE, D_SPLIT, NULL, NULL));
    ASSERT(parts_refused("{\"name\":\"T\",\"description\":\"a\\u007fb\"}", A_NONE, D_SPLIT, "metadata.description", "control"));
    /* Valid BMP unicode in metadata is accepted. */
    char buf[4096];
    ASSERT(build_parts(buf, sizeof buf, "{\"name\":\"\\u00ff\"}", A_NONE, D_SPLIT));
    firc_d2_strategy_t *s = NULL;
    ASSERT(compile_ok(buf, &s));
    firc_d2_strategy_free(s);
    PASS();
}

TEST syntax_and_size_limits_are_enforced(void) {
    char buf[4096];
    ASSERT(build_parts(buf, sizeof buf, M_MIN, A_NONE, D_SPLIT));
    size_t n = strlen(buf);
    /* Embedded NUL in the supplied byte range. */
    char with_nul[4096];
    memcpy(with_nul, buf, n);
    with_nul[n] = '\0';
    ASSERT(refused(with_nul, n + 1, "document", "NUL"));
    /* Invalid UTF-8 byte in the input. */
    char bad_utf8[4096];
    memcpy(bad_utf8, buf, n);
    bad_utf8[n] = '\0';
    bad_utf8[1] = (char)0xff;
    ASSERT(refused(bad_utf8, n, "document", "UTF-8"));
    /* Raw control in a JSON string. */
    const char *raw_ctl = "{\"format\":\"firc.strategy/v1\",\"engine\":\"desync2\",\"metadata\":{\"name\":\"a\x01" "b\"},\"assets\":{},\"definition\":{\"schema\":\"desync2/v1\",\"profiles\":[{\"network\":\"tcp\",\"stages\":[{\"kind\":\"split\",\"pos\":\"1\"}]}]}}";
    ASSERT(refused(raw_ctl, strlen(raw_ctl), "document", "control"));
    const char *comment1 = "{\"format\":\"firc.strategy/v1\" /*x*/}";
    ASSERT(refused(comment1, strlen(comment1), "document", "comments"));
    const char *comment2 = "{\"format\":\"firc.strategy/v1\" //x\n}";
    ASSERT(refused(comment2, strlen(comment2), "document", "comments"));
    /* Nesting deeper than the pre-scan limit (cJSON itself is never reached). */
    char deep[256];
    size_t p = 0;
    deep[p++] = '{';
    deep[p++] = '"';
    memcpy(deep + p, "x", 1); p++;
    deep[p++] = '"'; deep[p++] = ':';
    for (int i = 0; i < 40; i++) { deep[p++] = '['; }
    deep[p++] = '0';
    for (int i = 0; i < 40; i++) { deep[p++] = ']'; }
    deep[p++] = '}'; deep[p] = '\0';
    ASSERT(refused(deep, p, "document", "nesting"));
    /* Input length limit. */
    size_t big_len = FIRC_STRATEGY_SERIALIZED_MAX_BYTES + 1u;
    char *big = malloc(big_len);
    ASSERT(big != NULL);
    memset(big, ' ', big_len);
    ASSERT(refused(big, big_len, "document", "exceeds"));
    free(big);
    /* >32 nested objects also rejected before parse. */
    PASS();
}

TEST assets_are_strict_and_self_contained(void) {
    const char *def_fake = "{\"schema\":\"desync2/v1\",\"profiles\":[{\"network\":\"tcp\",\"stages\":[{\"kind\":\"fake\",\"blob\":\"b\"}]}]}";
    ASSERT(parts_refused(M_MIN, "[]", def_fake, "assets", "object"));
    ASSERT(parts_refused(M_MIN, "{\"b\":null}", def_fake, "assets", "null"));
    ASSERT(parts_refused(M_MIN, "{\"b\":5}", def_fake, "assets.b", "string"));
    ASSERT(parts_refused(M_MIN, "{\"b\":\"/etc/passwd\"}", def_fake, "assets.b", "paths"));
    ASSERT(parts_refused(M_MIN, "{\"b\":\"file:less\"}", def_fake, "assets.b", "self-contained"));
    ASSERT(parts_refused(M_MIN, "{\"b\":\"hex:\"}", def_fake, "assets.b", "hex"));
    ASSERT(parts_refused(M_MIN, "{\"b\":\"hex:0\"}", def_fake, "assets.b", "hex"));
    ASSERT(parts_refused(M_MIN, "{\"b\":\"hex:zz\"}", def_fake, "assets.b", "hex"));
    ASSERT(parts_refused(M_MIN, "{\"b\":\"base64:\"}", def_fake, "assets.b", "base64"));
    ASSERT(parts_refused(M_MIN, "{\"b\":\"base64:!!!!\"}", def_fake, "assets.b", "base64"));
    ASSERT(parts_refused(M_MIN, "{\"b\":\"base64:AB==\"}", def_fake, "assets.b", "canonical"));
    /* Valid same bytes in both encodings. */
    ASSERT(same_id_parts(M_MIN, "{\"b\":\"hex:010203\"}", def_fake, M_MIN, "{\"b\":\"base64:AQID\"}", def_fake));
    /* Duplicate asset keys and invalid names. */
    ASSERT(parts_refused(M_MIN, "{\"b\":\"hex:00\",\"b\":\"hex:01\"}", def_fake, "assets", "duplicate"));
    ASSERT(parts_refused(M_MIN, "{\"bad/name\":\"hex:00\"}", def_fake, "assets", "invalid asset name"));
    /* Unreferenced but well-formed assets are accepted. */
    char full[4096];
    ASSERT(build_parts(full, sizeof full, M_MIN, "{\"b\":\"hex:00\",\"unused\":\"hex:01\"}", def_fake));
    firc_d2_strategy_t *ok_s = NULL;
    ASSERT(compile_ok(full, &ok_s));
    firc_d2_strategy_free(ok_s);
    ASSERT(build_parts(full, sizeof full, M_MIN, "{\"b\":\"base64:AQ==\"}", def_fake));
    ok_s = NULL;
    ASSERT(compile_ok(full, &ok_s));
    firc_d2_strategy_free(ok_s);

    /* Per-asset limit: 60001 decoded bytes via hex fits in the 2 MiB document limit. */
    size_t one = (size_t)FIRC_D2_MAX_ASSET_BYTES + 1u;
    size_t assets_cap = 1u + 8u + 4u + one * 2u + 8u;
    char *assets = malloc(assets_cap);
    ASSERT(assets != NULL);
    char *p = assets;
    p += sprintf(p, "{\"b\":\"hex:");
    memset(p, '0', one * 2u);
    p += one * 2u;
    *p++ = '"'; *p++ = '}'; *p = '\0';
    char *full_doc = malloc(assets_cap + 1024u);
    ASSERT(full_doc != NULL);
    ASSERT(build_parts(full_doc, assets_cap + 1024u, M_MIN, assets, def_fake));
    ASSERT(refused(full_doc, strlen(full_doc), "assets.b", "exceeds"));
    free(full_doc);
    free(assets);

    /* Two referenced assets of 33000 bytes each exceed the 64 KiB per-strategy
     * resident contract even though the JSON itself is well under 2 MiB. */
    size_t raw = 33000;
    size_t b64len = ((raw + 2u) / 3u) * 4u;
    size_t cap = 2u * (b64len + 32u) + 256u;
    char *big_assets = malloc(cap);
    ASSERT(big_assets != NULL);
    p = big_assets;
    p += sprintf(p, "{\"b\":\"base64:");
    for (int k = 0; k < 2; k++) {
        memset(p, k == 0 ? 'A' : 'B', b64len);
        p += b64len;
        if (k == 0) { p += sprintf(p, "\",\"c\":\"base64:"); }
    }
    *p++ = '"'; *p++ = '}'; *p = '\0';
    const char *def_two_assets =
        "{\"schema\":\"desync2/v1\",\"profiles\":[{\"network\":\"tcp\",\"stages\":["
        "{\"kind\":\"fake\",\"blob\":\"b\"},"
        "{\"kind\":\"multisplit\",\"pos\":\"1\",\"blob\":\"c\"}]}]}";
    char *big_doc = malloc(cap + 2048u);
    ASSERT(big_doc != NULL);
    ASSERT(build_parts(big_doc, cap + 2048u, M_MIN, big_assets, def_two_assets));
    ASSERT(refused(big_doc, strlen(big_doc), NULL, "resident"));
    free(big_doc);
    free(big_assets);
    PASS();
}

TEST policy_fields_and_structural_limits_are_refused(void) {
    char base[4096];
    ASSERT(build_parts(base, sizeof base, M_MIN, A_NONE, D_SPLIT));
    static const char *policy_fields[] = {
        "\"auto_tune\":true", "\"adaptive\":{}", "\"preset\":\"auto\"",
        "\"candidates\":[]", "\"quic_fallback\":true", "\"Preset\":\"x\""
    };
    for (size_t i = 0; i < sizeof policy_fields / sizeof policy_fields[0]; i++) {
        char doc[4096];
        size_t n = strlen(base);
        size_t el = strlen(policy_fields[i]);
        memcpy(doc, base, n - 1u);
        doc[n - 1u] = ',';
        memcpy(doc + n, policy_fields[i], el);
        doc[n + el] = '}';
        doc[n + el + 1u] = '\0';
        ASSERTm(policy_fields[i], refused(doc, strlen(doc), "document", "unknown field"));
    }
    const char *bad_format =
        "{\"format\":\"firc.strategy/v2\",\"engine\":\"desync2\",\"metadata\":{\"name\":\"T\"},"
        "\"assets\":{},\"definition\":{\"schema\":\"desync2/v1\",\"profiles\":[{\"network\":\"tcp\","
        "\"stages\":[{\"kind\":\"split\",\"pos\":\"1\"}]}]}}";
    ASSERT(refused(bad_format, strlen(bad_format), "format", "must be"));
    const char *bad_engine =
        "{\"format\":\"firc.strategy/v1\",\"engine\":\"desync1\",\"metadata\":{\"name\":\"T\"},"
        "\"assets\":{},\"definition\":{\"schema\":\"desync2/v1\",\"profiles\":[{\"network\":\"tcp\","
        "\"stages\":[{\"kind\":\"split\",\"pos\":\"1\"}]}]}}";
    ASSERT(refused(bad_engine, strlen(bad_engine), "engine", "must be"));

    char big[32768];
    size_t p = 0;
    p += (size_t)snprintf(big + p, sizeof big - p,
                          "{\"schema\":\"desync2/v1\",\"profiles\":[");
    for (int i = 0; i < 33; i++) {
        p += (size_t)snprintf(big + p, sizeof big - p, "%s{\"network\":\"tcp\",\"stages\":[{\"kind\":\"split\",\"pos\":\"1\"}]}",
                              i == 0 ? "" : ",");
    }
    snprintf(big + p, sizeof big - p, "]}");
    ASSERT(parts_refused(M_MIN, A_NONE, big, "definition.profiles", "1..32"));

    p = 0;
    p += (size_t)snprintf(big + p, sizeof big - p,
                          "{\"schema\":\"desync2/v1\",\"profiles\":[{\"network\":\"tcp\",\"stages\":[");
    for (int i = 0; i < 17; i++) {
        p += (size_t)snprintf(big + p, sizeof big - p,
                              "%s{\"kind\":\"fake\",\"blob\":\"b\"}", i == 0 ? "" : ",");
    }
    snprintf(big + p, sizeof big - p, "]}]}");
    ASSERT(parts_refused(M_MIN, "{\"b\":\"hex:00\"}", big, "stages", "1..16"));

    p = 0;
    p += (size_t)snprintf(big + p, sizeof big - p, "{");
    for (int i = 0; i < 65; i++) {
        p += (size_t)snprintf(big + p, sizeof big - p, "%s\"a%d\":\"hex:00\"", i == 0 ? "" : ",", i);
    }
    snprintf(big + p, sizeof big - p, "}");
    ASSERT(parts_refused(M_MIN, big, D_SPLIT, "assets", "more than 64"));

    p = 0;
    p += (size_t)snprintf(big + p, sizeof big - p, "{\"name\":\"T\",\"tags\":[");
    for (int i = 0; i < 17; i++) {
        p += (size_t)snprintf(big + p, sizeof big - p, "%s\"t%d\"", i == 0 ? "" : ",", i);
    }
    snprintf(big + p, sizeof big - p, "]}");
    ASSERT(parts_refused(big, A_NONE, D_SPLIT, "metadata.tags", "more than 16"));

    char meta[4096];
    p = 0;
    p += (size_t)snprintf(meta + p, sizeof meta - p, "{\"name\":\"");
    memset(meta + p, 'a', FIRC_STRATEGY_NAME_MAX + 1u);
    p += FIRC_STRATEGY_NAME_MAX + 1u;
    snprintf(meta + p, sizeof meta - p, "\"}");
    ASSERT(parts_refused(meta, A_NONE, D_SPLIT, "metadata.name", "exceeds"));

    p = 0;
    p += (size_t)snprintf(meta + p, sizeof meta - p, "{\"name\":\"T\",\"description\":\"");
    memset(meta + p, 'a', FIRC_STRATEGY_DESCRIPTION_MAX + 1u);
    p += FIRC_STRATEGY_DESCRIPTION_MAX + 1u;
    snprintf(meta + p, sizeof meta - p, "\"}");
    ASSERT(parts_refused(meta, A_NONE, D_SPLIT, "metadata.description", "exceeds"));

    p = 0;
    p += (size_t)snprintf(meta + p, sizeof meta - p, "{\"name\":\"T\",\"tags\":[\"");
    memset(meta + p, 'a', FIRC_STRATEGY_TAG_MAX + 1u);
    p += FIRC_STRATEGY_TAG_MAX + 1u;
    snprintf(meta + p, sizeof meta - p, "\"]}");
    ASSERT(parts_refused(meta, A_NONE, D_SPLIT, "metadata.tags[0]", "exceeds"));
    PASS();
}

GREATEST_MAIN_DEFS();

int main(int argc, char **argv) {
    GREATEST_MAIN_BEGIN();
    RUN_TEST(minimal_document_compiles_to_typed_ir);
    RUN_TEST(golden_complex_id_is_stable);
    RUN_TEST(canonicalization_ignores_formatting_metadata_and_names);
    RUN_TEST(canonicalization_tracks_semantics);
    RUN_TEST(schemas_and_names_are_strict);
    RUN_TEST(numbers_and_bounds_are_exact);
    RUN_TEST(escaped_nul_case_and_unicode_attacks_are_refused);
    RUN_TEST(syntax_and_size_limits_are_enforced);
    RUN_TEST(assets_are_strict_and_self_contained);
    RUN_TEST(policy_fields_and_structural_limits_are_refused);
    GREATEST_MAIN_END();
}
