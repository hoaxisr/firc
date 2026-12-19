#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "unit.h"
#include "firc/strategy.h"
#include "firc/strategy_requirements.h"
#include "firc/strategy_snapshot.h"
#include "desync2/d2.h"
#include "desync2/d2boot.h"
#include "desync2/d2policy_adapter.h"

#ifndef D2_TEST_FIXTURE_DIR
#define D2_TEST_FIXTURE_DIR "tests/fixtures"
#endif

static uint8_t *read_fixture(const char *name, size_t *len_out) {
    char path[512];
    snprintf(path, sizeof path, "%s/%s", D2_TEST_FIXTURE_DIR, name);
    FILE *f = fopen(path, "rb");
    if (!f) return NULL;
    if (fseek(f, 0, SEEK_END) != 0) { fclose(f); return NULL; }
    long sz = ftell(f);
    if (sz < 0 || fseek(f, 0, SEEK_SET) != 0) { fclose(f); return NULL; }
    uint8_t *b = malloc((size_t)sz + 1u);
    if (!b) { fclose(f); return NULL; }
    size_t n = fread(b, 1u, (size_t)sz, f);
    fclose(f);
    if (n != (size_t)sz) { free(b); return NULL; }
    *len_out = n;
    return b;
}

static const uint16_t g_all_caps = 0x0f;
static d2_caps_t caps_all(void) {
    d2_caps_t c;
    memset(&c, 0, sizeof c);
    c.bits = g_all_caps;
    c.probed = true;
    c.raw_socket_ok = true;
    c.repair_on_ok = true;
    c.repair_sendq_ok = true;
    c.repair_no_wp_ok = true;
    return c;
}

static d2_registry_t load_reg(const char *name) {
    size_t len = 0;
    uint8_t *b = read_fixture(name, &len);
    check("fixture read", 1, b != NULL);
    d2_registry_t reg;
    memset(&reg, 0, sizeof reg);
    if (!b) return reg;
    firc_strategy_error_t err;
    firc_err_t rc = d2_registry_load_bytes(b, len, D2_REGISTRY_GRANT_NONE, NULL, &reg, &err);
    check("fixture registry load", FIRC_OK, rc);
    free(b);
    return reg;
}

static void test_flow_candidates(void) {
    d2_registry_t reg = load_reg("d2_flow.snap");
    check("flow registry count 72", 72, (long)d2_registry_count(&reg));
    d2_caps_t zero;
    memset(&zero, 0, sizeof zero);
    struct d2policy_cands c;
    struct d2policy_diag diag;
    char why[128] = "";
    check("flow adapter build", 0, d2policy_cands_build(&c, &reg, &zero, &diag, why, sizeof why));
    check("flow candidates 72", 72, (long)c.count);
    check("flow D1 71", 71, (long)c.d1_count);
    check("flow D2 1", 1, (long)c.d2_count);
    check("diag included", 72, (long)diag.included);
    check("diag included d1", 71, (long)diag.included_d1);
    check("diag included d2", 1, (long)diag.included_d2);
    check("diag both D1 noops", 2, (long)diag.d1_noop);
    check("diag D2 flow local ok", 1, (long)diag.d2_flow_local_ok);
    check("diag live adapter no longer pending", 0, (long)diag.d2_live_adapter_pending);
    check("diag raw caps not probed for flow-only", 0, diag.raw_caps_probed);
    check("flow skipped nothing", 0, (long)(diag.skipped_invalid + diag.skipped_incompatible +
                                             diag.skipped_unsupported + diag.skipped_duplicate +
                                             diag.skipped_unknown));

    /* Frozen runtime order: D1 TCP 0..45, D1 QUIC 0..24, then D2 by ID. */
    check("cand 0 D1 TCP slot 0", 1,
          c.desc[0].engine == POL_ENGINE_D1 && c.desc[0].proto_mask == POL_PROTO_BIT_TCP &&
              c.desc[0].has_legacy_slot == 1 && c.desc[0].legacy_slot == 0);
    check("cand 0 plain flag", 1, (c.desc[0].flags & POL_CAND_PLAIN) != 0);
    check("cand 0 play/probe flags", 1,
          (c.desc[0].flags & (POL_CAND_CAN_PLAY | POL_CAND_CAN_PROBE)) ==
              (POL_CAND_CAN_PLAY | POL_CAND_CAN_PROBE));
    check("cand 45 D1 TCP slot 45", 1,
          c.desc[45].engine == POL_ENGINE_D1 && c.desc[45].proto_mask == POL_PROTO_BIT_TCP &&
              c.desc[45].legacy_slot == 45 && (c.desc[45].flags & POL_CAND_PLAIN) == 0);
    check("cand 46 D1 QUIC slot 0", 1,
          c.desc[46].engine == POL_ENGINE_D1 && c.desc[46].proto_mask == POL_PROTO_BIT_QUIC &&
              c.desc[46].legacy_slot == 0 && c.desc[46].has_legacy_slot == 1 &&
              (c.desc[46].flags & POL_CAND_PLAIN) != 0);
    check("cand 70 D1 QUIC slot 24", 1,
          c.desc[70].engine == POL_ENGINE_D1 && c.desc[70].proto_mask == POL_PROTO_BIT_QUIC &&
              c.desc[70].legacy_slot == 24);
    check("cand 71 D2", 1,
          c.desc[71].engine == POL_ENGINE_D2 && c.desc[71].proto_mask == POL_PROTO_BIT_TCP);
    check("D2 no legacy slot", 1,
          c.desc[71].has_legacy_slot == 0 && c.desc[71].legacy_slot == -1);
    check("D2 flow selectable and probeable: CAN_PLAY|CAN_PROBE", POL_CAND_CAN_PLAY | POL_CAND_CAN_PROBE,
          (long)c.desc[71].flags);
    check("D2 flow local available", D2POLICY_LOCAL_OK, c.local[71]);
    check("D2 flow local reason empty", 0, strcmp(c.local_reason[71], ""));

    /* Pointer-only identity: IDs/names/handles borrowed from registry. */
    const char *d2_id = "d2:576731815bd93a9821df09fdc2fe73c71bbe824e2cde85ef33ffba5d960039bd";
    const firc_snapshot_entry_t *e_d2 = d2_registry_find_id(&reg, d2_id);
    check("flow D2 entry found", 1, e_d2 != NULL);
    if (e_d2) {
        check("D2 id slice points into entry", 1,
              c.desc[71].id == (const uint8_t *)e_d2->id &&
                  c.desc[71].id_len == strlen(e_d2->id));
        check("D2 name borrowed", 1, c.desc[71].strategy_name == e_d2->name);
        check("D2 handle is borrowed view", 1,
              c.desc[71].handle == (const void *)&c.views[71] &&
                  c.views[71].entry == e_d2 && c.views[71].ir == e_d2->ir);
        check("D2 descriptor requirements from registry view", 1,
              c.views[71].requirements == (FIRC_D2_REQ_FLOW_STREAM));
    }
    /* D1 sample identity via slot helper. */
    uint16_t ci = 0;
    check("find TCP slot 1", 0, d2policy_cands_find_d1_slot(&c, POL_PROTO_TCP, 1, &ci));
    check("TCP slot 1 index", 1, (long)ci);
    check("D1 id borrowed from registry", 1,
          c.desc[ci].id == (const uint8_t *)((const firc_snapshot_entry_t *)c.views[ci].entry)->id &&
              c.desc[ci].strategy_name == c.views[ci].entry->name &&
              c.desc[ci].handle == (const void *)&c.views[ci]);
    check("find QUIC slot 0", 0, d2policy_cands_find_d1_slot(&c, POL_PROTO_QUIC, 0, &ci));
    check("QUIC slot 0 index", 46, (long)ci);
    check("find QUIC slot 24", 0, d2policy_cands_find_d1_slot(&c, POL_PROTO_QUIC, 24, &ci));
    check("QUIC slot 24 index", 70, (long)ci);
    check("find invalid TCP slot", -1, d2policy_cands_find_d1_slot(&c, POL_PROTO_TCP, 46, &ci));
    check("find invalid QUIC slot", -1, d2policy_cands_find_d1_slot(&c, POL_PROTO_QUIC, 25, &ci));
    check("known D2 id", 1, d2policy_cands_has_id(&c, (const uint8_t *)d2_id, strlen(d2_id)));
    check("unknown id", 0, d2policy_cands_has_id(&c, (const uint8_t *)"d2:nope", 7));

    /* D2 candidate is last and bytewise after D1; no candidate cap. */
    struct d2policy_cands c2;
    struct d2policy_diag d2;
    check("flow adapter all-caps build", 0, d2policy_cands_build(&c2, &reg, NULL, &d2, why, sizeof why));
    check("flow adapter two builds stable D2 id", 1,
          c2.desc[71].id_len == c.desc[71].id_len &&
              memcmp(c2.desc[71].id, c.desc[71].id, c.desc[71].id_len) == 0);
    d2policy_cands_free(&c2);
    d2policy_cands_free(&c);
    d2_registry_free(&reg);
}

static void test_raw_classification(void) {
    d2_registry_t reg = load_reg("d2_raw.snap");
    struct d2policy_cands c;
    struct d2policy_diag diag;
    char why[128] = "";
    d2_caps_t all = caps_all();
    check("raw fake build", 0, d2policy_cands_build(&c, &reg, &all, &diag, why, sizeof why));
    check("raw fake 72 candidates", 72, (long)c.count);
    check("raw fake non-consuming unsupported", D2POLICY_LOCAL_RAW_UNSUPPORTED, c.local[71]);
    check("raw fake diag unsupported count", 1, (long)diag.d2_raw_unsupported);
    check("raw fake no caps needed probe", 0, diag.d2_raw_missing_caps);
    check("raw fake still present (not excluded)", 1,
          c.desc[71].engine == POL_ENGINE_D2 && c.desc[71].flags == 0);
    check("raw fake reason mentions unsupported", 1,
          strstr(c.local_reason[71], "unsupported") != NULL);
    d2policy_cands_free(&c);
    d2_registry_free(&reg);

    reg = load_reg("d2_raw_exec.snap");
    d2_caps_t zero;
    memset(&zero, 0, sizeof zero);
    check("raw exec no caps build", 0, d2policy_cands_build(&c, &reg, &zero, &diag, why, sizeof why));
    check("raw exec no caps missing", D2POLICY_LOCAL_RAW_NO_CAPS, c.local[71]);
    check("raw exec diag missing caps", 1, (long)diag.d2_raw_missing_caps);
    check("raw exec diag probed", 1, diag.raw_caps_probed);
    check("raw exec reason mentions raw", 1, strstr(c.local_reason[71], "raw") != NULL);
    check("raw exec without caps unselectable", 0, c.desc[71].flags);
    d2policy_cands_free(&c);

    all = caps_all();
    check("raw exec all caps build", 0, d2policy_cands_build(&c, &reg, &all, &diag, why, sizeof why));
    check("raw exec local ok with caps", D2POLICY_LOCAL_OK, c.local[71]);
    check("raw exec diag raw local ok", 1, (long)diag.d2_raw_local_ok);
    check("raw exec diag no missing", 0, (long)diag.d2_raw_missing_caps);
    check("raw exec all caps D2 CAN_PLAY|CAN_PROBE", POL_CAND_CAN_PLAY | POL_CAND_CAN_PROBE,
          (long)c.desc[71].flags);
    d2policy_cands_free(&c);
    d2_registry_free(&reg);
}

static int write_file(const char *path, const uint8_t *b, size_t n) {
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (fd < 0) return -1;
    size_t off = 0;
    while (off < n) {
        ssize_t w = write(fd, b + off, n - off);
        if (w < 0) { if (errno == EINTR) continue; close(fd); return -1; }
        off += (size_t)w;
    }
    return close(fd) == 0 ? 0 : -1;
}

static void test_load_registry_fd_reserve(void) {
    size_t len = 0;
    uint8_t *b = read_fixture("d2_flow.snap", &len);
    check("reserve fixture read", 1, b != NULL);
    if (!b) return;
    char dir[] = "/tmp/d2poladXXXXXX";
    check("reserve mkdtemp", 1, mkdtemp(dir) != NULL);
    char path[256];
    snprintf(path, sizeof path, "%s/flow.snap", dir);
    check("reserve fixture write", 0, write_file(path, b, len));
    firc_strategy_error_t err;
    firc_snapshot_reserve_t est;
    check("reserve estimate", FIRC_OK, firc_strategy_snapshot_estimate(b, len, &est, &err));

    /* Numeric zero grant is rejected as SET_LIMIT, FD closed. */
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    d2_registry_t reg;
    memset(&reg, 0, sizeof reg);
    firc_err_t fr = d2policy_registry_load_fd(fd, true, 0, NULL, &reg, &err);
    check("zero grant rejected", FIRC_ERR_LIMIT, fr);
    check("zero grant kind set_limit", FIRC_STRATEGY_ERROR_SET_LIMIT, err.kind);
    check("zero grant field reserve", 0, strcmp(err.field, "reserve"));
    check("zero grant fd closed", -1, fcntl(fd, F_GETFD));

    fd = open(path, O_RDONLY | O_CLOEXEC);
    fr = d2policy_registry_load_fd(fd, true, D2_BOOT_RESERVE_MAX + 1u, NULL, &reg, &err);
    check("over grant rejected", FIRC_ERR_LIMIT, fr);
    check("over grant kind set_limit", FIRC_STRATEGY_ERROR_SET_LIMIT, err.kind);
    check("over grant fd closed", -1, fcntl(fd, F_GETFD));

    fd = open(path, O_RDONLY | O_CLOEXEC);
    fr = d2policy_registry_load_fd(fd, true, est.resident_bytes - 1u, NULL, &reg, &err);
    check("short grant rejected", FIRC_ERR_LIMIT, fr);
    check("short grant kind set_limit", FIRC_STRATEGY_ERROR_SET_LIMIT, err.kind);
    check("short grant fd closed", -1, fcntl(fd, F_GETFD));

    fd = open(path, O_RDONLY | O_CLOEXEC);
    fr = d2policy_registry_load_fd(fd, true, est.resident_bytes, NULL, &reg, &err);
    check("exact grant ok", FIRC_OK, fr);
    check("exact grant fd closed", -1, fcntl(fd, F_GETFD));
    check("exact grant registry count", 72, (long)d2_registry_count(&reg));
    d2_registry_free(&reg);

    fd = open(path, O_RDONLY | O_CLOEXEC);
    memset(&reg, 0, sizeof reg);
    fr = d2policy_registry_load_fd(fd, false, 0, NULL, &reg, &err);
    check("self-check no grant ok", FIRC_OK, fr);
    check("self-check fd closed", -1, fcntl(fd, F_GETFD));
    d2_registry_free(&reg);

    /* Bad FD returns error; no close attempt needed. */
    memset(&reg, 0, sizeof reg);
    fr = d2policy_registry_load_fd(-1, false, 0, NULL, &reg, &err);
    check("negative fd rejected", FIRC_ERR_INVAL, fr);

    unlink(path);
    rmdir(dir);
    free(b);
}

int main(void) {
    test_flow_candidates();
    test_raw_classification();
    test_load_registry_fd_reserve();
    return unit_done("d2policy_adaptermatch");
}
