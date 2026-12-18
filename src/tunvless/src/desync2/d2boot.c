#include "desync2/d2boot.h"

#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "firc/strategy_limits.h"
#include "firc/strategy_requirements.h"
#include "desync2/d2raw.h"

static firc_err_t boot_fail(firc_strategy_error_t *err, firc_strategy_error_kind_t kind,
                            firc_err_t code, const char *field, const char *why) {
    firc_strategy_error_set(err, kind, field, why);
    return code;
}

bool d2_boot_id_syntax(const char *id) {
    if (id == NULL || strlen(id) != FIRC_STRATEGY_ID_LEN) { return false; }
    if (memcmp(id, FIRC_STRATEGY_ID_PREFIX_D2, 3u) != 0) { return false; }
    for (size_t i = 3; i < FIRC_STRATEGY_ID_LEN; i++) {
        char c = id[i];
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) { return false; }
    }
    return true;
}

bool d2_boot_parse_snapshot_fd(const char *s, int *out) {
    if (s == NULL || out == NULL || s[0] == '\0') { return false; }
    int v = 0;
    for (const char *p = s; *p != '\0'; p++) {
        if (*p < '0' || *p > '9') { return false; }
        int d = *p - '0';
        if (v > (INT_MAX - d) / 10) { return false; }
        v = v * 10 + d;
    }
    if (v <= 2) { return false; }
    *out = v;
    return true;
}

bool d2_boot_parse_reserve(const char *s, size_t *out) {
    if (s == NULL || out == NULL || s[0] == '\0') { return false; }
    size_t v = 0;
    for (const char *p = s; *p != '\0'; p++) {
        if (*p < '0' || *p > '9') { return false; }
        size_t d = (size_t)(*p - '0');
        if (v > (SIZE_MAX - d) / 10u) { return false; }
        v = v * 10u + d;
    }
    *out = v;
    return true;
}

void d2_boot_free(d2_boot_t *boot) {
    if (boot == NULL) { return; }
    if (boot->pool_ready) {
        d2_pool_destroy(&boot->pool);
        boot->pool_ready = false;
    }
    if (boot->pool_arena != NULL) {
        free(boot->pool_arena);
        boot->pool_arena = NULL;
    }
    if (boot->registry_loaded) {
        d2_registry_free(&boot->registry);
        boot->registry_loaded = false;
    }
    memset(boot, 0, sizeof *boot);
}

static firc_err_t boot_prepare_view(d2_boot_t *boot, const d2_entry_view_t *view,
                                    const d2_caps_t *caps_override,
                                    firc_strategy_error_t *err) {
    if (view == NULL || view->entry == NULL) {
        return boot_fail(err, FIRC_STRATEGY_ERROR_OTHER, FIRC_ERR_PROTO, "strategy",
                         "manual Desync2 strategy entry is missing");
    }
    if (view->ir == NULL) {
        d2_boot_free(boot);
        return boot_fail(err, FIRC_STRATEGY_ERROR_OTHER, FIRC_ERR_PROTO, "strategy",
                         "manual Desync2 strategy has no IR");
    }
    if (!view->entry->compatible) {
        d2_boot_free(boot);
        return boot_fail(err, FIRC_STRATEGY_ERROR_OTHER, FIRC_ERR_PROTO, "strategy",
                         "manual Desync2 strategy is not statically compatible");
    }
    if ((view->requirements & FIRC_D2_REQ_FLOW_STREAM) == 0) {
        d2_boot_free(boot);
        return boot_fail(err, FIRC_STRATEGY_ERROR_OTHER, FIRC_ERR_PROTO, "strategy",
                         "manual Desync2 strategy has no flow-stream capability");
    }
    if ((view->requirements & ~FIRC_D2_REQ_KNOWN_MASK) != 0) {
        d2_boot_free(boot);
        return boot_fail(err, FIRC_STRATEGY_ERROR_OTHER, FIRC_ERR_INVAL, "strategy",
                         "manual Desync2 strategy requires unsupported capabilities");
    }
    if ((view->requirements & FIRC_D2_REQ_RAW_MASK) != 0) {
        /*
         * Raw-required (including mixed flow-only + raw IRs): the whole strategy
         * is raw-required for capability probing, raw stages are never skipped
         * and there is no socket-only fallback.
         */
        enum d2_raw_plan_status rs = d2_raw_ir_check(view->ir);
        if (rs != D2_RAW_PLAN_OK) {
            const char *reason;
            switch (rs) {
            case D2_RAW_PLAN_NON_CONSUMING:
                reason = "manual Desync2 raw strategy is non-consuming (raw profile has no "
                         "consuming stage; raw stages are never skipped)";
                break;
            case D2_RAW_PLAN_UNSUPPORTED:
                reason = "manual Desync2 raw strategy is unsupported (raw stages combined "
                         "with tlsrec/split in one profile or unsupported raw fields)";
                break;
            case D2_RAW_PLAN_INVAL:
                reason = "manual Desync2 raw strategy has an invalid raw IR";
                break;
            default:
                reason = "manual Desync2 raw strategy cannot be planned";
                break;
            }
            d2_boot_free(boot);
            return boot_fail(err, FIRC_STRATEGY_ERROR_OTHER, FIRC_ERR_PROTO, "strategy",
                             reason);
        }
        const d2_caps_t *caps = caps_override;
        if (caps == NULL) { caps = d2_caps_process_once(&d2_caps_sys); }
        if (caps == NULL) {
            d2_boot_free(boot);
            return boot_fail(err, FIRC_STRATEGY_ERROR_OTHER, FIRC_ERR_PROTO, "capabilities",
                             "runtime capability probe unavailable for raw execution");
        }
        if (!d2_caps_satisfy(caps, view->requirements)) {
            char missing[FIRC_STRATEGY_ERR_WHY_MAX];
            missing[0] = '\0';
            (void)d2_caps_missing_reason(caps, view->requirements, missing, sizeof missing);
            char why[FIRC_STRATEGY_ERR_WHY_MAX];
            (void)snprintf(why, sizeof why,
                           "manual Desync2 strategy requires raw execution: %.140s", missing);
            d2_boot_free(boot);
            return boot_fail(err, FIRC_STRATEGY_ERROR_OTHER, FIRC_ERR_PROTO, "capabilities",
                             why);
        }
        boot->caps = *caps;
        boot->caps_valid = true;
    }
    boot->view = *view;

    uint8_t *arena = malloc(D2_POOL_BYTES);
    if (arena == NULL) {
        d2_boot_free(boot);
        return boot_fail(err, FIRC_STRATEGY_ERROR_OTHER, FIRC_ERR_NOMEM, "pool",
                         "out of memory for Desync2 first-flight pool");
    }
    if (d2_pool_init(&boot->pool, arena, D2_POOL_BYTES) != D2_OK) {
        free(arena);
        d2_boot_free(boot);
        return boot_fail(err, FIRC_STRATEGY_ERROR_OTHER, FIRC_ERR_NOMEM, "pool",
                         "cannot initialize Desync2 first-flight pool");
    }
    boot->pool_arena = arena;
    boot->pool_ready = true;
    return FIRC_OK;
}

firc_err_t d2_boot_load_with_caps(int snapshot_fd, bool reserve_given, size_t granted_reserve,
                                  const char *id, const d2_caps_t *caps_override,
                                  d2_boot_t *boot, firc_strategy_error_t *err) {
    if (err != NULL) { firc_strategy_error_clear(err); }
    if (boot == NULL) {
        if (snapshot_fd >= 0) { (void)close(snapshot_fd); }
        return boot_fail(err, FIRC_STRATEGY_ERROR_OTHER, FIRC_ERR_INVAL, "boot",
                         "boot output is null");
    }
    memset(boot, 0, sizeof *boot);
    if (snapshot_fd < 0) {
        return boot_fail(err, FIRC_STRATEGY_ERROR_OTHER, FIRC_ERR_INVAL, "snapshot",
                         "snapshot fd is invalid");
    }
    if (!d2_boot_id_syntax(id)) {
        (void)close(snapshot_fd);
        return boot_fail(err, FIRC_STRATEGY_ERROR_OTHER, FIRC_ERR_INVAL, "id",
                         "manual strategy id must be d2: followed by 64 lowercase hex digits");
    }
    if (reserve_given && (granted_reserve == 0 || granted_reserve > D2_BOOT_RESERVE_MAX)) {
        (void)close(snapshot_fd);
        return boot_fail(err, FIRC_STRATEGY_ERROR_SET_LIMIT, FIRC_ERR_LIMIT, "reserve",
                         granted_reserve == 0
                             ? "granted reservation is zero"
                             : "granted reservation exceeds the per-launch registry budget");
    }

    firc_err_t fr = d2_registry_load_fd(
        snapshot_fd, reserve_given ? granted_reserve : D2_REGISTRY_GRANT_NONE, id,
        &boot->registry, err);
    if (fr != FIRC_OK) {
        memset(boot, 0, sizeof *boot);
        return fr;
    }
    boot->registry_loaded = true;

    d2_entry_view_t view;
    fr = d2_registry_validate_manual_id(&boot->registry, id, &view, err);
    if (fr != FIRC_OK) {
        d2_boot_free(boot);
        return fr;
    }
    fr = boot_prepare_view(boot, &view, caps_override, err);
    if (fr != FIRC_OK) {
        d2_boot_free(boot);
        return fr;
    }
    return FIRC_OK;
}

firc_err_t d2_boot_load(int snapshot_fd, bool reserve_given, size_t granted_reserve,
                        const char *id, d2_boot_t *boot, firc_strategy_error_t *err) {
    return d2_boot_load_with_caps(snapshot_fd, reserve_given, granted_reserve, id, NULL, boot,
                                  err);
}

firc_err_t d2_boot_attach_view(d2_boot_t *boot, const d2_entry_view_t *view,
                               const d2_caps_t *caps_override, firc_strategy_error_t *err) {
    if (err != NULL) { firc_strategy_error_clear(err); }
    if (boot == NULL) {
        return boot_fail(err, FIRC_STRATEGY_ERROR_OTHER, FIRC_ERR_INVAL, "boot",
                         "boot output is null");
    }
    memset(boot, 0, sizeof *boot);
    if (view == NULL || view->entry == NULL) {
        return boot_fail(err, FIRC_STRATEGY_ERROR_OTHER, FIRC_ERR_INVAL, "strategy",
                         "manual Desync2 strategy view is missing");
    }
    firc_err_t fr = boot_prepare_view(boot, view, caps_override, err);
    if (fr != FIRC_OK) {
        d2_boot_free(boot);
        return fr;
    }
    return FIRC_OK;
}

int d2_boot_await_start(int fd) {
    if (fd < 0) { return -1; }
    char line[16];
    size_t len = 0;
    for (;;) {
        char ch = 0;
        ssize_t r = read(fd, &ch, 1u);
        if (r < 0) {
            if (errno == EINTR) { continue; }
            return -1;
        }
        if (r == 0) { return -1; }
        if (ch == '\n') {
            if (len == 0 || (len == 1 && line[0] == '\r')) {
                len = 0;
                continue;
            }
            if (len == 7 && memcmp(line, "d2start", 7u) == 0) { return 0; }
            return -1;
        }
        if (len >= sizeof line - 1u) { return -1; }
        line[len++] = ch;
    }
}
