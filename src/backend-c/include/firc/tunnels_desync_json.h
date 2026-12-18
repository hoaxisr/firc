#ifndef FIRC_TUNNELS_DESYNC_JSON_H
#define FIRC_TUNNELS_DESYNC_JSON_H

#include <stdbool.h>
#include <stdint.h>

#include <cjson/cJSON.h>

/*
 * X-04 desync memory row serializer for GET /api/v1/tunnels/{id}/desync.
 *
 * D1 rows keep their legacy numeric id and may carry static snapshot metadata
 * (engine "desync1", strategyId, strategyName).  D2 rows always carry
 * engine "desync2", strategyId and strategyName (empty string when unknown)
 * and never carry an id key.  Common fields are key, wins, losses, at, proto,
 * closed and, when via is set, via/learning/retryAt.  Returns NULL on
 * allocation failure.
 */
typedef struct {
    const char *key;
    int id; /* D1 only; never serialized when d2 is true */
    uint32_t wins;
    uint32_t losses;
    int64_t at;
    bool quic;
    bool closed;
    uint8_t via;
    bool learning;
    int64_t retry_at;
    bool d2;            /* Desync2 memory row: engine desync2, strategyId/strategyName, no id */
    bool have_strategy; /* D1 only: emit engine desync1 + strategyId/strategyName */
    const char *strategy_id;
    const char *strategy_name;
} firc_desync_row_t;

cJSON *firc_desync_row_json(const firc_desync_row_t *row);

#endif /* FIRC_TUNNELS_DESYNC_JSON_H */
