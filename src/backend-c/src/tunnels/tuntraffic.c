#include "firc/tuntraffic.h"

#include <errno.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <cjson/cJSON.h>

#include "firc/atomic_write.h"
#include "firc/log.h"

#define FILE_CAP 8192
#define FIRST_YEAR 2026
#define EARLIER_HOLD_S 3600
#define SUM_MAX 9007199254740992.0

typedef struct {
    char id[FIRC_TUNNEL_ID_CAP];
    char device[16];
    uint64_t rx, tx;
    firc_traffic_t sum;
} row_t;

struct firc_tuntraffic {
    char *path;
    char *other;
    bool on_disk;
    int day;
    time_t behind_at;
    row_t row[FIRC_TUN_MAX];
    size_t n;
    bool dirty;
    int64_t wrote_ms;
    pthread_t thread;
    bool writing;
    atomic_bool done;
    char *text;
    firc_err_t err;
};

static bool carried(const row_t *r)
{
    return (r->sum.month.rx | r->sum.month.tx | r->sum.day.rx | r->sum.day.tx) != 0;
}

static row_t *row_of(firc_tuntraffic_t *t, const char *id)
{
    for (size_t i = 0; t != NULL && i < t->n; i++) {
        if (strcmp(t->row[i].id, id) == 0) {
            return &t->row[i];
        }
    }
    return NULL;
}

static bool load_sum(const cJSON *o, const char *key, firc_traffic_sum_t *out)
{
    const cJSON *a = cJSON_GetObjectItemCaseSensitive(o, key);
    if (!cJSON_IsArray(a) || cJSON_GetArraySize(a) != 2) {
        return false;
    }
    uint64_t v[2] = {0, 0};
    for (int i = 0; i < 2; i++) {
        const cJSON *n = cJSON_GetArrayItem(a, i);
        if (!cJSON_IsNumber(n) || !(n->valuedouble >= 0 && n->valuedouble <= SUM_MAX)) {
            return false;
        }
        v[i] = (uint64_t)n->valuedouble;
        if ((double)v[i] < n->valuedouble) {
            return false;
        }
    }
    *out = (firc_traffic_sum_t){v[0], v[1]};
    return true;
}

static bool load_rows(firc_tuntraffic_t *t, const cJSON *root)
{
    const cJSON *day = cJSON_GetObjectItemCaseSensitive(root, "day");
    const cJSON *all = cJSON_GetObjectItemCaseSensitive(root, "tunnels");
    if (!cJSON_IsNumber(day) || (day->valueint != 0 && day->valueint / 10000 < FIRST_YEAR) || !cJSON_IsArray(all)) {
        return false;
    }
    const cJSON *o = NULL;
    cJSON_ArrayForEach(o, all) {
        const cJSON *id = cJSON_GetObjectItemCaseSensitive(o, "id");
        if (t->n == FIRC_TUN_MAX || !cJSON_IsString(id) || strlen(id->valuestring) >= sizeof t->row[0].id) {
            return false;
        }
        row_t *r = &t->row[t->n++];
        snprintf(r->id, sizeof r->id, "%s", id->valuestring);
        if (!load_sum(o, "day", &r->sum.day) || !load_sum(o, "month", &r->sum.month)) {
            return false;
        }
    }
    t->day = day->valueint;
    return true;
}

static void load(firc_tuntraffic_t *t)
{
    char buf[FILE_CAP];
    FILE *f = fopen(t->path, "re");
    if (f == NULL) {
        return;
    }
    size_t n = fread(buf, 1, sizeof buf, f);
    fclose(f);
    cJSON *root = cJSON_ParseWithLength(buf, n);
    if (!load_rows(t, root)) {
        memset(t->row, 0, sizeof t->row);
        t->n = 0;
    }
    cJSON_Delete(root);
}

firc_tuntraffic_t *firc_tuntraffic_new(const char *disk, const char *ram, int64_t now_ms)
{
    firc_tuntraffic_t *t = calloc(1, sizeof *t);
    if (t == NULL) {
        return NULL;
    }
    t->on_disk = access(ram, F_OK) != 0;
    t->path = strdup(t->on_disk ? disk : ram);
    t->other = strdup(t->on_disk ? ram : disk);
    if (t->path == NULL || t->other == NULL) {
        free(t->path);
        free(t->other);
        free(t);
        return NULL;
    }
    t->wrote_ms = now_ms;
    load(t);
    return t;
}

void firc_tuntraffic_keep(firc_tuntraffic_t *t, const firc_tunnels_t *all)
{
    if (t == NULL) {
        return;
    }
    row_t row[FIRC_TUN_MAX];
    memset(row, 0, sizeof row);
    size_t n = 0;
    for (size_t i = 0; i < all->n && i < FIRC_TUN_MAX; i++) {
        row_t *was = row_of(t, all->t[i].id);
        if (was != NULL) {
            row[n] = *was;
            memset(&was->sum, 0, sizeof was->sum);
        }
        snprintf(row[n].id, sizeof row[n].id, "%s", all->t[i].id);
        n++;
    }
    for (size_t i = 0; i < t->n; i++) {
        t->dirty = t->dirty || carried(&t->row[i]);
    }
    memcpy(t->row, row, sizeof row);
    t->n = n;
}

static bool still_behind(firc_tuntraffic_t *t, int today, time_t now)
{
    if (today > t->day) {
        t->behind_at = 0;
        return false;
    }
    if (t->behind_at == 0 || now < t->behind_at) {
        t->behind_at = now;
    }
    if (now - t->behind_at < EARLIER_HOLD_S) {
        return true;
    }
    t->behind_at = 0;
    return false;
}

static void roll(firc_tuntraffic_t *t, time_t now)
{
    struct tm tm;
    tzset();
    if (localtime_r(&now, &tm) == NULL || tm.tm_year < FIRST_YEAR - 1900) {
        return;
    }
    int today = (tm.tm_year + 1900) * 10000 + (tm.tm_mon + 1) * 100 + tm.tm_mday;
    if (today == t->day) {
        t->behind_at = 0;
        return;
    }
    if (still_behind(t, today, now)) {
        return;
    }
    for (size_t i = 0; i < t->n; i++) {
        row_t *r = &t->row[i];
        t->dirty = t->dirty || carried(r);
        if (t->day == 0) {
            continue;
        }
        memset(&r->sum.day, 0, sizeof r->sum.day);
        if (today / 100 != t->day / 100) {
            memset(&r->sum.month, 0, sizeof r->sum.month);
        }
    }
    t->day = today;
}

void firc_tuntraffic_add(firc_tuntraffic_t *t, const char *id, uint64_t rx, uint64_t tx, time_t now)
{
    row_t *r = row_of(t, id);
    if (r == NULL || (rx | tx) == 0) {
        return;
    }
    roll(t, now);
    r->sum.day.rx += rx;
    r->sum.day.tx += tx;
    r->sum.month.rx += rx;
    r->sum.month.tx += tx;
    t->dirty = true;
}

static uint64_t growth(uint64_t was, uint64_t now)
{
    return now >= was ? now - was : now;
}

void firc_tuntraffic_device(firc_tuntraffic_t *t, const char *id, const char *device, uint64_t rx, uint64_t tx,
                            time_t now)
{
    row_t *r = row_of(t, id);
    if (r == NULL) {
        return;
    }
    if (strcmp(r->device, device) == 0) {
        firc_tuntraffic_add(t, id, growth(r->rx, rx), growth(r->tx, tx), now);
    }
    snprintf(r->device, sizeof r->device, "%s", device);
    r->rx = rx;
    r->tx = tx;
}

firc_traffic_t firc_tuntraffic_of(firc_tuntraffic_t *t, const char *id, time_t now)
{
    const row_t *r = row_of(t, id);
    if (r == NULL) {
        return (firc_traffic_t){{0, 0}, {0, 0}};
    }
    roll(t, now);
    return r->sum;
}

static bool put_sum(cJSON *o, const char *key, const firc_traffic_sum_t *s)
{
    const double v[2] = {(double)s->rx, (double)s->tx};
    cJSON *a = cJSON_CreateDoubleArray(v, 2);
    if (a == NULL || !cJSON_AddItemToObject(o, key, a)) {
        cJSON_Delete(a);
        return false;
    }
    return true;
}

static char *render(const firc_tuntraffic_t *t)
{
    cJSON *root = cJSON_CreateObject();
    bool ok = root != NULL && cJSON_AddNumberToObject(root, "day", t->day) != NULL;
    cJSON *all = ok ? cJSON_AddArrayToObject(root, "tunnels") : NULL;
    ok = all != NULL;
    for (size_t i = 0; ok && i < t->n; i++) {
        const row_t *r = &t->row[i];
        if (!carried(r)) {
            continue;
        }
        cJSON *o = cJSON_CreateObject();
        ok = o != NULL && cJSON_AddStringToObject(o, "id", r->id) != NULL && put_sum(o, "day", &r->sum.day) &&
             put_sum(o, "month", &r->sum.month) && cJSON_AddItemToArray(all, o);
        if (!ok) {
            cJSON_Delete(o);
        }
    }
    char *json = ok ? cJSON_PrintUnformatted(root) : NULL;
    cJSON_Delete(root);
    size_t len = json != NULL ? strlen(json) : 0;
    char *text = json != NULL ? malloc(len + 2) : NULL;
    if (text != NULL) {
        snprintf(text, len + 2, "%s\n", json);
    }
    cJSON_free(json);
    return text;
}

static void write_text(firc_tuntraffic_t *t)
{
    firc_make_parents(t->path);
    t->err = firc_atomic_write(t->path, t->text, strlen(t->text));
}

static void *writer(void *ud)
{
    firc_tuntraffic_t *t = ud;
    write_text(t);
    atomic_store(&t->done, true);
    return NULL;
}

static void written(firc_tuntraffic_t *t)
{
    free(t->text);
    t->text = NULL;
    if (t->err != FIRC_OK) {
        t->dirty = true;
        FIRC_WARN("tunnel traffic: %.200s not written (%s)", t->path, firc_err_str(t->err));
    }
}

static void join_writer(firc_tuntraffic_t *t)
{
    if (t->writing) {
        (void)pthread_join(t->thread, NULL);
        t->writing = false;
        written(t);
    }
}

void firc_tuntraffic_save(firc_tuntraffic_t *t, int64_t now_ms)
{
    if (t == NULL) {
        return;
    }
    if (t->writing && atomic_load(&t->done)) {
        join_writer(t);
    }
    if (t->writing || !t->dirty || now_ms - t->wrote_ms < FIRC_TUNTRAFFIC_WRITE_MS) {
        return;
    }
    t->wrote_ms = now_ms;
    t->text = render(t);
    if (t->text == NULL) {
        return;
    }
    atomic_store(&t->done, false);
    if (pthread_create(&t->thread, NULL, writer, t) != 0) {
        free(t->text);
        t->text = NULL;
        return;
    }
    t->writing = true;
    t->dirty = false;
}

void firc_tuntraffic_flush(firc_tuntraffic_t *t)
{
    if (t == NULL) {
        return;
    }
    join_writer(t);
    if (!t->dirty) {
        return;
    }
    t->text = render(t);
    if (t->text != NULL) {
        t->dirty = false;
        write_text(t);
        written(t);
    }
}

static void swap_paths(firc_tuntraffic_t *t)
{
    char *was = t->path;
    t->path = t->other;
    t->other = was;
}

void firc_tuntraffic_place(firc_tuntraffic_t *t, bool on_disk)
{
    if (t->on_disk == on_disk) {
        return;
    }
    t->on_disk = on_disk;
    join_writer(t);
    swap_paths(t);
    t->dirty = true;
    firc_tuntraffic_flush(t);
    if (t->dirty) {
        swap_paths(t);
        return;
    }
    (void)unlink(t->other);
}

void firc_tuntraffic_free(firc_tuntraffic_t *t)
{
    if (t == NULL) {
        return;
    }
    firc_tuntraffic_flush(t);
    free(t->path);
    free(t->other);
    free(t);
}

static firc_err_t read_counter(const char *root, const char *device, const char *which, uint64_t *out)
{
    char path[256];
    snprintf(path, sizeof path, "%s/%s/statistics/%s", root, device, which);
    FILE *f = fopen(path, "re");
    if (f == NULL) {
        return errno == ENOENT ? FIRC_ERR_NOENT : FIRC_ERR_IO;
    }
    char line[32];
    bool ok = fgets(line, sizeof line, f) != NULL;
    fclose(f);
    if (!ok) {
        return FIRC_ERR_IO;
    }
    char *end = NULL;
    errno = 0;
    unsigned long long v = strtoull(line, &end, 10);
    if (errno != 0 || end == line || (*end != '\n' && *end != 0)) {
        return FIRC_ERR_IO;
    }
    *out = (uint64_t)v;
    return FIRC_OK;
}

firc_err_t firc_tun_counters(const char *sysfs_net, const char *device, uint64_t *rx, uint64_t *tx)
{
    const char *root = sysfs_net != NULL ? sysfs_net : "/sys/class/net";
    *rx = 0;
    *tx = 0;
    firc_err_t err = read_counter(root, device, "rx_bytes", rx);
    if (err == FIRC_OK) {
        err = read_counter(root, device, "tx_bytes", tx);
    }
    if (err != FIRC_OK) {
        *rx = 0;
        *tx = 0;
    }
    return err;
}
