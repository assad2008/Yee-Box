#include "system_manager.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"
#include "esp_timer.h"
#include "esp_heap_caps.h"
#include "board_config.h"

#define LOG_MODULE_LEN   12
#define LOG_EVENT_LEN    48
#define LOG_CODE_LEN     24
#define LOG_RULE_LEN     32
#define LOG_REQ_LEN      12
#define LOG_DETAIL_LEN   96

typedef struct {
    int64_t seq;
    int64_t uptime_ms;
    time_t wall;
    int32_t duration_ms;
    uint8_t level;
    char module[LOG_MODULE_LEN];
    char event[LOG_EVENT_LEN];
    char code[LOG_CODE_LEN];
    char rule_id[LOG_RULE_LEN];
    char request_id[LOG_REQ_LEN];
    char detail[LOG_DETAIL_LEN];
} log_rec_t;

static log_rec_t *s_logs;
static int s_log_cap;
static int s_log_head;   /* next write index */
static int s_log_count;
static int64_t s_log_seq;
static SemaphoreHandle_t s_log_lock;

static void sanitize_copy(char *dst, size_t cap, const char *src)
{
    if (!dst || cap == 0) return;
    if (!src) {
        dst[0] = '\0';
        return;
    }
    size_t i = 0;
    for (; src[i] && i + 1 < cap; i++) {
        unsigned char c = (unsigned char)src[i];
        if (c == '\r' || c == '\n' || c == '\t') {
            dst[i] = ' ';
        } else if (c < 0x20 || c == '"' || c == '\\') {
            dst[i] = ' ';
        } else {
            dst[i] = (char)c;
        }
    }
    dst[i] = '\0';
}

static const char *level_name(esp_log_level_t level)
{
    switch (level) {
    case ESP_LOG_ERROR:   return "error";
    case ESP_LOG_WARN:    return "warn";
    case ESP_LOG_INFO:    return "info";
    case ESP_LOG_DEBUG:   return "debug";
    case ESP_LOG_VERBOSE: return "verbose";
    default:              return "info";
    }
}

const char *syslog_level_name(esp_log_level_t level)
{
    return level_name(level);
}

bool syslog_level_from_name(const char *s, esp_log_level_t *out)
{
    if (!s || !out) return false;
    if (strcasecmp(s, "error") == 0) { *out = ESP_LOG_ERROR; return true; }
    if (strcasecmp(s, "warn") == 0) { *out = ESP_LOG_WARN; return true; }
    if (strcasecmp(s, "info") == 0) { *out = ESP_LOG_INFO; return true; }
    if (strcasecmp(s, "debug") == 0) { *out = ESP_LOG_DEBUG; return true; }
    return false;
}

static void syslog_init_once(void)
{
    if (s_logs || s_log_lock) return;
    s_log_lock = xSemaphoreCreateMutex();
    if (!s_log_lock) {
        s_log_cap = 0;
        return;
    }
    s_log_cap = YB_BOARD_MAX_LOGS;
#if CONFIG_SPIRAM
    s_logs = heap_caps_malloc(sizeof(log_rec_t) * s_log_cap, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
#endif
    if (!s_logs) {
        s_logs = heap_caps_malloc(sizeof(log_rec_t) * s_log_cap, MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT);
    }
    if (!s_logs) {
        s_log_cap = 0;
    }
    s_log_head = 0;
    s_log_count = 0;
    s_log_seq = 0;
}

void syslog_add(esp_log_level_t level, const char *module, const char *event,
                const char *code, const char *rule_id, const char *request_id,
                int duration_ms, const char *detail)
{
    syslog_init_once();
    if (!s_logs || !s_log_cap || !s_log_lock) return;
    /* Fast level check: respect the configured global log level */
    if (level > esp_log_level_get("*")) {
        return;
    }
    xSemaphoreTake(s_log_lock, portMAX_DELAY);
    log_rec_t *r = &s_logs[s_log_head];
    memset(r, 0, sizeof(*r));
    r->seq = ++s_log_seq;
    r->uptime_ms = esp_timer_get_time() / 1000;
    time_t now = time(NULL);
    r->wall = (now > 1577836800) ? now : 0;
    r->duration_ms = duration_ms;
    r->level = (uint8_t)level;
    sanitize_copy(r->module, sizeof(r->module), module ? module : "app");
    sanitize_copy(r->event, sizeof(r->event), event);
    sanitize_copy(r->code, sizeof(r->code), code);
    sanitize_copy(r->rule_id, sizeof(r->rule_id), rule_id);
    sanitize_copy(r->request_id, sizeof(r->request_id), request_id);
    sanitize_copy(r->detail, sizeof(r->detail), detail);
    s_log_head = (s_log_head + 1) % s_log_cap;
    if (s_log_count < s_log_cap) s_log_count++;
    xSemaphoreGive(s_log_lock);
}

static bool rec_matches(const log_rec_t *r, const char *module, const char *level,
                        const char *rule_id)
{
    if (module && module[0] && strcmp(r->module, module) != 0) return false;
    if (level && level[0] && strcasecmp(level_name((esp_log_level_t)r->level), level) != 0) return false;
    if (rule_id && rule_id[0] && strcmp(r->rule_id, rule_id) != 0) return false;
    return true;
}

static void rec_to_json(const log_rec_t *r, cJSON *o)
{
    char seqbuf[24];
    snprintf(seqbuf, sizeof(seqbuf), "%lld", (long long)r->seq);
    cJSON_AddStringToObject(o, "id", seqbuf);
    if (r->wall > 0) {
        struct tm tm;
        gmtime_r(&r->wall, &tm);
        char iso[24];
        strftime(iso, sizeof(iso), "%Y-%m-%dT%H:%M:%SZ", &tm);
        cJSON_AddStringToObject(o, "time", iso);
    } else {
        cJSON_AddNullToObject(o, "time");
    }
    cJSON_AddNumberToObject(o, "uptimeMs", (double)r->uptime_ms);
    cJSON_AddStringToObject(o, "level", level_name((esp_log_level_t)r->level));
    cJSON_AddStringToObject(o, "module", r->module);
    cJSON_AddStringToObject(o, "event", r->event);
    cJSON_AddStringToObject(o, "code", r->code);
    cJSON_AddStringToObject(o, "ruleId", r->rule_id[0] ? r->rule_id : "");
    cJSON_AddStringToObject(o, "requestId", r->request_id);
    if (r->duration_ms >= 0) {
        cJSON_AddNumberToObject(o, "durationMs", r->duration_ms);
    } else {
        cJSON_AddNullToObject(o, "durationMs");
    }
    cJSON_AddStringToObject(o, "message", r->detail);
}

cJSON *system_logs_query(const char *module, const char *level, const char *rule_id,
                         const char *cursor, int limit, char **next_cursor_out)
{
    if (next_cursor_out) *next_cursor_out = NULL;
    if (limit <= 0) limit = 20;
    if (limit > 40) limit = 40;
    int64_t before = 0;
    if (cursor && cursor[0]) {
        char *end = NULL;
        long long v = strtoll(cursor, &end, 10);
        if (!end || *end != '\0' || v < 0) return NULL;
        before = v;
    }
    syslog_init_once();
    cJSON *items = cJSON_CreateArray();
    if (!items) return NULL;
    if (!s_log_lock) return items;

    xSemaphoreTake(s_log_lock, portMAX_DELAY);
    int matched = 0;
    int64_t next_cursor = 0;
    /* iterate newest -> oldest */
    for (int i = 0; i < s_log_count; i++) {
        int idx = (s_log_head - 1 - i + s_log_cap * 2) % s_log_cap;
        const log_rec_t *r = &s_logs[idx];
        if (before > 0 && r->seq >= before) continue;
        if (!rec_matches(r, module, level, rule_id)) continue;
        if (matched < limit) {
            cJSON *o = cJSON_CreateObject();
            if (o) {
                rec_to_json(r, o);
                cJSON_AddItemToArray(items, o);
            }
            matched++;
            next_cursor = r->seq;
        } else {
            next_cursor = r->seq;
            if (next_cursor_out) {
                char *cur = malloc(24);
                if (cur) {
                    snprintf(cur, 24, "%lld", (long long)next_cursor);
                    *next_cursor_out = cur;
                }
            }
            break;
        }
    }
    xSemaphoreGive(s_log_lock);

    cJSON *root = cJSON_CreateObject();
    if (!root) {
        cJSON_Delete(items);
        return NULL;
    }
    cJSON_AddItemToObject(root, "items", items);
    if (next_cursor_out && *next_cursor_out) {
        cJSON_AddStringToObject(root, "nextCursor", *next_cursor_out);
    } else {
        cJSON_AddNullToObject(root, "nextCursor");
    }
    return root;
}

void system_logs_export(const char *module, const char *level, const char *rule_id,
                        syslog_export_cb_t cb, void *ctx)
{
    if (!cb) return;
    syslog_init_once();
    if (!s_logs || !s_log_lock) return;
    /* Count and copy under the same lock. Otherwise a concurrent append
     * between sizing and copying can overrun the allocation. */
    xSemaphoreTake(s_log_lock, portMAX_DELAY);
    int matches = 0;
    for (int i = 0; i < s_log_count; i++) {
        if (rec_matches(&s_logs[i], module, level, rule_id)) matches++;
    }
    if (!matches) {
        xSemaphoreGive(s_log_lock);
        return;
    }
    size_t bytes = sizeof(log_rec_t) * matches;
#if CONFIG_SPIRAM
    log_rec_t *copy = heap_caps_malloc_prefer(bytes, 2, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT,
                                              MALLOC_CAP_DEFAULT);
#else
    log_rec_t *copy = malloc(bytes);
#endif
    if (!copy) {
        xSemaphoreGive(s_log_lock);
        return;
    }
    int n = 0;
    for (int i = 0; i < s_log_count; i++) {
        int idx = (s_log_head - s_log_count + i + s_log_cap * 2) % s_log_cap;
        if (rec_matches(&s_logs[idx], module, level, rule_id)) {
            copy[n++] = s_logs[idx];
        }
    }
    xSemaphoreGive(s_log_lock);

    char line[512];
    for (int i = 0; i < n; i++) {
        log_rec_t *r = &copy[i];
        char timebuf[32] = "null";
        if (r->wall > 0) {
            struct tm tm;
            gmtime_r(&r->wall, &tm);
            strftime(timebuf, sizeof(timebuf), "\"%Y-%m-%dT%H:%M:%SZ\"", &tm);
        }
        char durbuf[16];
        if (r->duration_ms >= 0) snprintf(durbuf, sizeof(durbuf), "%d", (int)r->duration_ms);
        else strcpy(durbuf, "null");
        int len = snprintf(line, sizeof(line),
                           "{\"id\":\"%lld\",\"time\":%s,\"uptimeMs\":%lld,"
                           "\"level\":\"%s\",\"module\":\"%s\",\"event\":\"%s\","
                           "\"code\":\"%s\",\"ruleId\":\"%s\",\"requestId\":\"%s\","
                           "\"durationMs\":%s,\"message\":\"%s\"}\n",
                           (long long)r->seq, timebuf, (long long)r->uptime_ms,
                           level_name((esp_log_level_t)r->level), r->module, r->event,
                           r->code, r->rule_id, r->request_id, durbuf, r->detail);
        if (len > 0) cb(line, ctx);
    }
    free(copy);
}
