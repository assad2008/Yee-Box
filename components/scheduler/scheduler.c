#include "scheduler.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "freertos/semphr.h"
#include "esp_attr.h"
#include "esp_log.h"
#include "esp_timer.h"
#include "esp_event.h"

#include "board_config.h"
#include "config_store.h"
#include "system_manager.h"
#include "net_tools.h"
#include "yb_protocol.h"

static const char *TAG = "scheduler";

#define MAX_TASKS     YB_BOARD_MAX_TASKS
#define RUN_HISTORY   YB_BOARD_RUN_HISTORY
#define SKIP_BUSY_MS  30000

typedef enum {
    SCHED_KIND_INTERVAL = 0,
    SCHED_KIND_DAILY,
    SCHED_KIND_WEEKLY,
} sched_kind_t;

typedef struct {
    bool used;
    char id[33];
    char *task_json;
    bool enabled;
    sched_kind_t kind;
    int every_sec;
    int at_minutes;
    bool days[8];
    int timeout_sec;
    int retries;
    bool action_scan;
    char *action_params_json;
    char action_diag_type[16];

    int64_t next_mono_ms;      /* interval */
    time_t next_wall_utc;      /* calendar */
    bool calendar_waiting;

    /* active job */
    char active_job_id[16];
    bool job_running;
    bool job_started_recorded;
    int64_t submitted_mono_ms;
    int64_t started_mono_ms;
    time_t started_wall;
    time_t scheduled_wall;
    int64_t scheduled_mono_ms;
    int attempt_num;
    int pending_attempt;
    bool skip_busy_on_done;
    bool timeout_on_done;

    /* retry */
    bool retry_pending;
    int64_t retry_due_mono_ms;

    /* last result */
    char last_outcome[24];
    char last_code[32];
    time_t last_run_wall;
    int consecutive_failures;
} sched_task_t;

typedef struct {
    char task_id[33];
    time_t scheduled_at;
    time_t started_at;
    time_t finished_at;
    char job_id[16];
    int attempt;
    char outcome[24];
    char code[32];
    uint32_t duration_ms;
} run_rec_t;

typedef struct {
    char task_id[33];
} done_ctx_t;

static SemaphoreHandle_t s_lock;
static TaskHandle_t s_task;
static esp_event_handler_instance_t s_ev_inst;
static sched_task_t s_tasks[MAX_TASKS] EXT_RAM_BSS_ATTR;
static run_rec_t s_runs[RUN_HISTORY] EXT_RAM_BSS_ATTR;
static int s_run_head;
static int s_run_count;
static volatile bool s_dirty = true;
static volatile bool s_paused;
static bool s_was_paused;
static scheduler_env_fn s_env_fn;
static void *s_env_arg;
static scheduler_scan_submit_fn s_scan_submit;
static int s_last_offset_min = 99999;
static bool s_runtime_initialized;

static int64_t mono_ms(void) { return esp_timer_get_time() / 1000; }

static int64_t clamp_job_timeout_ms(const sched_task_t *t)
{
    int64_t ms = (int64_t)t->timeout_sec * 1000;
    if (ms < 5000) ms = 5000;
    if (ms > 30000) ms = 30000;
    return ms;
}

/* ------------------------------------------------------------------------- */
/* Time helpers                                                              */
/* ------------------------------------------------------------------------- */

static int parse_hhmm(const char *at)
{
    if (!at || strlen(at) != 5 || at[2] != ':') return -1;
    int hh = atoi(at);
    int mm = atoi(at + 3);
    if (hh < 0 || hh > 23 || mm < 0 || mm > 59) return -1;
    return hh * 60 + mm;
}

static time_t jb_timegm(const struct tm *tm)
{
    long year = tm->tm_year + 1900;
    int mon = tm->tm_mon;
    long y = year - (mon <= 2 ? 1 : 0);
    long era = (y >= 0 ? y : y - 399) / 400;
    unsigned yoe = (unsigned)(y - era * 400);
    unsigned doy = (unsigned)((153 * (mon + (mon > 2 ? -3 : 9)) + 2) / 5 + tm->tm_mday - 1);
    unsigned doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    long days = era * 146097 + (long)doe - 719468;
    return (time_t)(days * 86400L + tm->tm_hour * 3600L + tm->tm_min * 60L + tm->tm_sec);
}

static time_t compute_next_calendar(const sched_task_t *t, time_t now_utc, int offset_min)
{
    int64_t local_now = (int64_t)now_utc + (int64_t)offset_min * 60;
    struct tm tm;
    time_t local_t = (time_t)local_now;
    gmtime_r(&local_t, &tm);
    int target_sec = t->at_minutes * 60;
    int cur_sec = tm.tm_hour * 3600 + tm.tm_min * 60 + tm.tm_sec;
    for (int day_off = 0; day_off <= 8; day_off++) {
        struct tm cand = tm;
        cand.tm_mday += day_off;
        cand.tm_hour = 0;
        cand.tm_min = 0;
        cand.tm_sec = 0;
        time_t day_start = jb_timegm(&cand);
        struct tm day_tm;
        gmtime_r(&day_start, &day_tm);
        int wday = day_tm.tm_wday == 0 ? 7 : day_tm.tm_wday;
        time_t local_ts = day_start + target_sec;
        if (t->kind == SCHED_KIND_DAILY) {
            /* every day */
        } else if (t->kind == SCHED_KIND_WEEKLY) {
            if (!t->days[wday]) continue;
        }
        if (day_off == 0 && local_ts <= local_now) continue;
        if (day_off > 0 && local_ts <= local_now) continue;
        return local_ts - (int64_t)offset_min * 60;
    }
    return 0;
}

static void format_slot(time_t utc, int offset_min, char out[32])
{
    time_t local_t = utc + (int64_t)offset_min * 60;
    struct tm tm;
    gmtime_r(&local_t, &tm);
    strftime(out, 32, "%Y-%m-%d %H:%M", &tm);
}

static void add_iso(cJSON *o, const char *key, time_t t)
{
    if (t <= 0) {
        cJSON_AddNullToObject(o, key);
        return;
    }
    char iso[24] = {0};
    system_time_format_iso(t, iso, sizeof(iso));
    if (iso[0]) cJSON_AddStringToObject(o, key, iso);
    else cJSON_AddNullToObject(o, key);
}

/* ------------------------------------------------------------------------- */
/* History                                                                   */
/* ------------------------------------------------------------------------- */

static void push_run_locked(const char *task_id, time_t scheduled_at, time_t started_at,
                            time_t finished_at, const char *job_id, int attempt,
                            const char *outcome, const char *code, uint32_t duration_ms)
{
    run_rec_t *r = &s_runs[s_run_head];
    memset(r, 0, sizeof(*r));
    strlcpy(r->task_id, task_id, sizeof(r->task_id));
    r->scheduled_at = scheduled_at;
    r->started_at = started_at;
    r->finished_at = finished_at;
    if (job_id) strlcpy(r->job_id, job_id, sizeof(r->job_id));
    r->attempt = attempt;
    strlcpy(r->outcome, outcome, sizeof(r->outcome));
    strlcpy(r->code, code, sizeof(r->code));
    r->duration_ms = duration_ms;
    s_run_head = (s_run_head + 1) % RUN_HISTORY;
    if (s_run_count < RUN_HISTORY) s_run_count++;
}

static void record_immediate_locked(sched_task_t *t, const char *outcome, const char *code,
                                    time_t scheduled_wall)
{
    time_t now = system_time_now();
    push_run_locked(t->id, scheduled_wall, 0, now, "", 0, outcome, code, 0);
    strlcpy(t->last_outcome, outcome, sizeof(t->last_outcome));
    strlcpy(t->last_code, code, sizeof(t->last_code));
    t->last_run_wall = now;
}

/* ------------------------------------------------------------------------- */
/* Config reconcile                                                          */
/* ------------------------------------------------------------------------- */

static void free_task_fields(sched_task_t *t)
{
    free(t->task_json);
    free(t->action_params_json);
    t->task_json = NULL;
    t->action_params_json = NULL;
}

static sched_task_t *find_task_locked(const char *id)
{
    for (int i = 0; i < MAX_TASKS; i++) {
        if (s_tasks[i].used && strcmp(s_tasks[i].id, id) == 0) return &s_tasks[i];
    }
    return NULL;
}

static void reset_task_schedule_locked(sched_task_t *t, time_t now_utc, int64_t now_mono,
                                       bool time_fresh, int offset_min)
{
    t->next_mono_ms = 0;
    t->next_wall_utc = 0;
    t->calendar_waiting = false;
    t->retry_pending = false;
    t->retry_due_mono_ms = 0;
    t->attempt_num = 0;
    t->job_running = false;
    t->active_job_id[0] = '\0';
    if (!t->enabled) return;
    if (t->kind == SCHED_KIND_INTERVAL) {
        t->next_mono_ms = now_mono + (int64_t)t->every_sec * 1000;
    } else {
        if (time_fresh && now_utc > 0) {
            t->next_wall_utc = compute_next_calendar(t, now_utc, offset_min);
        } else {
            t->calendar_waiting = true;
            t->next_wall_utc = 0;
        }
    }
}

static void parse_runtime_task(sched_task_t *t, const cJSON *task)
{
    const cJSON *en = cJSON_GetObjectItemCaseSensitive(task, "enabled");
    t->enabled = cJSON_IsTrue(en);
    const cJSON *to = cJSON_GetObjectItemCaseSensitive(task, "timeoutSec");
    t->timeout_sec = (to && cJSON_IsNumber(to)) ? (int)to->valuedouble : 15;
    const cJSON *rt = cJSON_GetObjectItemCaseSensitive(task, "retries");
    t->retries = (rt && cJSON_IsNumber(rt)) ? (int)rt->valuedouble : 0;

    const cJSON *sched = cJSON_GetObjectItemCaseSensitive(task, "schedule");
    const cJSON *kind = sched ? cJSON_GetObjectItemCaseSensitive(sched, "kind") : NULL;
    const char *ks = (kind && cJSON_IsString(kind)) ? kind->valuestring : "interval";
    memset(t->days, 0, sizeof(t->days));
    t->every_sec = 0;
    t->at_minutes = 0;
    if (strcmp(ks, "daily") == 0) t->kind = SCHED_KIND_DAILY;
    else if (strcmp(ks, "weekly") == 0) t->kind = SCHED_KIND_WEEKLY;
    else t->kind = SCHED_KIND_INTERVAL;
    if (t->kind == SCHED_KIND_INTERVAL) {
        const cJSON *ev = cJSON_GetObjectItemCaseSensitive(sched, "everySec");
        t->every_sec = (ev && cJSON_IsNumber(ev)) ? (int)ev->valuedouble : 60;
    } else {
        const cJSON *at = cJSON_GetObjectItemCaseSensitive(sched, "at");
        t->at_minutes = parse_hhmm(at && cJSON_IsString(at) ? at->valuestring : "");
        if (t->at_minutes < 0) t->at_minutes = 0;
        if (t->kind == SCHED_KIND_WEEKLY) {
            const cJSON *days = cJSON_GetObjectItemCaseSensitive(sched, "days");
            for (const cJSON *d = days ? days->child : NULL; d; d = d->next) {
                if (cJSON_IsNumber(d)) {
                    int di = (int)d->valuedouble;
                    if (di >= 1 && di <= 7) t->days[di] = true;
                }
            }
        }
    }

    const cJSON *action = cJSON_GetObjectItemCaseSensitive(task, "action");
    const cJSON *ak = action ? cJSON_GetObjectItemCaseSensitive(action, "kind") : NULL;
    const char *aks = (ak && cJSON_IsString(ak)) ? ak->valuestring : "diagnostic";
    t->action_scan = (strcmp(aks, "wifiScan") == 0);
    free(t->action_params_json);
    t->action_params_json = NULL;
    const cJSON *params = action ? cJSON_GetObjectItemCaseSensitive(action, "params") : NULL;
    if (params) {
        t->action_params_json = cJSON_PrintUnformatted(params);
    } else {
        t->action_params_json = strdup("{}");
    }
    t->action_diag_type[0] = '\0';
    if (!t->action_scan && params) {
        const cJSON *ty = cJSON_GetObjectItemCaseSensitive(params, "type");
        if (ty && cJSON_IsString(ty)) strlcpy(t->action_diag_type, ty->valuestring, sizeof(t->action_diag_type));
    }
}

static void reconcile_config(void)
{
    cJSON *snap = config_store_get_snapshot();
    if (!snap) return;
    int offset = system_time_utc_offset_min();
    time_t now_utc = system_time_now();
    bool time_fresh = system_time_is_fresh();
    int64_t now_mono = mono_ms();
    const cJSON *arr = cJSON_GetObjectItemCaseSensitive(snap, "tasks");

    /* mark existing tasks to detect deletions */
    bool seen[MAX_TASKS] = {0};
    for (const cJSON *task = arr ? arr->child : NULL; task; task = task->next) {
        const cJSON *jid = cJSON_GetObjectItemCaseSensitive(task, "id");
        if (!jid || !cJSON_IsString(jid)) continue;
        char *json = cJSON_PrintUnformatted(task);
        if (!json) continue;
        bool changed = false;
        sched_task_t *t = NULL;
        xSemaphoreTakeRecursive(s_lock, portMAX_DELAY);
        t = find_task_locked(jid->valuestring);
        int idx = -1;
        if (t) {
            idx = (int)(t - s_tasks);
            seen[idx] = true;
            if (t->task_json && strcmp(t->task_json, json) == 0) {
                xSemaphoreGiveRecursive(s_lock);
                cJSON_free(json);
                continue;
            }
        } else {
            for (int i = 0; i < MAX_TASKS; i++) {
                if (!s_tasks[i].used) {
                    t = &s_tasks[i];
                    idx = i;
                    seen[i] = true;
                    memset(t, 0, sizeof(*t));
                    t->used = true;
                    strlcpy(t->id, jid->valuestring, sizeof(t->id));
                    break;
                }
            }
            if (!t) {
                xSemaphoreGiveRecursive(s_lock);
                cJSON_free(json);
                continue;
            }
        }
        changed = true;
        bool had_job = t->job_running;
        char old_job[16] = {0};
        if (had_job) strlcpy(old_job, t->active_job_id, sizeof(old_job));
        /* clear job state; cancel outside lock */
        t->job_running = false;
        t->active_job_id[0] = '\0';
        t->retry_pending = false;
        free(t->task_json);
        t->task_json = json; /* take ownership */
        parse_runtime_task(t, task);
        reset_task_schedule_locked(t, now_utc, now_mono, time_fresh, offset);
        xSemaphoreGiveRecursive(s_lock);
        if (had_job && old_job[0]) {
            jobs_cancel(old_job);
        }
        (void)changed;
    }
    /* remove deleted tasks */
    char cancel_ids[MAX_TASKS][16];
    int cancel_n = 0;
    xSemaphoreTakeRecursive(s_lock, portMAX_DELAY);
    for (int i = 0; i < MAX_TASKS; i++) {
        if (s_tasks[i].used && !seen[i]) {
            if (s_tasks[i].active_job_id[0] && cancel_n < MAX_TASKS) {
                strlcpy(cancel_ids[cancel_n++], s_tasks[i].active_job_id, 16);
            }
            free_task_fields(&s_tasks[i]);
            memset(&s_tasks[i], 0, sizeof(s_tasks[i]));
        }
    }
    xSemaphoreGiveRecursive(s_lock);
    for (int i = 0; i < cancel_n; i++) jobs_cancel(cancel_ids[i]);
    cJSON_Delete(snap);
}

/* ------------------------------------------------------------------------- */
/* Dispatch and completion                                                   */
/* ------------------------------------------------------------------------- */

static void sched_job_done_cb(const char *job_id, yb_job_state_t state,
                              const char *result_json, const char *error_json, void *arg)
{
    done_ctx_t *ctx = (done_ctx_t *)arg;
    if (!ctx) return;
    char task_id[33];
    strlcpy(task_id, ctx->task_id, sizeof(task_id));
    free(ctx);

    xSemaphoreTakeRecursive(s_lock, portMAX_DELAY);
    sched_task_t *t = find_task_locked(task_id);
    if (!t || strcmp(t->active_job_id, job_id) != 0) {
        xSemaphoreGiveRecursive(s_lock);
        return;
    }
    bool skip_busy = t->skip_busy_on_done;
    bool timed_out = t->timeout_on_done;
    int attempt = t->attempt_num;
    time_t scheduled_wall = t->scheduled_wall;
    time_t started_wall = t->started_wall;
    int64_t started_mono = t->started_mono_ms;
    bool action_scan = t->action_scan;
    int retries_allowed = t->retries;
    bool enabled = t->enabled;
    int64_t next_mono = t->next_mono_ms;
    time_t next_wall = t->next_wall_utc;
    bool is_interval = (t->kind == SCHED_KIND_INTERVAL);

    char outcome[24] = "failed";
    char code[32] = "ERROR";
    bool failed = true;
    bool retryable = false;

    if (skip_busy) {
        strlcpy(outcome, "skipped_busy", sizeof(outcome));
        strlcpy(code, "BUSY", sizeof(code));
        failed = false;
    } else if (state == YB_JOB_CANCELED) {
        if (timed_out) {
            strlcpy(outcome, "failed", sizeof(outcome));
            strlcpy(code, "TIMEOUT", sizeof(code));
            failed = true;
            retryable = !action_scan;
        } else {
            strlcpy(outcome, "canceled", sizeof(outcome));
            strlcpy(code, "CANCELED", sizeof(code));
            failed = false;
        }
    } else if (state == YB_JOB_SUCCEEDED && action_scan) {
        /* Successful scans return the cache, not a diagnostic {ok,code}.
         * Avoid parsing the entire AP list solely for the outcome. */
        strlcpy(outcome, "success", sizeof(outcome));
        strlcpy(code, "OK", sizeof(code));
        failed = false;
    } else if (state == YB_JOB_SUCCEEDED && result_json) {
        cJSON *res = cJSON_Parse(result_json);
        bool ok = false;
        const char *rc = "OK";
        if (res) {
            const cJSON *jok = cJSON_GetObjectItemCaseSensitive(res, "ok");
            ok = cJSON_IsTrue(jok);
            const cJSON *jcode = cJSON_GetObjectItemCaseSensitive(res, "code");
            if (jcode && cJSON_IsString(jcode)) rc = jcode->valuestring;
        }
        if (ok) {
            strlcpy(outcome, "success", sizeof(outcome));
            strlcpy(code, "OK", sizeof(code));
            failed = false;
        } else {
            strlcpy(outcome, "failed", sizeof(outcome));
            strlcpy(code, rc, sizeof(code));
            failed = true;
            if (!action_scan &&
                (strcmp(rc, "TARGET_TIMEOUT") == 0 || strcmp(rc, "DNS_TIMEOUT") == 0)) {
                retryable = true;
            }
        }
        if (res) cJSON_Delete(res);
    } else {
        bool retry_flag = false;
        if (error_json) {
            cJSON *err = cJSON_Parse(error_json);
            if (err) {
                const cJSON *jc = cJSON_GetObjectItemCaseSensitive(err, "code");
                if (jc && cJSON_IsString(jc)) strlcpy(code, jc->valuestring, sizeof(code));
                const cJSON *jr = cJSON_GetObjectItemCaseSensitive(err, "retryable");
                retry_flag = cJSON_IsTrue(jr);
                cJSON_Delete(err);
            }
        }
        strlcpy(outcome, "failed", sizeof(outcome));
        failed = true;
        /* Only temporary DNS/connection timeouts are retried for scheduled runs. */
        retryable = !action_scan && retry_flag &&
                    (strcmp(code, "TARGET_TIMEOUT") == 0 || strcmp(code, "DNS_TIMEOUT") == 0);
    }

    int64_t now_mono = mono_ms();
    time_t now_wall = system_time_now();
    uint32_t duration_ms = started_mono > 0 ? (uint32_t)(now_mono - started_mono) : 0;

    push_run_locked(t->id, scheduled_wall, started_wall, now_wall, job_id, attempt,
                    outcome, code, duration_ms);
    strlcpy(t->last_outcome, outcome, sizeof(t->last_outcome));
    strlcpy(t->last_code, code, sizeof(t->last_code));
    t->last_run_wall = now_wall;
    if (failed) {
        t->consecutive_failures++;
    } else if (strcmp(outcome, "success") == 0) {
        t->consecutive_failures = 0;
    }

    t->job_running = false;
    t->active_job_id[0] = '\0';
    t->skip_busy_on_done = false;
    t->timeout_on_done = false;
    t->job_started_recorded = false;

    bool do_retry = false;
    if (failed && retryable && enabled && (attempt - 1) < retries_allowed) {
        int64_t delay_ms = (attempt == 1) ? 5000 : 15000;
        int64_t retry_at = now_mono + delay_ms;
        bool crosses = false;
        if (is_interval) {
            if (next_mono > 0 && retry_at >= next_mono) crosses = true;
        } else {
            time_t now_utc = system_time_now();
            if (now_utc > 0 && next_wall > 0 &&
                now_utc + delay_ms / 1000 >= next_wall) {
                crosses = true;
            }
            if (!system_time_is_fresh()) crosses = true;
        }
        if (!crosses) {
            t->retry_pending = true;
            t->retry_due_mono_ms = retry_at;
            t->pending_attempt = attempt + 1;
            do_retry = true;
        }
    }
    (void)do_retry;
    xSemaphoreGiveRecursive(s_lock);
}

/* forward helper to dispatch */
static void dispatch_task_locked(sched_task_t *t, time_t now_wall, int64_t now_mono,
                                 bool sta_online, int active_sessions,
                                 bool is_retry, bool manual);

/* ------------------------------------------------------------------------- */
/* Main scheduler task                                                       */
/* ------------------------------------------------------------------------- */

static void scheduler_task(void *arg)
{
    (void)arg;
    s_runtime_initialized = true;
    for (;;) {
        if (s_dirty) {
            s_dirty = false;
            reconcile_config();
        }
        int offset = system_time_utc_offset_min();
        bool time_fresh = system_time_is_fresh();
        time_t now_utc = system_time_now();
        int64_t now_mono = mono_ms();

        if (s_paused) {
            /* Pause scheduling during OTA/maintenance; no catch-up on resume. */
            xSemaphoreTakeRecursive(s_lock, portMAX_DELAY);
            if (!s_was_paused) {
                for (int i = 0; i < MAX_TASKS; i++) {
                    sched_task_t *t = &s_tasks[i];
                    if (t->used && t->enabled) {
                        reset_task_schedule_locked(t, now_utc, now_mono, time_fresh, offset);
                    }
                }
            }
            xSemaphoreGiveRecursive(s_lock);
            s_was_paused = true;
            vTaskDelay(pdMS_TO_TICKS(200));
            continue;
        }
        if (s_was_paused) {
            s_was_paused = false;
            xSemaphoreTakeRecursive(s_lock, portMAX_DELAY);
            for (int i = 0; i < MAX_TASKS; i++) {
                sched_task_t *t = &s_tasks[i];
                if (t->used && t->enabled) {
                    reset_task_schedule_locked(t, now_utc, now_mono, time_fresh, offset);
                }
            }
            xSemaphoreGiveRecursive(s_lock);
        }

        /* timezone change -> recompute calendar next future */
        if (offset != s_last_offset_min) {
            s_last_offset_min = offset;
            xSemaphoreTakeRecursive(s_lock, portMAX_DELAY);
            for (int i = 0; i < MAX_TASKS; i++) {
                sched_task_t *t = &s_tasks[i];
                if (t->used && t->enabled && t->kind != SCHED_KIND_INTERVAL) {
                    t->next_wall_utc = time_fresh && now_utc > 0
                                           ? compute_next_calendar(t, now_utc, offset)
                                           : 0;
                    t->calendar_waiting = !time_fresh;
                }
            }
            xSemaphoreGiveRecursive(s_lock);
        }

        /* recompute calendar tasks waiting for time sync */
        if (time_fresh) {
            xSemaphoreTakeRecursive(s_lock, portMAX_DELAY);
            for (int i = 0; i < MAX_TASKS; i++) {
                sched_task_t *t = &s_tasks[i];
                if (t->used && t->enabled && t->kind != SCHED_KIND_INTERVAL &&
                    t->next_wall_utc == 0 && now_utc > 0) {
                    t->next_wall_utc = compute_next_calendar(t, now_utc, offset);
                    t->calendar_waiting = false;
                }
            }
            xSemaphoreGiveRecursive(s_lock);
        }

        bool sta_online = false;
        int active_sessions = 0;
        if (s_env_fn) s_env_fn(&sta_online, &active_sessions, s_env_arg);

        /* 1. monitor active jobs: queued too long / timeout */
        char cancel_ids[4][16] = {{0}};
        int cancel_n = 0;
        xSemaphoreTakeRecursive(s_lock, portMAX_DELAY);
        for (int i = 0; i < MAX_TASKS; i++) {
            sched_task_t *t = &s_tasks[i];
            if (!t->used || !t->job_running || !t->active_job_id[0]) continue;
            yb_job_state_t st;
            bool found = jobs_query(t->active_job_id, &st, NULL, 0, NULL, 0, NULL);
            if (!found) {
                /* job vanished (should not happen); clear slot */
                push_run_locked(t->id, t->scheduled_wall, t->started_wall, system_time_now(),
                                t->active_job_id, t->attempt_num, "failed", "JOB_LOST", 0);
                t->job_running = false;
                t->active_job_id[0] = '\0';
                continue;
            }
            if (st == YB_JOB_QUEUED) {
                if (now_mono - t->submitted_mono_ms >= SKIP_BUSY_MS) {
                    t->skip_busy_on_done = true;
                    if (cancel_n < 4) strlcpy(cancel_ids[cancel_n++], t->active_job_id, 16);
                }
            } else if (st == YB_JOB_RUNNING) {
                if (!t->job_started_recorded) {
                    t->job_started_recorded = true;
                    t->started_mono_ms = now_mono;
                    t->started_wall = system_time_now();
                }
                if (now_mono - t->started_mono_ms >= clamp_job_timeout_ms(t)) {
                    t->timeout_on_done = true;
                    if (cancel_n < 4) strlcpy(cancel_ids[cancel_n++], t->active_job_id, 16);
                }
            }
        }
        xSemaphoreGiveRecursive(s_lock);
        for (int i = 0; i < cancel_n; i++) jobs_cancel(cancel_ids[i]);

        /* 2. retries due */
        xSemaphoreTakeRecursive(s_lock, portMAX_DELAY);
        /* The scheduler is the sole owner. On S3 keep board-sized scratch
         * arrays in external BSS, on classic keep the smaller stack arrays. */
#if CONFIG_SPIRAM_ALLOW_BSS_SEG_EXTERNAL_MEMORY
        static char due_ids[MAX_TASKS][33] EXT_RAM_BSS_ATTR;
#else
        char due_ids[MAX_TASKS][33];
#endif
        int due_n = 0;
        for (int i = 0; i < MAX_TASKS; i++) {
            sched_task_t *t = &s_tasks[i];
            if (t->used && t->enabled && t->retry_pending && !t->job_running &&
                now_mono >= t->retry_due_mono_ms) {
                t->retry_pending = false;
                strlcpy(due_ids[due_n++], t->id, 33);
            }
        }
        xSemaphoreGiveRecursive(s_lock);
        for (int i = 0; i < due_n; i++) {
            xSemaphoreTakeRecursive(s_lock, portMAX_DELAY);
            sched_task_t *t = find_task_locked(due_ids[i]);
            if (t && t->enabled && !t->job_running) {
                /* attempt number increments at dispatch */
                t->pending_attempt = t->attempt_num + 1;
                dispatch_task_locked(t, system_time_now(), mono_ms(), sta_online, active_sessions, true, false);
            }
            xSemaphoreGiveRecursive(s_lock);
        }

        /* 3. due tasks, sorted by id */
        typedef struct {
            char id[33];
            int64_t scheduled_mono;
            time_t scheduled_wall;
            bool calendar;
            char slot[32];
        } due_t;
#if CONFIG_SPIRAM_ALLOW_BSS_SEG_EXTERNAL_MEMORY
        static due_t dues[MAX_TASKS] EXT_RAM_BSS_ATTR;
#else
        due_t dues[MAX_TASKS];
#endif
        int due_count = 0;
        xSemaphoreTakeRecursive(s_lock, portMAX_DELAY);
        for (int i = 0; i < MAX_TASKS; i++) {
            sched_task_t *t = &s_tasks[i];
            if (!t->used || !t->enabled) continue;
            if (t->kind == SCHED_KIND_INTERVAL) {
                if (t->next_mono_ms > 0 && now_mono >= t->next_mono_ms) {
                    due_t *d = &dues[due_count++];
                    strlcpy(d->id, t->id, sizeof(d->id));
                    d->scheduled_mono = t->next_mono_ms;
                    d->scheduled_wall = time_fresh ? now_utc : 0;
                    d->calendar = false;
                    d->slot[0] = '\0';
                    /* advance fixed-period monotonic schedule, no catch-up burst */
                    do {
                        t->next_mono_ms += (int64_t)t->every_sec * 1000;
                    } while (t->next_mono_ms <= now_mono);
                }
            } else {
                if (t->next_wall_utc > 0 && now_utc > 0 && now_utc >= t->next_wall_utc) {
                    due_t *d = &dues[due_count++];
                    strlcpy(d->id, t->id, sizeof(d->id));
                    d->scheduled_wall = t->next_wall_utc;
                    d->scheduled_mono = now_mono;
                    d->calendar = true;
                    format_slot(t->next_wall_utc, offset, d->slot);
                    /* advance to next future slot */
                    time_t base = now_utc + 1;
                    t->next_wall_utc = compute_next_calendar(t, base, offset);
                }
            }
        }
        xSemaphoreGiveRecursive(s_lock);

        /* sort due tasks by task id ascending */
        for (int i = 1; i < due_count; i++) {
            for (int j = i; j > 0 && strcmp(dues[j - 1].id, dues[j].id) > 0; j--) {
                due_t tmp = dues[j];
                dues[j] = dues[j - 1];
                dues[j - 1] = tmp;
            }
        }

        for (int di = 0; di < due_count; di++) {
            due_t *d = &dues[di];
            xSemaphoreTakeRecursive(s_lock, portMAX_DELAY);
            sched_task_t *t = find_task_locked(d->id);
            if (!t || !t->enabled) {
                xSemaphoreGiveRecursive(s_lock);
                continue;
            }
            if (t->job_running || t->retry_pending) {
                record_immediate_locked(t, "skipped_busy", "BUSY", d->scheduled_wall);
                xSemaphoreGiveRecursive(s_lock);
                continue;
            }
            bool proceed = true;
            if (d->calendar) {
                char marker[32] = {0};
                esp_err_t merr = config_store_task_marker_get(t->id, marker, sizeof(marker));
                if (merr == ESP_OK && marker[0] && strcmp(marker, d->slot) == 0) {
                    /* already triggered for this slot (clock rollback/reboot) */
                    proceed = false;
                } else if (config_store_task_marker_set(t->id, d->slot) != ESP_OK) {
                    record_immediate_locked(t, "skipped", "PERSIST_FAILED", d->scheduled_wall);
                    proceed = false;
                    ESP_LOGE(TAG, "task %s marker persist failed; skip", t->id);
                }
            }
            if (proceed) {
                t->scheduled_wall = d->scheduled_wall;
                t->scheduled_mono_ms = d->scheduled_mono;
                t->pending_attempt = 1;
                dispatch_task_locked(t, system_time_now(), now_mono, sta_online, active_sessions, false, false);
            }
            xSemaphoreGiveRecursive(s_lock);
        }

        vTaskDelay(pdMS_TO_TICKS(200));
    }
}

/* Dispatches under recursive lock; releases lock around external job submit
 * calls?  The lock is recursive so calling jobs_submit while holding it is
 * safe: jobs worker never calls back synchronously on submit. */
static void dispatch_task_locked(sched_task_t *t, time_t now_wall, int64_t now_mono,
                                 bool sta_online, int active_sessions,
                                 bool is_retry, bool manual)
{
    (void)now_wall;
    if (!t || t->job_running) return;
    if (!manual && !t->enabled) return;
    if (!sta_online) {
        record_immediate_locked(t, "skipped_offline", "OFFLINE", t->scheduled_wall);
        t->retry_pending = false;
        return;
    }
    if (t->action_scan) {
        if (active_sessions > 0 || !system_can_start_tool()) {
            record_immediate_locked(t, "skipped_resource", "RESOURCE", t->scheduled_wall);
            t->retry_pending = false;
            return;
        }
    } else {
        if (!system_can_start_tool()) {
            record_immediate_locked(t, "skipped_resource", "RESOURCE", t->scheduled_wall);
            t->retry_pending = false;
            return;
        }
    }

    cJSON *params = t->action_params_json ? cJSON_Parse(t->action_params_json) : NULL;
    if (!params) params = cJSON_CreateObject();
    done_ctx_t *ctx = calloc(1, sizeof(*ctx));
    if (!ctx) {
        cJSON_Delete(params);
        record_immediate_locked(t, "skipped_resource", "LOW_RESOURCE", t->scheduled_wall);
        return;
    }
    strlcpy(ctx->task_id, t->id, sizeof(ctx->task_id));

    yb_job_t *job = NULL;
    if (t->action_scan) {
        if (s_scan_submit) job = s_scan_submit(params, t->id, sched_job_done_cb, ctx);
    } else {
        job = net_tools_submit_diagnostic(params, 0, sched_job_done_cb, ctx);
    }
    cJSON_Delete(params);
    if (!job) {
        free(ctx);
        record_immediate_locked(t, "skipped_busy", "BUSY", t->scheduled_wall);
        t->retry_pending = false;
        return;
    }
    strlcpy(t->active_job_id, job_id(job), sizeof(t->active_job_id));
    t->job_running = true;
    t->job_started_recorded = false;
    t->skip_busy_on_done = false;
    t->timeout_on_done = false;
    t->submitted_mono_ms = now_mono;
    t->started_mono_ms = 0;
    t->started_wall = 0;
    if (!is_retry) t->attempt_num = 1;
    else t->attempt_num = t->pending_attempt;
    if (t->scheduled_wall == 0 && system_time_is_fresh()) t->scheduled_wall = system_time_now();
}

/* ------------------------------------------------------------------------- */
/* Public API                                                                */
/* ------------------------------------------------------------------------- */

static void scheduler_event_handler(void *arg, esp_event_base_t base, int32_t id, void *data)
{
    (void)arg;
    (void)data;
    if (base == YB_EVENT && id == YB_EVENT_CONFIG_CHANGED) {
        s_dirty = true;
    }
}

esp_err_t scheduler_init(void)
{
    if (s_lock && s_task) return ESP_OK;
    if (!s_lock) s_lock = xSemaphoreCreateRecursiveMutex();
    if (!s_lock) return ESP_ERR_NO_MEM;
    memset(s_tasks, 0, sizeof(s_tasks));
    memset(s_runs, 0, sizeof(s_runs));
    s_run_head = 0;
    s_run_count = 0;
    s_dirty = true;
    if (!s_ev_inst) {
        if (esp_event_handler_instance_register(YB_EVENT, ESP_EVENT_ANY_ID,
                                                scheduler_event_handler, NULL, &s_ev_inst) != ESP_OK) {
            s_ev_inst = NULL;
            vSemaphoreDelete(s_lock);
            s_lock = NULL;
            return ESP_ERR_NO_MEM;
        }
    }
    if (xTaskCreate(scheduler_task, "scheduler", 5120, NULL, 3, &s_task) != pdPASS) {
        s_task = NULL;
        if (s_ev_inst) {
            esp_event_handler_instance_unregister(YB_EVENT, ESP_EVENT_ANY_ID, s_ev_inst);
            s_ev_inst = NULL;
        }
        vSemaphoreDelete(s_lock);
        s_lock = NULL;
        return ESP_ERR_NO_MEM;
    }
    return ESP_OK;
}

bool scheduler_ready(void)
{
    return s_lock != NULL && s_task != NULL;
}

void scheduler_notify_config_changed(void)
{
    s_dirty = true;
}

void scheduler_set_environment_provider(scheduler_env_fn fn, void *arg)
{
    s_env_fn = fn;
    s_env_arg = arg;
}

void scheduler_set_scan_submitter(scheduler_scan_submit_fn fn)
{
    s_scan_submit = fn;
}

void scheduler_set_paused(bool paused)
{
    s_paused = paused;
}

void scheduler_reset_runtime(void)
{
    if (!s_lock) return;
    s_dirty = true;
}

int scheduler_run_now(const char *task_id, char *job_id_buf, size_t job_id_sz,
                      char *err_code, size_t code_sz, char *err_msg, size_t msg_sz)
{
    if (err_code && code_sz) err_code[0] = '\0';
    if (err_msg && msg_sz) err_msg[0] = '\0';
    if (job_id_buf && job_id_sz) job_id_buf[0] = '\0';
    if (!scheduler_ready()) {
        if (err_code && code_sz) strlcpy(err_code, "LOW_RESOURCE", code_sz);
        if (err_msg && msg_sz) strlcpy(err_msg, "调度任务未就绪", msg_sz);
        return -2;
    }
    xSemaphoreTakeRecursive(s_lock, portMAX_DELAY);
    sched_task_t *t = find_task_locked(task_id);
    if (!t) {
        xSemaphoreGiveRecursive(s_lock);
        if (err_code && code_sz) strlcpy(err_code, "NOT_FOUND", code_sz);
        if (err_msg && msg_sz) strlcpy(err_msg, "任务不存在", msg_sz);
        return -1;
    }
    if (t->job_running || t->retry_pending) {
        xSemaphoreGiveRecursive(s_lock);
        if (err_code && code_sz) strlcpy(err_code, "BUSY", code_sz);
        if (err_msg && msg_sz) strlcpy(err_msg, "任务正在执行或有待执行的重试", msg_sz);
        return -2;
    }
    bool sta_online = false;
    int active_sessions = 0;
    if (s_env_fn) s_env_fn(&sta_online, &active_sessions, s_env_arg);
    time_t now_wall = system_time_now();
    t->scheduled_wall = now_wall;
    t->scheduled_mono_ms = mono_ms();
    t->pending_attempt = 1;
    t->last_outcome[0] = '\0';
    t->last_code[0] = '\0';
    dispatch_task_locked(t, now_wall, mono_ms(), sta_online, active_sessions, false, true);
    if (t->job_running && t->active_job_id[0]) {
        if (job_id_buf && job_id_sz) strlcpy(job_id_buf, t->active_job_id, job_id_sz);
        xSemaphoreGiveRecursive(s_lock);
        return 0;
    }
    if (err_code && code_sz) strlcpy(err_code, t->last_code[0] ? t->last_code : "SKIPPED", code_sz);
    if (err_msg && msg_sz) {
        if (strcmp(t->last_outcome, "skipped_offline") == 0) strlcpy(err_msg, "设备未连接 Wi-Fi", msg_sz);
        else if (strcmp(t->last_outcome, "skipped_resource") == 0) strlcpy(err_msg, "设备资源不足或正在维护", msg_sz);
        else strlcpy(err_msg, "任务暂时无法执行", msg_sz);
    }
    xSemaphoreGiveRecursive(s_lock);
    return -2;
}

cJSON *scheduler_runs_for_task(const char *task_id)
{
    cJSON *arr = cJSON_CreateArray();
    if (!arr || !task_id) return arr;
    if (!scheduler_ready()) return arr;
    xSemaphoreTakeRecursive(s_lock, portMAX_DELAY);
    for (int i = 0; i < s_run_count; i++) {
        int idx = (s_run_head - 1 - i + RUN_HISTORY * 2) % RUN_HISTORY;
        run_rec_t *r = &s_runs[idx];
        if (strcmp(r->task_id, task_id) != 0) continue;
        cJSON *o = cJSON_CreateObject();
        if (!o) continue;
        add_iso(o, "scheduledAt", r->scheduled_at);
        add_iso(o, "startedAt", r->started_at);
        add_iso(o, "finishedAt", r->finished_at);
        if (r->job_id[0]) cJSON_AddStringToObject(o, "jobId", r->job_id);
        else cJSON_AddNullToObject(o, "jobId");
        cJSON_AddNumberToObject(o, "attempt", r->attempt);
        cJSON_AddStringToObject(o, "outcome", r->outcome);
        cJSON_AddStringToObject(o, "code", r->code);
        cJSON_AddNumberToObject(o, "durationMs", r->duration_ms);
        cJSON_AddItemToArray(arr, o);
    }
    xSemaphoreGiveRecursive(s_lock);
    return arr;
}

static void add_runtime_fields(cJSON *out, sched_task_t *t, int64_t now_mono, time_t now_utc,
                               bool time_fresh, int offset)
{
    if (!t) {
        cJSON_AddStringToObject(out, "state", "disabled");
        cJSON_AddNullToObject(out, "nextRunAt");
        cJSON_AddNumberToObject(out, "consecutiveFailures", 0);
        cJSON_AddNullToObject(out, "lastOutcome");
        cJSON_AddNullToObject(out, "lastCode");
        cJSON_AddNullToObject(out, "lastRunAt");
        cJSON_AddNullToObject(out, "activeJobId");
        return;
    }
    const char *state = "scheduled";
    if (!t->enabled) state = "disabled";
    else if (t->job_running) state = "running";
    else if (t->retry_pending) state = "retry_pending";
    else if (t->kind != SCHED_KIND_INTERVAL && !time_fresh) state = "waiting_time";
    cJSON_AddStringToObject(out, "state", state);
    if (t->enabled) {
        if (t->kind == SCHED_KIND_INTERVAL) {
            if (time_fresh && now_utc > 0 && t->next_mono_ms > 0) {
                int64_t delta_s = (t->next_mono_ms - now_mono) / 1000;
                if (delta_s < 0) delta_s = 0;
                time_t wall = now_utc + delta_s;
                add_iso(out, "nextRunAt", wall);
            } else {
                cJSON_AddNullToObject(out, "nextRunAt");
            }
        } else {
            if (time_fresh && t->next_wall_utc > 0) add_iso(out, "nextRunAt", t->next_wall_utc);
            else cJSON_AddNullToObject(out, "nextRunAt");
        }
    } else {
        cJSON_AddNullToObject(out, "nextRunAt");
    }
    cJSON_AddNumberToObject(out, "consecutiveFailures", t->consecutive_failures);
    if (t->last_outcome[0]) cJSON_AddStringToObject(out, "lastOutcome", t->last_outcome);
    else cJSON_AddNullToObject(out, "lastOutcome");
    if (t->last_code[0]) cJSON_AddStringToObject(out, "lastCode", t->last_code);
    else cJSON_AddNullToObject(out, "lastCode");
    add_iso(out, "lastRunAt", t->last_run_wall);
    if (t->active_job_id[0]) cJSON_AddStringToObject(out, "activeJobId", t->active_job_id);
    else cJSON_AddNullToObject(out, "activeJobId");
    (void)offset;
}

cJSON *scheduler_tasks_view(void)
{
    if (!scheduler_ready()) return NULL;
    cJSON *snap = config_store_get_snapshot();
    if (!snap) return NULL;
    cJSON *arr = cJSON_CreateArray();
    const cJSON *tasks = cJSON_GetObjectItemCaseSensitive(snap, "tasks");
    int64_t now_mono = mono_ms();
    time_t now_utc = system_time_now();
    bool fresh = system_time_is_fresh();
    int offset = system_time_utc_offset_min();
    xSemaphoreTakeRecursive(s_lock, portMAX_DELAY);
    for (const cJSON *jt = tasks ? tasks->child : NULL; jt; jt = jt->next) {
        cJSON *item = cJSON_Duplicate(jt, true);
        if (!item) continue;
        const cJSON *jid = cJSON_GetObjectItemCaseSensitive(jt, "id");
        sched_task_t *t = (jid && cJSON_IsString(jid)) ? find_task_locked(jid->valuestring) : NULL;
        add_runtime_fields(item, t, now_mono, now_utc, fresh, offset);
        cJSON_AddItemToArray(arr, item);
    }
    xSemaphoreGiveRecursive(s_lock);
    cJSON_Delete(snap);
    return arr;
}

cJSON *scheduler_task_view(const char *id, char *err_code, size_t code_sz,
                           char *err_msg, size_t msg_sz)
{
    if (err_code && code_sz) err_code[0] = '\0';
    if (err_msg && msg_sz) err_msg[0] = '\0';
    if (!scheduler_ready()) {
        if (err_code && code_sz) strlcpy(err_code, "LOW_RESOURCE", code_sz);
        if (err_msg && msg_sz) strlcpy(err_msg, "调度任务未就绪", msg_sz);
        return NULL;
    }
    cJSON *snap = config_store_get_snapshot();
    if (!snap) return NULL;
    const cJSON *tasks = cJSON_GetObjectItemCaseSensitive(snap, "tasks");
    cJSON *found = NULL;
    int64_t now_mono = mono_ms();
    time_t now_utc = system_time_now();
    bool fresh = system_time_is_fresh();
    int offset = system_time_utc_offset_min();
    xSemaphoreTakeRecursive(s_lock, portMAX_DELAY);
    for (const cJSON *jt = tasks ? tasks->child : NULL; jt; jt = jt->next) {
        const cJSON *jid = cJSON_GetObjectItemCaseSensitive(jt, "id");
        if (jid && cJSON_IsString(jid) && strcmp(jid->valuestring, id) == 0) {
            found = cJSON_Duplicate(jt, true);
            sched_task_t *t = find_task_locked(id);
            add_runtime_fields(found, t, now_mono, now_utc, fresh, offset);
            break;
        }
    }
    xSemaphoreGiveRecursive(s_lock);
    cJSON_Delete(snap);
    if (!found) {
        if (err_code && code_sz) strlcpy(err_code, "NOT_FOUND", code_sz);
        if (err_msg && msg_sz) strlcpy(err_msg, "任务不存在", msg_sz);
    }
    return found;
}
