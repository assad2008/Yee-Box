#include "jobs.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "freertos/semphr.h"
#include "esp_attr.h"
#include "esp_log.h"
#include "esp_heap_caps.h"
#include "esp_timer.h"

#include "board_config.h"

static const char *TAG = "jobs";

#define JOB_QUEUE_MAX        4
#define JOB_TERMINAL_KEEP    YB_BOARD_JOB_TERMINAL_KEEP
#define JOB_TERMINAL_MS      (10 * 60 * 1000)
/* One worker can run alongside a full queue and the terminal history. */
#define JOB_SLOTS            (JOB_QUEUE_MAX + 1 + JOB_TERMINAL_KEEP)

struct yb_job {
    bool used;
    char id[16];
    char type[24];
    yb_job_fn_t fn;
    char *input;
    uint64_t owner_tag;
    yb_job_done_cb_t done_cb;
    void *done_arg;

    yb_job_state_t state;
    char phase[32];
    int64_t created_mono_ms;
    int64_t started_mono_ms;
    int64_t finished_mono_ms;
    time_t created_wall;
    time_t started_wall;
    time_t finished_wall;
    char *result_json;
    char *error_json;
    bool cancel;
    uint32_t seq;
};

static struct yb_job s_jobs[JOB_SLOTS] EXT_RAM_BSS_ATTR;
static SemaphoreHandle_t s_lock;
static SemaphoreHandle_t s_wake;
static uint32_t s_next_seq;
static TaskHandle_t s_worker;

static void jobs_worker_task(void *arg);

static int64_t mono_ms(void)
{
    return esp_timer_get_time() / 1000;
}

static time_t wall_now(void)
{
    time_t t = time(NULL);
    return (t > 1577836800) ? t : 0;
}

static void free_job_fields(struct yb_job *j)
{
    free(j->input);
    free(j->result_json);
    free(j->error_json);
    j->input = NULL;
    j->result_json = NULL;
    j->error_json = NULL;
}

static bool state_terminal(yb_job_state_t st)
{
    return st == YB_JOB_SUCCEEDED || st == YB_JOB_FAILED || st == YB_JOB_CANCELED;
}

const char *job_state_name(yb_job_state_t st)
{
    switch (st) {
    case YB_JOB_QUEUED:    return "queued";
    case YB_JOB_RUNNING:   return "running";
    case YB_JOB_SUCCEEDED: return "succeeded";
    case YB_JOB_FAILED:    return "failed";
    case YB_JOB_CANCELED:  return "canceled";
    default:               return "failed";
    }
}

static const char *state_name(yb_job_state_t st)
{
    return job_state_name(st);
}

static void prune_terminal_locked(void)
{
    int64_t now = mono_ms();
    int terminal = 0;
    int oldest = -1;
    for (int i = 0; i < JOB_SLOTS; i++) {
        struct yb_job *j = &s_jobs[i];
        if (!j->used || !state_terminal(j->state)) continue;
        if (now - j->finished_mono_ms > JOB_TERMINAL_MS) {
            free_job_fields(j);
            memset(j, 0, sizeof(*j));
            continue;
        }
        terminal++;
        if (oldest < 0 || j->finished_mono_ms < s_jobs[oldest].finished_mono_ms ||
            (j->finished_mono_ms == s_jobs[oldest].finished_mono_ms &&
             j->seq < s_jobs[oldest].seq)) {
            oldest = i;
        }
    }
    /* Each terminal transition prunes under s_lock, so only one can overflow. */
    if (terminal > JOB_TERMINAL_KEEP) {
        free_job_fields(&s_jobs[oldest]);
        memset(&s_jobs[oldest], 0, sizeof(s_jobs[oldest]));
    }
}

static struct yb_job *find_locked(const char *id)
{
    if (!id) return NULL;
    for (int i = 0; i < JOB_SLOTS; i++) {
        if (s_jobs[i].used && strcmp(s_jobs[i].id, id) == 0) {
            return &s_jobs[i];
        }
    }
    return NULL;
}

static int queued_count_locked(void)
{
    int n = 0;
    for (int i = 0; i < JOB_SLOTS; i++) {
        if (s_jobs[i].used && s_jobs[i].state == YB_JOB_QUEUED) {
            n++;
        }
    }
    return n;
}

esp_err_t jobs_init(void)
{
    if (s_lock && s_wake && s_worker) return ESP_OK;
    if (!s_lock) s_lock = xSemaphoreCreateMutex();
    if (!s_wake) s_wake = xSemaphoreCreateBinary();
    if (!s_lock || !s_wake) {
        if (s_lock) { vSemaphoreDelete(s_lock); s_lock = NULL; }
        if (s_wake) { vSemaphoreDelete(s_wake); s_wake = NULL; }
        return ESP_ERR_NO_MEM;
    }
    memset(s_jobs, 0, sizeof(s_jobs));
    s_next_seq = 0;
    if (xTaskCreate(jobs_worker_task, "jobs", 8192, NULL, 4, &s_worker) != pdPASS) {
        s_worker = NULL;
        vSemaphoreDelete(s_lock);
        vSemaphoreDelete(s_wake);
        s_lock = NULL;
        s_wake = NULL;
        return ESP_ERR_NO_MEM;
    }
    return ESP_OK;
}

bool jobs_ready(void)
{
    return s_lock != NULL && s_wake != NULL && s_worker != NULL;
}

static void jobs_worker_task(void *arg)
{
    (void)arg;
    for (;;) {
        xSemaphoreTake(s_wake, portMAX_DELAY);

        for (;;) {
            struct yb_job *job = NULL;
            xSemaphoreTake(s_lock, portMAX_DELAY);
            int best = -1;
            uint32_t best_seq = UINT32_MAX;
            for (int i = 0; i < JOB_SLOTS; i++) {
                struct yb_job *j = &s_jobs[i];
                if (j->used && j->state == YB_JOB_QUEUED && j->seq < best_seq) {
                    best_seq = j->seq;
                    best = i;
                }
            }
            if (best >= 0) {
                job = &s_jobs[best];
                job->state = YB_JOB_RUNNING;
                job->started_mono_ms = mono_ms();
                job->started_wall = wall_now();
                strlcpy(job->phase, "running", sizeof(job->phase));
            }
            xSemaphoreGive(s_lock);
            if (!job) {
                break;
            }

            job->fn(job);

            yb_job_done_cb_t cb = NULL;
            void *cb_arg = NULL;
            char id_copy[16];
            yb_job_state_t final_state;
            char *result_copy = NULL;
            char *error_copy = NULL;
            xSemaphoreTake(s_lock, portMAX_DELAY);
            if (job->cancel) {
                job->state = YB_JOB_CANCELED;
            } else if (job->state == YB_JOB_RUNNING) {
                if (job->result_json) {
                    job->state = YB_JOB_SUCCEEDED;
                } else if (job->error_json) {
                    job->state = YB_JOB_FAILED;
                } else {
                    job->state = YB_JOB_FAILED;
                    const char *e = "{\"code\":\"INTERNAL\",\"message\":\"作业未返回结果\",\"retryable\":false}";
                    job->error_json = strdup(e);
                }
            }
            free(job->input);
            job->input = NULL;
            job->finished_mono_ms = mono_ms();
            job->finished_wall = wall_now();
            cb = job->done_cb;
            cb_arg = job->done_arg;
            strlcpy(id_copy, job->id, sizeof(id_copy));
            final_state = job->state;
            if (cb) {
                if (job->result_json) result_copy = strdup(job->result_json);
                if (job->error_json) error_copy = strdup(job->error_json);
            }
            prune_terminal_locked();
            xSemaphoreGive(s_lock);

            if (cb) {
                cb(id_copy, final_state, result_copy, error_copy, cb_arg);
                free(result_copy);
                free(error_copy);
            }
        }
    }
}

yb_job_t *jobs_submit(const char *type, yb_job_fn_t fn, const char *input_json,
                      uint64_t owner_tag, yb_job_done_cb_t done_cb, void *done_arg)
{
    if (!s_lock || !s_worker || !type || !fn) return NULL;
    struct yb_job *job = NULL;
    xSemaphoreTake(s_lock, portMAX_DELAY);
    prune_terminal_locked();
    if (queued_count_locked() >= JOB_QUEUE_MAX) {
        xSemaphoreGive(s_lock);
        return NULL;
    }
    for (int i = 0; i < JOB_SLOTS; i++) {
        if (!s_jobs[i].used) {
            job = &s_jobs[i];
            memset(job, 0, sizeof(*job));
            job->used = true;
            break;
        }
    }
    if (!job) {
        xSemaphoreGive(s_lock);
        return NULL;
    }
    job->seq = ++s_next_seq;
    snprintf(job->id, sizeof(job->id), "j%lu", (unsigned long)job->seq);
    strlcpy(job->type, type, sizeof(job->type));
    job->fn = fn;
    job->input = input_json ? strdup(input_json) : NULL;
    if (input_json && !job->input) {
        job->used = false;
        xSemaphoreGive(s_lock);
        return NULL;
    }
    job->owner_tag = owner_tag;
    job->done_cb = done_cb;
    job->done_arg = done_arg;
    job->state = YB_JOB_QUEUED;
    strlcpy(job->phase, "queued", sizeof(job->phase));
    job->created_mono_ms = mono_ms();
    job->created_wall = wall_now();
    xSemaphoreGive(s_lock);

    xSemaphoreGive(s_wake);
    ESP_LOGI(TAG, "job %s queued type=%s", job->id, type);
    return job;
}

const char *job_id(const yb_job_t *job) { return job ? job->id : ""; }
const char *job_input(const yb_job_t *job) { return job ? job->input : NULL; }
bool job_cancelled(const yb_job_t *job)
{
    if (!job || !s_lock) return true;
    xSemaphoreTake(s_lock, portMAX_DELAY);
    bool c = job->cancel;
    xSemaphoreGive(s_lock);
    return c;
}

void job_set_phase(yb_job_t *job, const char *phase)
{
    if (!job || !s_lock) return;
    xSemaphoreTake(s_lock, portMAX_DELAY);
    strlcpy(job->phase, phase ? phase : "", sizeof(job->phase));
    xSemaphoreGive(s_lock);
}

/* Consume a malloc-compatible string. cJSON uses the default allocator.
 * Prefer PSRAM for retained results, keeping the original if it is full. */
static void take_result_json(yb_job_t *job, char *json)
{
#if CONFIG_SPIRAM
    if (json) {
        size_t len = strlen(json) + 1;
        char *external = heap_caps_malloc(len, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
        if (external) {
            memcpy(external, json, len);
            free(json);
            json = external;
        }
    }
#endif
    xSemaphoreTake(s_lock, portMAX_DELAY);
    free(job->result_json);
    job->result_json = json;
    xSemaphoreGive(s_lock);
}

void job_set_result_json(yb_job_t *job, const char *json)
{
    if (!job || !s_lock) return;
    take_result_json(job, json ? strdup(json) : NULL);
}

void job_set_result(yb_job_t *job, cJSON *result)
{
    if (!job || !s_lock || !result) {
        cJSON_Delete(result);
        return;
    }
    char *s = cJSON_PrintUnformatted(result);
    cJSON_Delete(result);
    if (s) take_result_json(job, s);
    else job_set_error(job, "LOW_RESOURCE", "JSON allocation failed", true);
}

void job_set_error(yb_job_t *job, const char *code, const char *message, bool retryable)
{
    if (!job || !s_lock) return;
    cJSON *o = cJSON_CreateObject();
    if (!o) return;
    cJSON_AddStringToObject(o, "code", code ? code : "ERROR");
    cJSON_AddStringToObject(o, "message", message ? message : "");
    cJSON_AddBoolToObject(o, "retryable", retryable);
    char *s = cJSON_PrintUnformatted(o);
    cJSON_Delete(o);
    if (!s) return;
    xSemaphoreTake(s_lock, portMAX_DELAY);
    free(job->error_json);
    job->error_json = s;
    xSemaphoreGive(s_lock);
}

void job_clear_error(yb_job_t *job)
{
    if (!job || !s_lock) return;
    xSemaphoreTake(s_lock, portMAX_DELAY);
    free(job->error_json);
    job->error_json = NULL;
    xSemaphoreGive(s_lock);
}

static void iso_time(time_t t, cJSON *obj, const char *key)
{
    if (t <= 0) {
        cJSON_AddNullToObject(obj, key);
        return;
    }
    struct tm tm;
    gmtime_r(&t, &tm);
    char buf[24];
    strftime(buf, sizeof(buf), "%Y-%m-%dT%H:%M:%SZ", &tm);
    cJSON_AddStringToObject(obj, key, buf);
}

cJSON *jobs_get_json(const char *id)
{
    if (!s_lock || !id) return NULL;
    xSemaphoreTake(s_lock, portMAX_DELAY);
    prune_terminal_locked();
    struct yb_job *j = find_locked(id);
    if (!j) {
        xSemaphoreGive(s_lock);
        return NULL;
    }
    cJSON *o = cJSON_CreateObject();
    if (!o) {
        xSemaphoreGive(s_lock);
        return NULL;
    }
    cJSON_AddStringToObject(o, "id", j->id);
    cJSON_AddStringToObject(o, "type", j->type);
    cJSON_AddStringToObject(o, "state", state_name(j->state));
    cJSON_AddStringToObject(o, "phase", j->phase);
    iso_time(j->created_wall, o, "createdAt");
    iso_time(j->started_wall, o, "startedAt");
    iso_time(j->finished_wall, o, "finishedAt");
    if (j->result_json) {
        cJSON *r = cJSON_Parse(j->result_json);
        if (r) cJSON_AddItemToObject(o, "result", r);
        else cJSON_AddNullToObject(o, "result");
    } else {
        cJSON_AddNullToObject(o, "result");
    }
    if (j->error_json) {
        cJSON *e = cJSON_Parse(j->error_json);
        if (e) cJSON_AddItemToObject(o, "error", e);
        else cJSON_AddNullToObject(o, "error");
    } else {
        cJSON_AddNullToObject(o, "error");
    }
    xSemaphoreGive(s_lock);
    int64_t now = mono_ms();
    cJSON_AddNumberToObject(o, "uptimeMs", (double)now);
    return o;
}

bool jobs_query(const char *id, yb_job_state_t *state, char *result_buf, size_t result_sz,
                char *error_buf, size_t error_sz, uint64_t *owner_tag)
{
    if (!s_lock || !id) return false;
    xSemaphoreTake(s_lock, portMAX_DELAY);
    prune_terminal_locked();
    struct yb_job *j = find_locked(id);
    bool ok = j != NULL;
    if (ok) {
        if (state) *state = j->state;
        if (owner_tag) *owner_tag = j->owner_tag;
        if (result_buf && result_sz) {
            strlcpy(result_buf, j->result_json ? j->result_json : "", result_sz);
        }
        if (error_buf && error_sz) {
            strlcpy(error_buf, j->error_json ? j->error_json : "", error_sz);
        }
    }
    xSemaphoreGive(s_lock);
    return ok;
}

int jobs_cancel(const char *id)
{
    if (!s_lock || !id) return -1;
    yb_job_done_cb_t cb = NULL;
    void *cb_arg = NULL;
    char id_copy[16] = {0};
    bool notify = false;
    xSemaphoreTake(s_lock, portMAX_DELAY);
    struct yb_job *j = find_locked(id);
    if (!j) {
        xSemaphoreGive(s_lock);
        return -1;
    }
    if (j->state == YB_JOB_QUEUED) {
        free(j->input);
        j->input = NULL;
        j->state = YB_JOB_CANCELED;
        j->finished_mono_ms = mono_ms();
        j->finished_wall = wall_now();
        cb = j->done_cb;
        cb_arg = j->done_arg;
        strlcpy(id_copy, j->id, sizeof(id_copy));
        notify = (cb != NULL);
        prune_terminal_locked();
    } else if (j->state == YB_JOB_RUNNING) {
        j->cancel = true;
    }
    xSemaphoreGive(s_lock);
    if (notify) {
        cb(id_copy, YB_JOB_CANCELED, NULL, NULL, cb_arg);
    }
    return 0;
}

bool jobs_has_active(void)
{
    if (!s_lock) return false;
    bool active = false;
    xSemaphoreTake(s_lock, portMAX_DELAY);
    for (int i = 0; i < JOB_SLOTS; i++) {
        if (s_jobs[i].used &&
            (s_jobs[i].state == YB_JOB_QUEUED || s_jobs[i].state == YB_JOB_RUNNING)) {
            active = true;
            break;
        }
    }
    xSemaphoreGive(s_lock);
    return active;
}

cJSON *jobs_get_result(const char *id, uint64_t *owner_tag)
{
    if (!s_lock || !id) return NULL;
    xSemaphoreTake(s_lock, portMAX_DELAY);
    prune_terminal_locked();
    struct yb_job *j = find_locked(id);
    cJSON *r = NULL;
    if (j) {
        if (owner_tag) *owner_tag = j->owner_tag;
        if (j->result_json) r = cJSON_Parse(j->result_json);
    }
    xSemaphoreGive(s_lock);
    return r;
}
