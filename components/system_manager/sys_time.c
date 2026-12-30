#include "system_manager.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/time.h>

#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "freertos/semphr.h"
#include "esp_attr.h"
#include "esp_log.h"
#include "esp_timer.h"
#include "esp_netif_sntp.h"
#include "esp_event.h"

#include "config_store.h"

static const char *TAG = "sys_time";

#define TIME_REFRESH_MS     (6LL * 3600 * 1000)
#define TIME_STALE_MS       (24LL * 3600 * 1000)
#define TIME_RETRY_MS       60000LL
#define SNTP_SERVERS_MAX    3

static SemaphoreHandle_t s_lock;
static SemaphoreHandle_t s_sntp_lock;
static SemaphoreHandle_t s_sync_sem;
static system_time_state_t s_state;
static int64_t s_last_sync_mono_ms;
static int64_t s_last_attempt_mono_ms;
static time_t s_last_sync_wall;
static int64_t s_pre_sync_wall;
static int64_t s_last_drift_ms;
static bool s_network_up;
static int s_utc_offset_min = 480;
static char s_servers[SNTP_SERVERS_MAX][80] EXT_RAM_BSS_ATTR;
static int s_server_count;
static bool s_sntp_running;
static bool s_manual_sync;

esp_err_t system_time_init_internal(void);
static void sntp_sync_cb(struct timeval *tv);
static TaskHandle_t s_time_task;

static void load_settings_locked(void)
{
    cJSON *snap = config_store_get_snapshot();
    if (!snap) return;
    cJSON *settings = cJSON_GetObjectItemCaseSensitive(snap, "settings");
    if (settings && cJSON_IsObject(settings)) {
        cJSON *off = cJSON_GetObjectItemCaseSensitive(settings, "utcOffsetMin");
        if (off && cJSON_IsNumber(off)) {
            s_utc_offset_min = (int)off->valuedouble;
        }
        cJSON *srv = cJSON_GetObjectItemCaseSensitive(settings, "ntpServers");
        if (srv && cJSON_IsArray(srv)) {
            int n = 0;
            for (cJSON *it = srv->child; it && n < SNTP_SERVERS_MAX; it = it->next) {
                if (cJSON_IsString(it) && it->valuestring) {
                    strlcpy(s_servers[n], it->valuestring, sizeof(s_servers[n]));
                    n++;
                }
            }
            if (n > 0) s_server_count = n;
        }
    }
    cJSON_Delete(snap);
}

static void sntp_stop(void)
{
    if (!s_sntp_lock) return;
    xSemaphoreTakeRecursive(s_sntp_lock, portMAX_DELAY);
    if (s_sntp_running) {
        esp_netif_sntp_deinit();
        s_sntp_running = false;
    }
    xSemaphoreGiveRecursive(s_sntp_lock);
}

static void sntp_start(void)
{
    if (!s_sntp_lock || !s_lock) return;
    xSemaphoreTakeRecursive(s_sntp_lock, portMAX_DELAY);
    if (s_sntp_running) {
        esp_netif_sntp_deinit();
        s_sntp_running = false;
    }
    if (!s_network_up || s_server_count <= 0) {
        xSemaphoreGiveRecursive(s_sntp_lock);
        return;
    }
    esp_sntp_config_t cfg = ESP_NETIF_SNTP_DEFAULT_CONFIG_MULTIPLE(0, {0});
    cfg.wait_for_sync = false;
    cfg.start = true;
    cfg.sync_cb = sntp_sync_cb;
    cfg.num_of_servers = (size_t)s_server_count;
    for (int i = 0; i < SNTP_SERVERS_MAX; i++) cfg.servers[i] = NULL;
    for (int i = 0; i < s_server_count; i++) cfg.servers[i] = s_servers[i];
    esp_err_t err = esp_netif_sntp_init(&cfg);
    if (err == ESP_OK) {
        s_sntp_running = true;
        xSemaphoreTake(s_lock, portMAX_DELAY);
        s_last_attempt_mono_ms = esp_timer_get_time() / 1000;
        xSemaphoreGive(s_lock);
        ESP_LOGI(TAG, "SNTP started with %d server(s), first=%s", s_server_count,
                 s_servers[0]);
    } else {
        ESP_LOGW(TAG, "esp_netif_sntp_init failed: %s", esp_err_to_name(err));
    }
    xSemaphoreGiveRecursive(s_sntp_lock);
}

static void sntp_sync_cb(struct timeval *tv)
{
    int64_t now = esp_timer_get_time() / 1000;
    xSemaphoreTake(s_lock, portMAX_DELAY);
    bool was_synced = (s_state == SYSTEM_TIME_SYNCED);
    s_state = SYSTEM_TIME_SYNCED;
    s_last_sync_mono_ms = now;
    s_last_sync_wall = tv->tv_sec;
    if (was_synced && s_pre_sync_wall > 0) {
        s_last_drift_ms = (int64_t)(tv->tv_sec - s_pre_sync_wall) * 1000 + (tv->tv_usec / 1000);
    } else {
        s_last_drift_ms = 0;
    }
    bool manual = s_manual_sync;
    xSemaphoreGive(s_lock);
    esp_event_post(YB_EVENT, YB_EVENT_TIME_READY, NULL, 0, 0);
    if (manual) {
        s_manual_sync = false;
    }
    xSemaphoreGive(s_sync_sem);
    struct tm tm;
    gmtime_r(&tv->tv_sec, &tm);
    ESP_LOGI(TAG, "time synchronized: %04d-%02d-%02d %02d:%02d:%02d UTC",
             tm.tm_year + 1900, tm.tm_mon + 1, tm.tm_mday,
             tm.tm_hour, tm.tm_min, tm.tm_sec);
}

static void time_monitor_task(void *arg)
{
    (void)arg;
    for (;;) {
        vTaskDelay(pdMS_TO_TICKS(1000));
        int64_t now = esp_timer_get_time() / 1000;
        bool restart = false;
        bool stale_event = false;
        xSemaphoreTake(s_lock, portMAX_DELAY);
        if (s_state == SYSTEM_TIME_SYNCED && s_last_sync_mono_ms > 0 &&
            now - s_last_sync_mono_ms > TIME_STALE_MS) {
            s_state = SYSTEM_TIME_STALE;
            stale_event = true;
        }
        if (s_network_up) {
            if (s_state == SYSTEM_TIME_UNSYNCED) {
                if (now - s_last_attempt_mono_ms >= TIME_RETRY_MS) restart = true;
            } else if (now - s_last_sync_mono_ms >= TIME_REFRESH_MS &&
                       now - s_last_attempt_mono_ms >= TIME_RETRY_MS) {
                restart = true;
            }
        }
        xSemaphoreGive(s_lock);
        if (stale_event) {
            ESP_LOGW(TAG, "time is stale (>24h since last sync)");
            esp_event_post(YB_EVENT, YB_EVENT_TIME_LOST, NULL, 0, 0);
        }
        if (restart) {
            sntp_start();
        }
    }
}

void system_time_network_event(bool up)
{
    if (!s_lock) return;
    xSemaphoreTake(s_lock, portMAX_DELAY);
    bool was_up = s_network_up;
    s_network_up = up;
    xSemaphoreGive(s_lock);
    if (up) {
        if (!was_up) ESP_LOGI(TAG, "network up: starting SNTP");
        sntp_start();
    } else {
        if (was_up) ESP_LOGI(TAG, "network down: stopping SNTP");
        sntp_stop();
    }
}

void system_time_on_settings_changed(void)
{
    if (!s_lock) return;
    xSemaphoreTake(s_lock, portMAX_DELAY);
    load_settings_locked();
    xSemaphoreGive(s_lock);
    if (s_network_up) sntp_start();
}

system_time_state_t system_time_state(void)
{
    if (!s_lock) return SYSTEM_TIME_UNSYNCED;
    xSemaphoreTake(s_lock, portMAX_DELAY);
    system_time_state_t st = s_state;
    xSemaphoreGive(s_lock);
    return st;
}

bool system_time_is_fresh(void)
{
    return system_time_state() == SYSTEM_TIME_SYNCED;
}

const char *system_time_state_name(void)
{
    switch (system_time_state()) {
    case SYSTEM_TIME_SYNCED: return "synced";
    case SYSTEM_TIME_STALE:  return "stale";
    default:                 return "unsynced";
    }
}

time_t system_time_now(void)
{
    if (system_time_state() == SYSTEM_TIME_UNSYNCED) return 0;
    return time(NULL);
}

void system_time_format_iso(time_t t, char *out, size_t out_sz)
{
    if (!out || out_sz == 0) return;
    if (t <= 1577836800) {
        out[0] = '\0';
        return;
    }
    struct tm tm;
    gmtime_r(&t, &tm);
    strftime(out, out_sz, "%Y-%m-%dT%H:%M:%SZ", &tm);
}

cJSON *system_time_status_json(void)
{
    cJSON *o = cJSON_CreateObject();
    if (!o) return NULL;
    if (!s_lock) {
        cJSON_AddStringToObject(o, "state", "unsynced");
        cJSON_AddBoolToObject(o, "synced", false);
        cJSON_AddBoolToObject(o, "stale", false);
        cJSON_AddNullToObject(o, "lastSyncAt");
        cJSON_AddNumberToObject(o, "uptimeMs", (double)(esp_timer_get_time() / 1000));
        cJSON_AddNumberToObject(o, "utcOffsetMin", 480);
        cJSON_AddStringToObject(o, "lastSyncState", "unsynced");
        return o;
    }
    system_time_state_t st = system_time_state();
    cJSON_AddStringToObject(o, "state", system_time_state_name());
    cJSON_AddBoolToObject(o, "synced", st != SYSTEM_TIME_UNSYNCED);
    cJSON_AddBoolToObject(o, "stale", st == SYSTEM_TIME_STALE);
    time_t last = 0;
    int64_t now = esp_timer_get_time() / 1000;
    int offset = 480;
    xSemaphoreTake(s_lock, portMAX_DELAY);
    last = s_last_sync_wall;
    offset = s_utc_offset_min;
    xSemaphoreGive(s_lock);
    char iso[24] = {0};
    system_time_format_iso(last, iso, sizeof(iso));
    if (iso[0]) cJSON_AddStringToObject(o, "lastSyncAt", iso);
    else cJSON_AddNullToObject(o, "lastSyncAt");
    cJSON_AddNumberToObject(o, "uptimeMs", (double)now);
    cJSON_AddNumberToObject(o, "utcOffsetMin", offset);
    cJSON_AddStringToObject(o, "lastSyncState", system_time_state_name());
    return o;
}

cJSON *system_time_sync_now(void)
{
    cJSON *o = cJSON_CreateObject();
    if (!o) return NULL;
    if (!s_lock || !s_sync_sem) {
        cJSON_AddBoolToObject(o, "ok", false);
        cJSON_AddStringToObject(o, "code", "LOW_RESOURCE");
        cJSON_AddStringToObject(o, "message", "时间服务未就绪");
        cJSON_AddBoolToObject(o, "synced", false);
        cJSON_AddNullToObject(o, "offsetMs");
        cJSON_AddItemToObject(o, "time", system_time_status_json());
        return o;
    }
    bool up;
    xSemaphoreTake(s_lock, portMAX_DELAY);
    up = s_network_up;
    s_pre_sync_wall = (s_state != SYSTEM_TIME_UNSYNCED) ? (int64_t)time(NULL) : 0;
    xSemaphoreGive(s_lock);

    cJSON *servers = cJSON_CreateArray();
    for (int i = 0; i < s_server_count; i++) {
        cJSON_AddItemToArray(servers, cJSON_CreateString(s_servers[i]));
    }
    cJSON_AddItemToObject(o, "servers", servers);

    if (!up) {
        cJSON_AddBoolToObject(o, "ok", false);
        cJSON_AddStringToObject(o, "code", "NETWORK_DOWN");
        cJSON_AddStringToObject(o, "message", "STA 尚未连接");
        cJSON_AddBoolToObject(o, "synced", system_time_state() != SYSTEM_TIME_UNSYNCED);
        cJSON_AddNullToObject(o, "offsetMs");
        cJSON_AddItemToObject(o, "time", system_time_status_json());
        return o;
    }

    /* drain stale signal */
    xSemaphoreTake(s_sync_sem, 0);
    xSemaphoreTake(s_lock, portMAX_DELAY);
    s_manual_sync = true;
    xSemaphoreGive(s_lock);
    sntp_start();
    bool got = xSemaphoreTake(s_sync_sem, pdMS_TO_TICKS(5000)) == pdTRUE;
    xSemaphoreTake(s_lock, portMAX_DELAY);
    s_manual_sync = false;
    int64_t drift = s_last_drift_ms;
    system_time_state_t st = s_state;
    xSemaphoreGive(s_lock);

    cJSON_AddBoolToObject(o, "ok", got);
    if (got) {
        cJSON_AddStringToObject(o, "code", "OK");
        cJSON_AddBoolToObject(o, "synced", true);
        cJSON_AddNumberToObject(o, "offsetMs", (double)drift);
    } else {
        cJSON_AddStringToObject(o, "code", "TIME_SYNC_TIMEOUT");
        cJSON_AddStringToObject(o, "message", "等待校时响应超时");
        cJSON_AddBoolToObject(o, "synced", st != SYSTEM_TIME_UNSYNCED);
        cJSON_AddNullToObject(o, "offsetMs");
    }
    cJSON_AddItemToObject(o, "time", system_time_status_json());
    return o;
}

int system_time_utc_offset_min(void)
{
    return s_utc_offset_min;
}

void system_time_local_tm(time_t utc, struct tm *out)
{
    if (!out) return;
    time_t shifted = utc + (time_t)s_utc_offset_min * 60;
    gmtime_r(&shifted, out);
}

bool system_time_is_ready(void)
{
    return s_lock != NULL && s_sntp_lock != NULL && s_sync_sem != NULL && s_time_task != NULL;
}

esp_err_t system_time_init_internal(void)
{
    if (system_time_is_ready()) return ESP_OK;
    if (!s_lock) s_lock = xSemaphoreCreateMutex();
    if (!s_sntp_lock) s_sntp_lock = xSemaphoreCreateRecursiveMutex();
    if (!s_sync_sem) s_sync_sem = xSemaphoreCreateBinary();
    if (!s_lock || !s_sntp_lock || !s_sync_sem) {
        if (s_lock) { vSemaphoreDelete(s_lock); s_lock = NULL; }
        if (s_sntp_lock) { vSemaphoreDelete(s_sntp_lock); s_sntp_lock = NULL; }
        if (s_sync_sem) { vSemaphoreDelete(s_sync_sem); s_sync_sem = NULL; }
        return ESP_ERR_NO_MEM;
    }
    s_state = SYSTEM_TIME_UNSYNCED;
    load_settings_locked();
    if (!s_time_task) {
        if (xTaskCreate(time_monitor_task, "time_mon", 2560, NULL, 2, &s_time_task) != pdPASS) {
            s_time_task = NULL;
            vSemaphoreDelete(s_lock); s_lock = NULL;
            vSemaphoreDelete(s_sntp_lock); s_sntp_lock = NULL;
            vSemaphoreDelete(s_sync_sem); s_sync_sem = NULL;
            return ESP_ERR_NO_MEM;
        }
    }
    return ESP_OK;
}
