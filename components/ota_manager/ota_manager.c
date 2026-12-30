#include "ota_manager.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "esp_log.h"
#include "esp_timer.h"
#include "esp_ota_ops.h"
#include "esp_partition.h"
#include "esp_app_format.h"
#include "esp_app_desc.h"
#include "esp_image_format.h"
#include "esp_system.h"

#include "board_config.h"
#include "config_store.h"
#include "system_manager.h"
#include "jobs.h"

static const char *TAG = "ota";

typedef enum {
    OTA_ST_IDLE = 0,
    OTA_ST_RECEIVING,
    OTA_ST_VERIFYING,
    OTA_ST_REBOOTING,
    OTA_ST_PENDING_VERIFY,
    OTA_ST_VALID,
    OTA_ST_FAILED,
    OTA_ST_ROLLED_BACK,
} ota_state_t;

typedef struct {
    bool present;
    char from_version[33];
    char to_version[33];
    char phase[16];
    char result[16];
    char code[32];
} ota_record_t;

static SemaphoreHandle_t s_lock;
static TaskHandle_t s_confirm_task;
static ota_state_t s_state = OTA_ST_IDLE;
static ota_record_t s_record;
static esp_ota_handle_t s_handle;
static const esp_partition_t *s_update_part;
static uint32_t s_bytes_written;
static uint32_t s_total_bytes;
static char s_running_version[33];
static char s_preflight_to[33];
static bool s_preflight_ok;
static uint32_t s_preflight_len;
static uint8_t s_preflight_header[512];
static size_t s_preflight_header_len;
static bool s_services_paused;
static int64_t s_last_activity_ms;

static void (*s_pause_cb)(void *);
static void (*s_resume_cb)(void *);
static void *s_pause_arg;
static ota_selfcheck_fn s_selfcheck_cb;
static void *s_selfcheck_arg;
static ota_boot_confirmed_fn s_boot_confirmed_cb;
static void *s_boot_confirmed_arg;

static int64_t now_ms(void) { return esp_timer_get_time() / 1000; }

static const char *state_name(ota_state_t st)
{
    switch (st) {
    case OTA_ST_IDLE:           return "idle";
    case OTA_ST_RECEIVING:      return "receiving";
    case OTA_ST_VERIFYING:      return "verifying";
    case OTA_ST_REBOOTING:      return "rebooting";
    case OTA_ST_PENDING_VERIFY: return "pending_verify";
    case OTA_ST_VALID:          return "valid";
    case OTA_ST_FAILED:         return "failed";
    case OTA_ST_ROLLED_BACK:    return "rolled_back";
    default:                    return "idle";
    }
}

bool ota_version_parse(const char *s, int *a, int *b, int *c)
{
    if (!s) return false;
    int x = 0, y = 0, z = 0;
    char tail = 0;
    if (sscanf(s, "%d.%d.%d%c", &x, &y, &z, &tail) != 3) return false;
    if (x < 0 || x > 65535 || y < 0 || y > 65535 || z < 0 || z > 65535) return false;
    /* reject signs / spaces */
    if (strchr(s, '-') || strchr(s, '+') || strchr(s, ' ')) return false;
    if (a) *a = x;
    if (b) *b = y;
    if (c) *c = z;
    return true;
}

int ota_version_compare(const char *x, const char *y)
{
    int ax, bx, cx, ay, by, cy;
    if (!ota_version_parse(x, &ax, &bx, &cx) || !ota_version_parse(y, &ay, &by, &cy)) {
        return 0;
    }
    if (ax != ay) return ax < ay ? -1 : 1;
    if (bx != by) return bx < by ? -1 : 1;
    if (cx != cy) return cx < cy ? -1 : 1;
    return 0;
}

/* ------------------------------------------------------------------------- */
/* Record persistence                                                        */
/* ------------------------------------------------------------------------- */

static void record_to_json(const ota_record_t *rec, cJSON *o)
{
    cJSON_AddStringToObject(o, "fromVersion", rec->from_version);
    cJSON_AddStringToObject(o, "toVersion", rec->to_version);
    cJSON_AddStringToObject(o, "phase", rec->phase);
    if (rec->result[0]) cJSON_AddStringToObject(o, "result", rec->result);
    else cJSON_AddNullToObject(o, "result");
    if (rec->code[0]) cJSON_AddStringToObject(o, "code", rec->code);
    else cJSON_AddNullToObject(o, "code");
}

static void record_save(const ota_record_t *rec)
{
    cJSON *o = cJSON_CreateObject();
    if (!o) return;
    record_to_json(rec, o);
    char *s = cJSON_PrintUnformatted(o);
    cJSON_Delete(o);
    if (!s) return;
    esp_err_t err = config_store_ota_record_set(s);
    if (err != ESP_OK) {
        ESP_LOGW(TAG, "failed to persist OTA record: %s", esp_err_to_name(err));
    }
    cJSON_free(s);
}

static bool record_load(ota_record_t *rec)
{
    memset(rec, 0, sizeof(*rec));
    char *json = NULL;
    if (config_store_ota_record_get(&json) != ESP_OK || !json) return false;
    cJSON *o = cJSON_Parse(json);
    free(json);
    if (!o || !cJSON_IsObject(o)) {
        if (o) cJSON_Delete(o);
        return false;
    }
    const cJSON *v;
    v = cJSON_GetObjectItemCaseSensitive(o, "fromVersion");
    if (v && cJSON_IsString(v)) strlcpy(rec->from_version, v->valuestring, sizeof(rec->from_version));
    v = cJSON_GetObjectItemCaseSensitive(o, "toVersion");
    if (v && cJSON_IsString(v)) strlcpy(rec->to_version, v->valuestring, sizeof(rec->to_version));
    v = cJSON_GetObjectItemCaseSensitive(o, "phase");
    if (v && cJSON_IsString(v)) strlcpy(rec->phase, v->valuestring, sizeof(rec->phase));
    v = cJSON_GetObjectItemCaseSensitive(o, "result");
    if (v && cJSON_IsString(v)) strlcpy(rec->result, v->valuestring, sizeof(rec->result));
    v = cJSON_GetObjectItemCaseSensitive(o, "code");
    if (v && cJSON_IsString(v)) strlcpy(rec->code, v->valuestring, sizeof(rec->code));
    rec->present = rec->phase[0] != '\0';
    cJSON_Delete(o);
    return rec->present;
}

/* ------------------------------------------------------------------------- */
/* Boot confirmation and rollback                                            */
/* ------------------------------------------------------------------------- */

static bool default_selfcheck(void)
{
    return !config_store_is_recovery() && system_hardware_ok();
}

static void ota_confirm_task(void *arg)
{
    (void)arg;
    /* Wait the full 60 s confirmation window while the new image runs. */
    for (int i = 0; i < 60; i++) {
        vTaskDelay(pdMS_TO_TICKS(1000));
    }
    bool ok = default_selfcheck();
    if (ok && s_selfcheck_cb) {
        ok = s_selfcheck_cb(s_selfcheck_arg);
    }
    if (ok) {
        esp_err_t err = esp_ota_mark_app_valid_cancel_rollback();
        xSemaphoreTake(s_lock, portMAX_DELAY);
        if (err == ESP_OK) {
            s_state = OTA_ST_VALID;
            strlcpy(s_record.phase, "valid", sizeof(s_record.phase));
            strlcpy(s_record.result, "valid", sizeof(s_record.result));
            strlcpy(s_record.code, "OK", sizeof(s_record.code));
            record_save(&s_record);
            ESP_LOGI(TAG, "new firmware confirmed valid");
            syslog_add(ESP_LOG_INFO, "ota", "boot_confirmed", "OK", "", "", -1, s_running_version);
        } else {
            s_state = OTA_ST_FAILED;
            strlcpy(s_record.phase, "failed", sizeof(s_record.phase));
            strlcpy(s_record.result, "failed", sizeof(s_record.result));
            strlcpy(s_record.code, "OTA_VERIFY_FAILED", sizeof(s_record.code));
            record_save(&s_record);
            ESP_LOGE(TAG, "mark valid failed: %s (serial recovery required)", esp_err_to_name(err));
        }
        xSemaphoreGive(s_lock);
        if (err == ESP_OK && s_boot_confirmed_cb) {
            s_boot_confirmed_cb(s_boot_confirmed_arg);
        }
        vTaskDelete(NULL);
        return;
    }
    ESP_LOGW(TAG, "new firmware self-check failed; rolling back");
    syslog_add(ESP_LOG_WARN, "ota", "boot_selfcheck_failed", "OTA_ROLLED_BACK", "", "", -1, NULL);
    esp_err_t err = esp_ota_mark_app_invalid_rollback_and_reboot();
    if (err != ESP_OK) {
        xSemaphoreTake(s_lock, portMAX_DELAY);
        s_state = OTA_ST_FAILED;
        strlcpy(s_record.phase, "failed", sizeof(s_record.phase));
        strlcpy(s_record.result, "failed", sizeof(s_record.result));
        strlcpy(s_record.code, "OTA_ROLLED_BACK", sizeof(s_record.code));
        record_save(&s_record);
        xSemaphoreGive(s_lock);
        ESP_LOGE(TAG, "rollback API failed: %s; stop reboot loop, use serial recovery",
                 esp_err_to_name(err));
    }
    vTaskDelete(NULL);
}

esp_err_t ota_manager_init(void)
{
    if (!s_lock) s_lock = xSemaphoreCreateMutex();
    if (!s_lock) return ESP_ERR_NO_MEM;
    const esp_app_desc_t *desc = esp_app_get_description();
    strlcpy(s_running_version, desc ? desc->version : "0.0.0", sizeof(s_running_version));

    const esp_partition_t *running = esp_ota_get_running_partition();
    esp_ota_img_states_t pstate = ESP_OTA_IMG_UNDEFINED;
    bool have_pstate = running && esp_ota_get_state_partition(running, &pstate) == ESP_OK;
    bool pending = have_pstate && pstate == ESP_OTA_IMG_PENDING_VERIFY;

    ota_record_t rec;
    bool have_rec = record_load(&rec);
    s_record = rec;

    if (pending) {
        s_state = OTA_ST_PENDING_VERIFY;
        if (have_rec) {
            strlcpy(s_record.phase, "pending_verify", sizeof(s_record.phase));
            s_record.result[0] = '\0';
            s_record.code[0] = '\0';
            record_save(&s_record);
        }
        ESP_LOGI(TAG, "running pending-verify image %s; confirmation in 60 s", s_running_version);
        if (xTaskCreate(ota_confirm_task, "ota_confirm", 6144, NULL, 2, &s_confirm_task) != pdPASS) {
            s_confirm_task = NULL;
            ESP_LOGE(TAG, "failed to start OTA confirmation task; rolling back");
            esp_err_t rb = esp_ota_mark_app_invalid_rollback_and_reboot();
            if (rb != ESP_OK) {
                xSemaphoreTake(s_lock, portMAX_DELAY);
                s_state = OTA_ST_FAILED;
                strlcpy(s_record.phase, "failed", sizeof(s_record.phase));
                strlcpy(s_record.result, "failed", sizeof(s_record.result));
                strlcpy(s_record.code, "OTA_ROLLED_BACK", sizeof(s_record.code));
                record_save(&s_record);
                xSemaphoreGive(s_lock);
            }
            return ESP_ERR_NO_MEM;
        }
        return ESP_OK;
    }

    if (have_rec) {
        if (strcmp(rec.phase, "rebooting") == 0 || strcmp(rec.phase, "pending_verify") == 0) {
            if (rec.to_version[0] && strcmp(s_running_version, rec.to_version) == 0) {
                s_state = OTA_ST_VALID;
                strlcpy(s_record.phase, "valid", sizeof(s_record.phase));
                strlcpy(s_record.result, "valid", sizeof(s_record.result));
                strlcpy(s_record.code, "OK", sizeof(s_record.code));
            } else {
                s_state = OTA_ST_ROLLED_BACK;
                strlcpy(s_record.phase, "rolled_back", sizeof(s_record.phase));
                strlcpy(s_record.result, "rolled_back", sizeof(s_record.result));
                strlcpy(s_record.code, "OTA_ROLLED_BACK", sizeof(s_record.code));
                ESP_LOGW(TAG, "OTA rolled back: running %s, target was %s",
                         s_running_version, rec.to_version);
            }
            record_save(&s_record);
        } else if (strcmp(rec.phase, "receiving") == 0 || strcmp(rec.phase, "verifying") == 0) {
            s_state = OTA_ST_FAILED;
            strlcpy(s_record.phase, "failed", sizeof(s_record.phase));
            strlcpy(s_record.result, "interrupted", sizeof(s_record.result));
            strlcpy(s_record.code, "OTA_INTERRUPTED", sizeof(s_record.code));
            record_save(&s_record);
            ESP_LOGW(TAG, "previous OTA upload was interrupted");
        } else if (strcmp(rec.phase, "valid") == 0) {
            s_state = OTA_ST_VALID;
        } else if (strcmp(rec.phase, "rolled_back") == 0) {
            s_state = OTA_ST_ROLLED_BACK;
        } else if (strcmp(rec.phase, "failed") == 0) {
            s_state = OTA_ST_FAILED;
        }
    } else {
        s_state = OTA_ST_IDLE;
    }
    return ESP_OK;
}

void ota_manager_set_pause_callbacks(void (*pause_fn)(void *), void (*resume_fn)(void *), void *arg)
{
    s_pause_cb = pause_fn;
    s_resume_cb = resume_fn;
    s_pause_arg = arg;
}

void ota_manager_set_selfcheck_cb(ota_selfcheck_fn fn, void *arg)
{
    s_selfcheck_cb = fn;
    s_selfcheck_arg = arg;
}

void ota_manager_set_boot_confirmed_cb(ota_boot_confirmed_fn fn, void *arg)
{
    s_boot_confirmed_cb = fn;
    s_boot_confirmed_arg = arg;
}

/* ------------------------------------------------------------------------- */
/* Preflight / upload                                                        */
/* ------------------------------------------------------------------------- */

static bool running_version_fill(void)
{
    const esp_app_desc_t *desc = esp_app_get_description();
    if (!desc) return false;
    strlcpy(s_running_version, desc->version, sizeof(s_running_version));
    return true;
}

bool ota_manager_preflight(uint32_t content_length, const uint8_t *header, size_t header_len,
                           char *to_version, size_t to_ver_sz,
                           char *code, size_t code_sz, char *msg, size_t msg_sz)
{
    if (code && code_sz) code[0] = '\0';
    if (msg && msg_sz) msg[0] = '\0';
    if (to_version && to_ver_sz) to_version[0] = '\0';
    if (!s_lock) {
        if (code && code_sz) strlcpy(code, "OTA_NOT_READY", code_sz);
        if (msg && msg_sz) strlcpy(msg, "OTA 服务未就绪", msg_sz);
        return false;
    }
    xSemaphoreTake(s_lock, portMAX_DELAY);
    ota_state_t st = s_state;
    xSemaphoreGive(s_lock);

    if (st == OTA_ST_PENDING_VERIFY) {
        if (code && code_sz) strlcpy(code, "OTA_NOT_READY", code_sz);
        if (msg && msg_sz) strlcpy(msg, "当前新固件尚未完成启动确认", msg_sz);
        return false;
    }
    if (st == OTA_ST_RECEIVING || st == OTA_ST_VERIFYING || st == OTA_ST_REBOOTING) {
        if (code && code_sz) strlcpy(code, "OTA_BUSY", code_sz);
        if (msg && msg_sz) strlcpy(msg, "升级正在进行中", msg_sz);
        return false;
    }
    if (system_maintenance_lock() || jobs_has_active()) {
        if (code && code_sz) strlcpy(code, "OTA_BUSY", code_sz);
        if (msg && msg_sz) strlcpy(msg, "存在其他维护或作业任务", msg_sz);
        return false;
    }
    if (!system_hardware_ok()) {
        if (code && code_sz) strlcpy(code, "OTA_BOARD_MISMATCH", code_sz);
        if (msg && msg_sz) strlcpy(msg, "硬件或分区布局与板型不匹配，禁止升级", msg_sz);
        return false;
    }
    if (config_store_is_recovery()) {
        if (code && code_sz) strlcpy(code, "OTA_NOT_READY", code_sz);
        if (msg && msg_sz) strlcpy(msg, "配置处于恢复模式", msg_sz);
        return false;
    }
    const esp_partition_t *running = esp_ota_get_running_partition();
    const esp_partition_t *next = esp_ota_get_next_update_partition(NULL);
    if (!running || !next || next == running) {
        if (code && code_sz) strlcpy(code, "OTA_NOT_READY", code_sz);
        if (msg && msg_sz) strlcpy(msg, "没有可用的备用 OTA 槽", msg_sz);
        return false;
    }
    if (content_length == 0 || content_length > next->size) {
        if (code && code_sz) strlcpy(code, "OTA_TOO_LARGE", code_sz);
        if (msg && msg_sz) strlcpy(msg, "固件超过备用槽容量", msg_sz);
        return false;
    }
    const size_t desc_off = sizeof(esp_image_header_t) + sizeof(esp_image_segment_header_t);
    if (!header || header_len < desc_off + sizeof(esp_app_desc_t) ||
        content_length < desc_off + sizeof(esp_app_desc_t)) {
        if (code && code_sz) strlcpy(code, "OTA_BOARD_MISMATCH", code_sz);
        if (msg && msg_sz) strlcpy(msg, "不是有效的应用镜像（仅接受签名应用 .bin）", msg_sz);
        return false;
    }
    esp_image_header_t ih;
    memcpy(&ih, header, sizeof(ih));
    if (ih.magic != ESP_IMAGE_HEADER_MAGIC || ih.segment_count == 0 ||
        ih.segment_count > ESP_IMAGE_MAX_SEGMENTS ||
        ih.chip_id != CONFIG_IDF_FIRMWARE_CHIP_ID) {
        if (code && code_sz) strlcpy(code, "OTA_BOARD_MISMATCH", code_sz);
        if (msg && msg_sz) strlcpy(msg, "固件芯片类型与当前板型不匹配", msg_sz);
        return false;
    }
    esp_image_segment_header_t sh;
    memcpy(&sh, header + sizeof(ih), sizeof(sh));
    if (sh.data_len < sizeof(esp_app_desc_t)) {
        if (code && code_sz) strlcpy(code, "OTA_BOARD_MISMATCH", code_sz);
        if (msg && msg_sz) strlcpy(msg, "应用描述符缺失", msg_sz);
        return false;
    }
    esp_app_desc_t desc;
    memcpy(&desc, header + desc_off, sizeof(desc));
    if (desc.magic_word != ESP_APP_DESC_MAGIC_WORD ||
        strcmp(desc.project_name, YB_BOARD_PROJECT_NAME) != 0) {
        if (code && code_sz) strlcpy(code, "OTA_BOARD_MISMATCH", code_sz);
        if (msg && msg_sz) strlcpy(msg, "固件不适用于当前板型或布局", msg_sz);
        return false;
    }
    if (!ota_version_parse(desc.version, NULL, NULL, NULL)) {
        if (code && code_sz) strlcpy(code, "OTA_VERSION_REJECTED", code_sz);
        if (msg && msg_sz) strlcpy(msg, "固件版本格式无效", msg_sz);
        return false;
    }
    running_version_fill();
    if (ota_version_compare(desc.version, s_running_version) <= 0) {
        if (code && code_sz) strlcpy(code, "OTA_VERSION_REJECTED", code_sz);
        if (msg && msg_sz) strlcpy(msg, "仅接受高于当前版本的固件", msg_sz);
        return false;
    }

    xSemaphoreTake(s_lock, portMAX_DELAY);
    s_preflight_ok = true;
    s_preflight_len = content_length;
    strlcpy(s_preflight_to, desc.version, sizeof(s_preflight_to));
    s_preflight_header_len = header_len < sizeof(s_preflight_header)
                                 ? header_len : sizeof(s_preflight_header);
    memcpy(s_preflight_header, header, s_preflight_header_len);
    xSemaphoreGive(s_lock);
    if (to_version && to_ver_sz) strlcpy(to_version, desc.version, to_ver_sz);
    if (code && code_sz) strlcpy(code, "OK", code_sz);
    return true;
}

static void fail_cleanup(const char *code, const char *msg)
{
    if (s_handle) {
        esp_ota_abort(s_handle);
        s_handle = 0;
    }
    if (s_services_paused) {
        s_services_paused = false;
        system_set_maintenance_lock(false);
        if (s_resume_cb) s_resume_cb(s_pause_arg);
    }
    xSemaphoreTake(s_lock, portMAX_DELAY);
    s_state = OTA_ST_FAILED;
    strlcpy(s_record.phase, "failed", sizeof(s_record.phase));
    strlcpy(s_record.code, code ? code : "OTA_WRITE_FAILED", sizeof(s_record.code));
    if (!s_record.result[0] || strcmp(s_record.result, "interrupted") != 0) {
        strlcpy(s_record.result, "failed", sizeof(s_record.result));
    }
    record_save(&s_record);
    xSemaphoreGive(s_lock);
    ESP_LOGE(TAG, "OTA failed: %s (%s)", s_record.code, msg ? msg : "");
    syslog_add(ESP_LOG_ERROR, "ota", "failed", s_record.code, "", "", -1, s_running_version);
}

esp_err_t ota_manager_begin(uint32_t content_length, const uint8_t *header, size_t header_len,
                            char *code, size_t code_sz, char *msg, size_t msg_sz)
{
    if (code && code_sz) code[0] = '\0';
    if (msg && msg_sz) msg[0] = '\0';
    if (!s_lock) {
        if (code && code_sz) strlcpy(code, "OTA_NOT_READY", code_sz);
        if (msg && msg_sz) strlcpy(msg, "OTA 服务未就绪", msg_sz);
        return ESP_ERR_INVALID_STATE;
    }
    xSemaphoreTake(s_lock, portMAX_DELAY);
    bool pre_ok = s_preflight_ok && s_preflight_len == content_length &&
                  s_preflight_header_len == header_len &&
                  memcmp(s_preflight_header, header, header_len) == 0;
    char to_version[33];
    strlcpy(to_version, s_preflight_to, sizeof(to_version));
    xSemaphoreGive(s_lock);
    if (!pre_ok) {
        if (code && code_sz) strlcpy(code, "OTA_NOT_READY", code_sz);
        if (msg && msg_sz) strlcpy(msg, "升级预检未通过", msg_sz);
        return ESP_ERR_INVALID_STATE;
    }

    system_set_maintenance_lock(true);
    s_services_paused = true;
    if (s_pause_cb) s_pause_cb(s_pause_arg);

    s_update_part = esp_ota_get_next_update_partition(NULL);
    if (!s_update_part) {
        fail_cleanup("OTA_NOT_READY", "no update partition");
        if (code && code_sz) strlcpy(code, "OTA_NOT_READY", code_sz);
        return ESP_ERR_NOT_FOUND;
    }
    xSemaphoreTake(s_lock, portMAX_DELAY);
    s_state = OTA_ST_RECEIVING;
    s_total_bytes = content_length;
    s_bytes_written = 0;
    s_record.present = true;
    strlcpy(s_record.from_version, s_running_version, sizeof(s_record.from_version));
    strlcpy(s_record.to_version, to_version, sizeof(s_record.to_version));
    strlcpy(s_record.phase, "receiving", sizeof(s_record.phase));
    s_record.result[0] = '\0';
    s_record.code[0] = '\0';
    s_last_activity_ms = now_ms();
    xSemaphoreGive(s_lock);

    esp_err_t err = esp_ota_begin(s_update_part, content_length, &s_handle);
    if (err != ESP_OK) {
        s_handle = 0;
        fail_cleanup("OTA_NOT_READY", esp_err_to_name(err));
        if (code && code_sz) strlcpy(code, "OTA_NOT_READY", code_sz);
        if (msg && msg_sz) strlcpy(msg, "无法开始写入备用槽", msg_sz);
        return err;
    }
    record_save(&s_record);

    /* write cached header bytes in <=4 KiB chunks */
    size_t off = 0;
    while (off < header_len) {
        size_t chunk = header_len - off;
        if (chunk > 4096) chunk = 4096;
        err = esp_ota_write(s_handle, header + off, chunk);
        if (err != ESP_OK) {
            fail_cleanup("OTA_WRITE_FAILED", esp_err_to_name(err));
            if (code && code_sz) strlcpy(code, "OTA_WRITE_FAILED", code_sz);
            if (msg && msg_sz) strlcpy(msg, "写入固件头失败", msg_sz);
            return err;
        }
        off += chunk;
        s_bytes_written += (uint32_t)chunk;
    }
    s_last_activity_ms = now_ms();
    if (code && code_sz) strlcpy(code, "OK", code_sz);
    return ESP_OK;
}

esp_err_t ota_manager_write(const uint8_t *data, size_t len,
                            char *code, size_t code_sz, char *msg, size_t msg_sz)
{
    if (!data || len == 0) return ESP_ERR_INVALID_ARG;
    if (!s_lock) {
        if (code && code_sz) strlcpy(code, "OTA_NOT_READY", code_sz);
        return ESP_ERR_INVALID_STATE;
    }
    xSemaphoreTake(s_lock, portMAX_DELAY);
    bool ok_state = (s_state == OTA_ST_RECEIVING && s_handle != 0);
    bool overflow = (len > 4096) || (s_bytes_written + len > s_total_bytes);
    xSemaphoreGive(s_lock);
    if (!ok_state) {
        if (code && code_sz) strlcpy(code, "OTA_BUSY", code_sz);
        return ESP_ERR_INVALID_STATE;
    }
    if (overflow) {
        fail_cleanup("OTA_WRITE_FAILED", "write overflow");
        if (code && code_sz) strlcpy(code, "OTA_WRITE_FAILED", code_sz);
        if (msg && msg_sz) strlcpy(msg, "固件长度超出声明值", msg_sz);
        return ESP_ERR_INVALID_SIZE;
    }
    size_t off = 0;
    while (off < len) {
        size_t chunk = len - off;
        if (chunk > 4096) chunk = 4096;
        esp_err_t err = esp_ota_write(s_handle, data + off, chunk);
        if (err != ESP_OK) {
            fail_cleanup("OTA_WRITE_FAILED", esp_err_to_name(err));
            if (code && code_sz) strlcpy(code, "OTA_WRITE_FAILED", code_sz);
            if (msg && msg_sz) strlcpy(msg, "写入 Flash 失败", msg_sz);
            return err;
        }
        off += chunk;
        xSemaphoreTake(s_lock, portMAX_DELAY);
        s_bytes_written += (uint32_t)chunk;
        s_last_activity_ms = now_ms();
        xSemaphoreGive(s_lock);
    }
    return ESP_OK;
}

esp_err_t ota_manager_finish(uint32_t total_written,
                             char *code, size_t code_sz, char *msg, size_t msg_sz)
{
    if (code && code_sz) code[0] = '\0';
    if (msg && msg_sz) msg[0] = '\0';
    if (!s_lock) {
        if (code && code_sz) strlcpy(code, "OTA_NOT_READY", code_sz);
        return ESP_ERR_INVALID_STATE;
    }
    xSemaphoreTake(s_lock, portMAX_DELAY);
    bool ok_state = (s_state == OTA_ST_RECEIVING && s_handle != 0 &&
                     total_written == s_total_bytes && s_bytes_written == s_total_bytes);
    ota_state_t next_state = ok_state ? OTA_ST_VERIFYING : s_state;
    if (ok_state) s_state = next_state;
    xSemaphoreGive(s_lock);
    if (!ok_state) {
        fail_cleanup("OTA_INTERRUPTED", "length mismatch");
        if (code && code_sz) strlcpy(code, "OTA_INTERRUPTED", code_sz);
        if (msg && msg_sz) strlcpy(msg, "上传未完成或长度不一致", msg_sz);
        return ESP_ERR_INVALID_SIZE;
    }

    esp_ota_handle_t handle = s_handle;
    s_handle = 0; /* invalid after esp_ota_end regardless of result */
    esp_err_t err = esp_ota_end(handle);
    if (err != ESP_OK) {
        fail_cleanup("OTA_VERIFY_FAILED", esp_err_to_name(err));
        if (code && code_sz) strlcpy(code, "OTA_VERIFY_FAILED", code_sz);
        if (msg && msg_sz) strlcpy(msg, "镜像签名或完整性校验失败", msg_sz);
        return err;
    }
    esp_app_desc_t desc;
    memset(&desc, 0, sizeof(desc));
    err = esp_ota_get_partition_description(s_update_part, &desc);
    if (err != ESP_OK ||
        strcmp(desc.project_name, YB_BOARD_PROJECT_NAME) != 0 ||
        strcmp(desc.version, s_record.to_version) != 0) {
        fail_cleanup("OTA_VERIFY_FAILED", "image descriptor mismatch after write");
        if (code && code_sz) strlcpy(code, "OTA_VERIFY_FAILED", code_sz);
        if (msg && msg_sz) strlcpy(msg, "写入后的镜像描述与预期不符", msg_sz);
        return ESP_ERR_INVALID_STATE;
    }
    err = esp_ota_set_boot_partition(s_update_part);
    if (err != ESP_OK) {
        fail_cleanup("OTA_BOOT_SET_FAILED", esp_err_to_name(err));
        if (code && code_sz) strlcpy(code, "OTA_BOOT_SET_FAILED", code_sz);
        if (msg && msg_sz) strlcpy(msg, "设置启动槽失败", msg_sz);
        return err;
    }
    xSemaphoreTake(s_lock, portMAX_DELAY);
    s_state = OTA_ST_REBOOTING;
    strlcpy(s_record.phase, "rebooting", sizeof(s_record.phase));
    s_record.result[0] = '\0';
    s_record.code[0] = '\0';
    record_save(&s_record);
    xSemaphoreGive(s_lock);
    s_preflight_ok = false;
    if (code && code_sz) strlcpy(code, "OK", code_sz);
    ESP_LOGI(TAG, "OTA image verified; boot slot set to %s; rebooting", s_update_part->label);
    syslog_add(ESP_LOG_INFO, "ota", "slot_set", "OK", "", "", -1, s_record.to_version);
    return ESP_OK;
}

void ota_manager_abort(bool interrupted, const char *code, const char *msg)
{
    if (!s_lock) return;
    xSemaphoreTake(s_lock, portMAX_DELAY);
    bool in_progress = (s_state == OTA_ST_RECEIVING || s_state == OTA_ST_VERIFYING);
    xSemaphoreGive(s_lock);
    if (!in_progress) return;
    if (interrupted) {
        xSemaphoreTake(s_lock, portMAX_DELAY);
        strlcpy(s_record.result, "interrupted", sizeof(s_record.result));
        xSemaphoreGive(s_lock);
    }
    fail_cleanup(code ? code : (interrupted ? "OTA_INTERRUPTED" : "OTA_WRITE_FAILED"), msg);
}

void ota_manager_reboot(void)
{
    system_reboot_soon(300);
}

/* ------------------------------------------------------------------------- */
/* Status                                                                    */
/* ------------------------------------------------------------------------- */

cJSON *ota_manager_status_json(void)
{
    cJSON *o = cJSON_CreateObject();
    if (!o) return NULL;
    if (!s_lock) {
        const esp_app_desc_t *desc = esp_app_get_description();
        cJSON_AddStringToObject(o, "boardId", YB_BOARD_ID);
        cJSON_AddStringToObject(o, "layoutId", YB_BOARD_LAYOUT_ID);
        cJSON_AddStringToObject(o, "currentVersion", desc ? desc->version : "0.0.0");
        cJSON_AddStringToObject(o, "runningSlot", "");
        cJSON_AddNullToObject(o, "nextSlot");
        cJSON_AddNumberToObject(o, "slotBytes", (double)YB_BOARD_OTA_SLOT_BYTES);
        cJSON_AddStringToObject(o, "state", "failed");
        cJSON_AddNumberToObject(o, "bytesWritten", 0);
        cJSON_AddNumberToObject(o, "totalBytes", 0);
        cJSON_AddNullToObject(o, "lastResult");
        return o;
    }
    const esp_partition_t *running = esp_ota_get_running_partition();
    const esp_partition_t *next = esp_ota_get_next_update_partition(NULL);
    if (!next || next == running) next = NULL;
    xSemaphoreTake(s_lock, portMAX_DELAY);
    ota_state_t st = s_state;
    ota_record_t rec = s_record;
    uint32_t bw = s_bytes_written;
    uint32_t tb = s_total_bytes;
    bool have_rec = rec.present;
    xSemaphoreGive(s_lock);

    cJSON_AddStringToObject(o, "boardId", YB_BOARD_ID);
    cJSON_AddStringToObject(o, "layoutId", YB_BOARD_LAYOUT_ID);
    cJSON_AddStringToObject(o, "currentVersion", s_running_version);
    cJSON_AddStringToObject(o, "runningSlot", running ? running->label : "");
    if (next) cJSON_AddStringToObject(o, "nextSlot", next->label);
    else cJSON_AddNullToObject(o, "nextSlot");
    cJSON_AddNumberToObject(o, "slotBytes", next ? (double)next->size : (double)YB_BOARD_OTA_SLOT_BYTES);
    cJSON_AddStringToObject(o, "state", state_name(st));
    cJSON_AddNumberToObject(o, "bytesWritten", bw);
    cJSON_AddNumberToObject(o, "totalBytes", tb);
    if (have_rec) {
        cJSON *lr = cJSON_CreateObject();
        cJSON_AddStringToObject(lr, "fromVersion", rec.from_version);
        cJSON_AddStringToObject(lr, "toVersion", rec.to_version);
        if (rec.result[0]) cJSON_AddStringToObject(lr, "result", rec.result);
        else cJSON_AddNullToObject(lr, "result");
        if (rec.code[0]) cJSON_AddStringToObject(lr, "code", rec.code);
        else cJSON_AddNullToObject(lr, "code");
        cJSON_AddItemToObject(o, "lastResult", lr);
    } else {
        cJSON_AddNullToObject(o, "lastResult");
    }
    return o;
}
