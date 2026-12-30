#include "board_info.h"

#include <stdio.h>
#include <string.h>
#include <stdlib.h>

#include "sdkconfig.h"
#include "board_config.h"
#include "esp_log.h"
#include "esp_chip_info.h"
#include "esp_mac.h"
#include "esp_flash.h"
#if YB_BOARD_HAS_PSRAM
#include "esp_psram.h"
#endif
#include "esp_timer.h"
#include "esp_system.h"
#include "esp_idf_version.h"
#include "esp_app_desc.h"
#include "esp_heap_caps.h"
#if YB_BOARD_HAS_TEMP_SENSOR
#include "driver/temperature_sensor.h"
#endif

static const char *TAG = "board";

#if YB_BOARD_HAS_TEMP_SENSOR
static temperature_sensor_handle_t s_tsens;
static bool s_tsens_ready;
#endif

static const char *reset_reason_str(esp_reset_reason_t r)
{
    switch (r) {
    case ESP_RST_POWERON:   return "POWERON";
    case ESP_RST_SW:        return "SW";
    case ESP_RST_PANIC:     return "PANIC";
    case ESP_RST_INT_WDT:   return "INT_WDT";
    case ESP_RST_TASK_WDT:  return "TASK_WDT";
    case ESP_RST_WDT:       return "WDT";
    case ESP_RST_DEEPSLEEP: return "DEEPSLEEP";
    case ESP_RST_BROWNOUT:  return "BROWNOUT";
    case ESP_RST_SDIO:      return "SDIO";
    case ESP_RST_USB:       return "USB";
    case ESP_RST_JTAG:      return "JTAG";
    case ESP_RST_EFUSE:     return "EFUSE";
    case ESP_RST_PWR_GLITCH:return "PWR_GLITCH";
    case ESP_RST_CPU_LOCKUP:return "CPU_LOCKUP";
    default:                return "UNKNOWN";
    }
}

static const char *chip_model_str(esp_chip_model_t model)
{
    switch (model) {
    case CHIP_ESP32:    return "ESP32";
    case CHIP_ESP32S2:  return "ESP32-S2";
    case CHIP_ESP32S3:  return "ESP32-S3";
    case CHIP_ESP32C3:  return "ESP32-C3";
    case CHIP_ESP32C2:  return "ESP32-C2";
    case CHIP_ESP32C6:  return "ESP32-C6";
    case CHIP_ESP32H2:  return "ESP32-H2";
    case CHIP_ESP32P4:  return "ESP32-P4";
    default:            return "ESP32-?";
    }
}

#if YB_BOARD_HAS_TEMP_SENSOR
static bool temp_sensor_init_once(void)
{
    if (s_tsens_ready) {
        return true;
    }
    temperature_sensor_config_t cfg = TEMPERATURE_SENSOR_CONFIG_DEFAULT(-10, 80);
    esp_err_t err = temperature_sensor_install(&cfg, &s_tsens);
    if (err != ESP_OK) {
        ESP_LOGW(TAG, "temperature_sensor_install failed: %s", esp_err_to_name(err));
        return false;
    }
    err = temperature_sensor_enable(s_tsens);
    if (err != ESP_OK) {
        ESP_LOGW(TAG, "temperature_sensor_enable failed: %s", esp_err_to_name(err));
        temperature_sensor_uninstall(s_tsens);
        s_tsens = NULL;
        return false;
    }
    s_tsens_ready = true;
    return true;
}
#endif

bool board_read_temp(float *out_celsius)
{
#if YB_BOARD_HAS_TEMP_SENSOR
    if (!out_celsius || !temp_sensor_init_once()) {
        return false;
    }
    float t = 0;
    if (temperature_sensor_get_celsius(s_tsens, &t) != ESP_OK) {
        return false;
    }
    *out_celsius = t;
    return true;
#else
    (void)out_celsius;
    return false;
#endif
}

static uint32_t flash_size_mb(void)
{
    uint32_t size = 0;
    if (esp_flash_get_size(NULL, &size) != ESP_OK) {
        return 0;
    }
    return size / (1024 * 1024);
}

static uint32_t psram_size_mb(void)
{
#if CONFIG_SPIRAM
    return (uint32_t)(esp_psram_get_size() / (1024 * 1024));
#else
    return 0;
#endif
}

static void fill_common_info(cJSON *o)
{
    esp_chip_info_t ci;
    esp_chip_info(&ci);

    uint8_t mac[6] = {0};
    esp_read_mac(mac, ESP_MAC_WIFI_STA);
    char mac_str[18];
    snprintf(mac_str, sizeof(mac_str), "%02X:%02X:%02X:%02X:%02X:%02X",
             mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);

    char rev_str[16];
    snprintf(rev_str, sizeof(rev_str), "v%u.%u", ci.revision / 100, ci.revision % 100);

    const esp_app_desc_t *app = esp_app_get_description();

    float temp = 0;
    bool temp_ok = board_read_temp(&temp);

    cJSON_AddStringToObject(o, "chip_model", chip_model_str(ci.model));
    cJSON_AddStringToObject(o, "chip_revision", rev_str);
    cJSON_AddNumberToObject(o, "revision_num", ci.revision);
    cJSON_AddNumberToObject(o, "cores", ci.cores);
    cJSON_AddNumberToObject(o, "cpu_freq_mhz", CONFIG_ESP_DEFAULT_CPU_FREQ_MHZ);
    cJSON_AddStringToObject(o, "mac", mac_str);
    cJSON_AddStringToObject(o, "idf_version", esp_get_idf_version());
    cJSON_AddStringToObject(o, "app_version", app ? app->version : "?");
    cJSON_AddStringToObject(o, "app_name", app ? app->project_name : "?");
    cJSON_AddStringToObject(o, "build_date", app ? app->date : "?");
    cJSON_AddStringToObject(o, "build_time", app ? app->time : "?");
    cJSON_AddStringToObject(o, "reset_reason", reset_reason_str(esp_reset_reason()));
    cJSON_AddNumberToObject(o, "uptime_ms", (double)(esp_timer_get_time() / 1000));

    cJSON_AddNumberToObject(o, "flash_mb", flash_size_mb());
    cJSON_AddNumberToObject(o, "psram_mb", psram_size_mb());

    cJSON_AddNumberToObject(o, "heap_internal_total", heap_caps_get_total_size(MALLOC_CAP_INTERNAL));
    cJSON_AddNumberToObject(o, "heap_internal_free", heap_caps_get_free_size(MALLOC_CAP_INTERNAL));
    cJSON_AddNumberToObject(o, "heap_internal_largest", heap_caps_get_largest_free_block(MALLOC_CAP_INTERNAL));
#if CONFIG_SPIRAM
    cJSON_AddNumberToObject(o, "heap_psram_total", heap_caps_get_total_size(MALLOC_CAP_SPIRAM));
    cJSON_AddNumberToObject(o, "heap_psram_free", heap_caps_get_free_size(MALLOC_CAP_SPIRAM));
#else
    cJSON_AddNumberToObject(o, "heap_psram_total", 0);
    cJSON_AddNumberToObject(o, "heap_psram_free", 0);
#endif
    cJSON_AddNumberToObject(o, "heap_free_total", esp_get_free_heap_size());

    cJSON_AddBoolToObject(o, "temp_ok", temp_ok);
    if (temp_ok) {
        cJSON_AddNumberToObject(o, "temp_c", (double)temp);
    } else {
        cJSON_AddNullToObject(o, "temp_c");
    }
}

void board_info_log_banner(void)
{
    esp_chip_info_t ci;
    esp_chip_info(&ci);

    uint8_t mac[6] = {0};
    esp_read_mac(mac, ESP_MAC_WIFI_STA);

    const esp_app_desc_t *app = esp_app_get_description();

    float temp = 0;
    bool temp_ok = board_read_temp(&temp);

    ESP_LOGI(TAG, "==================================================");
    ESP_LOGI(TAG, " Chip        : %s rev v%u.%u, %u cores @ %d MHz",
             chip_model_str(ci.model), ci.revision / 100, ci.revision % 100,
             ci.cores, CONFIG_ESP_DEFAULT_CPU_FREQ_MHZ);
    ESP_LOGI(TAG, " Flash       : %lu MB", (unsigned long)flash_size_mb());
    ESP_LOGI(TAG, " PSRAM       : %lu MB (free %lu KB)",
             (unsigned long)psram_size_mb(),
             (unsigned long)(heap_caps_get_free_size(MALLOC_CAP_SPIRAM) / 1024));
    ESP_LOGI(TAG, " Internal RAM: free %lu KB / total %lu KB (largest block %lu KB)",
             (unsigned long)(heap_caps_get_free_size(MALLOC_CAP_INTERNAL) / 1024),
             (unsigned long)(heap_caps_get_total_size(MALLOC_CAP_INTERNAL) / 1024),
             (unsigned long)(heap_caps_get_largest_free_block(MALLOC_CAP_INTERNAL) / 1024));
    ESP_LOGI(TAG, " Heap total  : free %lu KB", (unsigned long)(esp_get_free_heap_size() / 1024));
    ESP_LOGI(TAG, " MAC         : %02X:%02X:%02X:%02X:%02X:%02X",
             mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
    ESP_LOGI(TAG, " IDF / App   : %s / %s (%s %s)",
             esp_get_idf_version(), app ? app->version : "?",
             app ? app->date : "?", app ? app->time : "?");
    ESP_LOGI(TAG, " Reset reason: %s", reset_reason_str(esp_reset_reason()));
    if (temp_ok) {
        ESP_LOGI(TAG, " Chip temp   : %.1f C", temp);
    } else {
        ESP_LOGI(TAG, " Chip temp   : N/A");
    }
    ESP_LOGI(TAG, "==================================================");
}

cJSON *board_info_to_json(void)
{
    cJSON *o = cJSON_CreateObject();
    if (!o) {
        return NULL;
    }
    fill_common_info(o);
    return o;
}

typedef struct {
    bool ok;
    int block_kb;
    double fill_mbps;
    double copy_mbps;
    bool verified;
} bench_result_t;

static bench_result_t bench_memory(uint32_t caps, size_t bytes)
{
    bench_result_t r = { .ok = false, .block_kb = (int)(bytes / 1024), .fill_mbps = 0, .copy_mbps = 0, .verified = false };

    uint8_t *src = heap_caps_malloc(bytes, caps | MALLOC_CAP_8BIT);
    uint8_t *dst = heap_caps_malloc(bytes, caps | MALLOC_CAP_8BIT);
    if (!src || !dst) {
        if (src) heap_caps_free(src);
        if (dst) heap_caps_free(dst);
        return r;
    }

    /* warm-up / touch pages */
    memset(src, 0x11, bytes);
    memset(dst, 0x22, bytes);

    int64_t t0 = esp_timer_get_time();
    memset(src, 0xA5, bytes);
    int64_t t1 = esp_timer_get_time();
    memcpy(dst, src, bytes);
    int64_t t2 = esp_timer_get_time();

    r.ok = true;
    /* bytes per microsecond == MB/s */
    r.fill_mbps = (t1 > t0) ? ((double)bytes / (double)(t1 - t0)) : 0;
    r.copy_mbps = (t2 > t1) ? ((double)bytes / (double)(t2 - t1)) : 0;
    r.verified = (memcmp(dst, src, bytes) == 0);

    heap_caps_free(src);
    heap_caps_free(dst);
    return r;
}

cJSON *board_selftest_to_json(void)
{
    cJSON *root = cJSON_CreateObject();
    if (!root) {
        return NULL;
    }

    /* PSRAM: use up to 2MB per buffer */
    size_t psram_bytes = 0;
    uint32_t psram_mb = psram_size_mb();
    if (psram_mb >= 4) {
        psram_bytes = 2 * 1024 * 1024;
    } else if (psram_mb > 0) {
        psram_bytes = 512 * 1024;
    }

    cJSON *ps = cJSON_AddObjectToObject(root, "psram");
    if (psram_bytes > 0) {
        bench_result_t b = bench_memory(MALLOC_CAP_SPIRAM, psram_bytes);
        cJSON_AddBoolToObject(ps, "ok", b.ok);
        cJSON_AddNumberToObject(ps, "block_kb", b.block_kb);
        cJSON_AddNumberToObject(ps, "fill_mbps", b.fill_mbps);
        cJSON_AddNumberToObject(ps, "copy_mbps", b.copy_mbps);
        cJSON_AddBoolToObject(ps, "verified", b.verified);
    } else {
        cJSON_AddBoolToObject(ps, "ok", false);
        cJSON_AddNumberToObject(ps, "block_kb", 0);
    }

    cJSON *in = cJSON_AddObjectToObject(root, "internal");
    bench_result_t bi = bench_memory(MALLOC_CAP_INTERNAL, 32 * 1024);
    cJSON_AddBoolToObject(in, "ok", bi.ok);
    cJSON_AddNumberToObject(in, "block_kb", bi.block_kb);
    cJSON_AddNumberToObject(in, "fill_mbps", bi.fill_mbps);
    cJSON_AddNumberToObject(in, "copy_mbps", bi.copy_mbps);
    cJSON_AddBoolToObject(in, "verified", bi.verified);

    float temp = 0;
    bool temp_ok = board_read_temp(&temp);
    cJSON_AddBoolToObject(root, "temp_ok", temp_ok);
    if (temp_ok) {
        cJSON_AddNumberToObject(root, "temp_c", (double)temp);
    } else {
        cJSON_AddNullToObject(root, "temp_c");
    }

    cJSON_AddNumberToObject(root, "flash_mb", flash_size_mb());
    cJSON_AddNumberToObject(root, "psram_mb", psram_mb);
    cJSON_AddNumberToObject(root, "free_heap", esp_get_free_heap_size());
    return root;
}
