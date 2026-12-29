#include "wifi_mgr.h"

#include <stdio.h>
#include <string.h>
#include <stdlib.h>

#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "freertos/semphr.h"
#include "esp_log.h"
#include "esp_wifi.h"
#include "esp_event.h"
#include "esp_netif.h"
#include "nvs.h"

static const char *TAG = "wifi_mgr";

#define AP_SSID        "ESP32S3-Panel"
#define AP_PASS        "esp32s3ap"
#define AP_CHANNEL     1
#define AP_MAX_CONN    2
#define AP_IP_STR      "192.168.4.1"

#define NVS_NS         "panel"
#define NVS_KEY_SSID   "wifi_ssid"
#define NVS_KEY_PASS   "wifi_pass"

#define STA_RETRY_MS   3000
#define SCAN_MAX_AP    40

static esp_netif_t *s_sta_netif;
static esp_netif_t *s_ap_netif;

static portMUX_TYPE s_status_mux = portMUX_INITIALIZER_UNLOCKED;
static char s_ssid[33];
static char s_pass[65];

typedef struct {
    bool connected;
    bool has_creds;
    volatile bool connecting;
    char ip[16];
    char ssid[33];
    int rssi;
    int disconnect_reason;
} sta_state_t;

static sta_state_t s_sta;

/* ---- reconnect scheduling ---- */
static volatile int s_retry_delay_ms = -1;   /* <0: no retry scheduled */
static TaskHandle_t s_retry_task;

/* ---- scanning ---- */
static SemaphoreHandle_t s_scan_lock;
static volatile bool s_scanning;
static bool s_scan_done;
static int s_scan_error;
static cJSON *s_scan_results;

/* ------------------------------------------------------------------ */

static void wifi_req_connect(int delay_ms)
{
    s_retry_delay_ms = delay_ms;
    if (s_retry_task) {
        xTaskNotifyGive(s_retry_task);
    }
}

static void retry_task(void *arg)
{
    (void)arg;
    for (;;) {
        int d = s_retry_delay_ms;
        if (d < 0) {
            ulTaskNotifyTake(pdTRUE, portMAX_DELAY);
            continue;
        }
        if (d > 0) {
            if (ulTaskNotifyTake(pdTRUE, pdMS_TO_TICKS(d)) > 0) {
                /* re-evaluate new delay */
                continue;
            }
        }
        if (s_scanning) {
            s_retry_delay_ms = 200;
            continue;
        }
        s_retry_delay_ms = -1;

        bool connected, has_creds, connecting;
        taskENTER_CRITICAL(&s_status_mux);
        connected = s_sta.connected;
        has_creds = s_sta.has_creds;
        connecting = s_sta.connecting;
        taskEXIT_CRITICAL(&s_status_mux);

        if (!has_creds || connected || connecting) {
            continue;
        }

        taskENTER_CRITICAL(&s_status_mux);
        s_sta.connecting = true;
        taskEXIT_CRITICAL(&s_status_mux);

        esp_err_t err = esp_wifi_connect();
        if (err != ESP_OK) {
            ESP_LOGW(TAG, "esp_wifi_connect: %s", esp_err_to_name(err));
            taskENTER_CRITICAL(&s_status_mux);
            s_sta.connecting = false;
            taskEXIT_CRITICAL(&s_status_mux);
            s_retry_delay_ms = 2000;
        }
    }
}

static void event_handler(void *arg, esp_event_base_t base, int32_t id, void *data)
{
    (void)arg;

    if (base == WIFI_EVENT) {
        switch (id) {
        case WIFI_EVENT_STA_START: {
            bool has_creds;
            taskENTER_CRITICAL(&s_status_mux);
            has_creds = s_sta.has_creds;
            taskEXIT_CRITICAL(&s_status_mux);
            if (has_creds) {
                wifi_req_connect(0);
            }
            break;
        }
        case WIFI_EVENT_STA_CONNECTED: {
            wifi_event_sta_connected_t *e = (wifi_event_sta_connected_t *)data;
            ESP_LOGI(TAG, "STA associated with AP, channel %d", e->channel);
            break;
        }
        case WIFI_EVENT_STA_DISCONNECTED: {
            wifi_event_sta_disconnected_t *e = (wifi_event_sta_disconnected_t *)data;
            bool has_creds;
            taskENTER_CRITICAL(&s_status_mux);
            s_sta.connected = false;
            s_sta.connecting = false;
            s_sta.ip[0] = '\0';
            s_sta.rssi = 0;
            s_sta.disconnect_reason = e->reason;
            has_creds = s_sta.has_creds;
            taskEXIT_CRITICAL(&s_status_mux);
            ESP_LOGW(TAG, "STA disconnected, reason %d", e->reason);
            if (has_creds && !s_scanning) {
                wifi_req_connect(STA_RETRY_MS);
            }
            break;
        }
        default:
            break;
        }
    } else if (base == IP_EVENT && id == IP_EVENT_STA_GOT_IP) {
        ip_event_got_ip_t *e = (ip_event_got_ip_t *)data;
        wifi_ap_record_t ap = {0};
        int rssi = 0;
        char ap_ssid[33] = {0};
        if (esp_wifi_sta_get_ap_info(&ap) == ESP_OK) {
            rssi = ap.rssi;
            memcpy(ap_ssid, ap.ssid, sizeof(ap_ssid) - 1);
        }

        taskENTER_CRITICAL(&s_status_mux);
        s_sta.connected = true;
        s_sta.connecting = false;
        s_sta.disconnect_reason = 0;
        snprintf(s_sta.ip, sizeof(s_sta.ip), IPSTR, IP2STR(&e->ip_info.ip));
        if (ap_ssid[0] != '\0') {
            strlcpy(s_sta.ssid, ap_ssid, sizeof(s_sta.ssid));
        }
        s_sta.rssi = rssi;
        taskEXIT_CRITICAL(&s_status_mux);

        ESP_LOGI(TAG, "STA got IP " IPSTR ", RSSI %d dBm", IP2STR(&e->ip_info.ip), rssi);
    }
}

/* ------------------------------------------------------------------ */

esp_err_t wifi_mgr_init(void)
{
    s_scan_lock = xSemaphoreCreateMutex();
    if (!s_scan_lock) {
        return ESP_ERR_NO_MEM;
    }

    /* load saved credentials */
    nvs_handle_t h;
    if (nvs_open(NVS_NS, NVS_READONLY, &h) == ESP_OK) {
        size_t len = sizeof(s_ssid);
        if (nvs_get_str(h, NVS_KEY_SSID, s_ssid, &len) == ESP_OK && s_ssid[0] != '\0') {
            len = sizeof(s_pass);
            if (nvs_get_str(h, NVS_KEY_PASS, s_pass, &len) != ESP_OK) {
                s_pass[0] = '\0';
            }
            s_sta.has_creds = true;
            strlcpy(s_sta.ssid, s_ssid, sizeof(s_sta.ssid));
        }
        nvs_close(h);
    }

    ESP_ERROR_CHECK(esp_netif_init());
    ESP_ERROR_CHECK(esp_event_loop_create_default());

    s_sta_netif = esp_netif_create_default_wifi_sta();
    s_ap_netif = esp_netif_create_default_wifi_ap();

    wifi_init_config_t init_cfg = WIFI_INIT_CONFIG_DEFAULT();
    ESP_ERROR_CHECK(esp_wifi_init(&init_cfg));

    ESP_ERROR_CHECK(esp_event_handler_instance_register(WIFI_EVENT, ESP_EVENT_ANY_ID,
                                                        &event_handler, NULL, NULL));
    ESP_ERROR_CHECK(esp_event_handler_instance_register(IP_EVENT, IP_EVENT_STA_GOT_IP,
                                                        &event_handler, NULL, NULL));

    /* SoftAP config (always on) */
    wifi_config_t ap_cfg = {0};
    strlcpy((char *)ap_cfg.ap.ssid, AP_SSID, sizeof(ap_cfg.ap.ssid));
    ap_cfg.ap.ssid_len = (uint8_t)strlen(AP_SSID);
    strlcpy((char *)ap_cfg.ap.password, AP_PASS, sizeof(ap_cfg.ap.password));
    ap_cfg.ap.channel = AP_CHANNEL;
    ap_cfg.ap.authmode = WIFI_AUTH_WPA2_PSK;
    ap_cfg.ap.max_connection = AP_MAX_CONN;
    ap_cfg.ap.pmf_cfg.required = false;

    /* STA config from saved credentials */
    wifi_config_t sta_cfg = {0};
    if (s_sta.has_creds) {
        memcpy(sta_cfg.sta.ssid, s_ssid, strlen(s_ssid));
        memcpy(sta_cfg.sta.password, s_pass, strlen(s_pass));
        sta_cfg.sta.scan_method = WIFI_ALL_CHANNEL_SCAN;
        sta_cfg.sta.sort_method = WIFI_CONNECT_AP_BY_SIGNAL;
        sta_cfg.sta.threshold.authmode = WIFI_AUTH_OPEN;
        sta_cfg.sta.pmf_cfg.capable = true;
        sta_cfg.sta.pmf_cfg.required = false;
    }

    ESP_ERROR_CHECK(esp_wifi_set_mode(WIFI_MODE_APSTA));
    ESP_ERROR_CHECK(esp_wifi_set_config(WIFI_IF_AP, &ap_cfg));
    if (s_sta.has_creds) {
        ESP_ERROR_CHECK(esp_wifi_set_config(WIFI_IF_STA, &sta_cfg));
    }
    ESP_ERROR_CHECK(esp_wifi_set_ps(WIFI_PS_NONE));

    if (xTaskCreate(retry_task, "wifi_retry", 3072, NULL, 4, &s_retry_task) != pdPASS) {
        return ESP_ERR_NO_MEM;
    }

    ESP_ERROR_CHECK(esp_wifi_start());

    ESP_LOGI(TAG, "SoftAP \"%s\" (pass \"%s\") at http://%s", AP_SSID, AP_PASS, AP_IP_STR);
    if (s_sta.has_creds) {
        ESP_LOGI(TAG, "Saved station SSID: \"%s\", connecting...", s_ssid);
    } else {
        ESP_LOGI(TAG, "No saved Wi-Fi credentials; connect to the SoftAP and configure via web UI");
    }
    return ESP_OK;
}

cJSON *wifi_mgr_status_json(void)
{
    bool connected, has_creds, connecting;
    char ip[16], ssid[33];
    int rssi, reason;

    taskENTER_CRITICAL(&s_status_mux);
    connected = s_sta.connected;
    has_creds = s_sta.has_creds;
    connecting = s_sta.connecting;
    strlcpy(ip, s_sta.ip, sizeof(ip));
    strlcpy(ssid, s_sta.ssid, sizeof(ssid));
    rssi = s_sta.rssi;
    reason = s_sta.disconnect_reason;
    taskEXIT_CRITICAL(&s_status_mux);

    const char *state;
    if (connected) {
        state = "connected";
    } else if (!has_creds) {
        state = "no_config";
    } else if (connecting) {
        state = "connecting";
    } else {
        state = "disconnected";
    }

    cJSON *o = cJSON_CreateObject();
    if (!o) {
        return NULL;
    }
    cJSON_AddBoolToObject(o, "sta_connected", connected);
    cJSON_AddStringToObject(o, "state", state);
    cJSON_AddStringToObject(o, "ssid", ssid);
    cJSON_AddStringToObject(o, "ip", ip);
    cJSON_AddNumberToObject(o, "rssi", rssi);
    cJSON_AddNumberToObject(o, "disconnect_reason", reason);
    cJSON_AddBoolToObject(o, "has_creds", has_creds);
    cJSON_AddStringToObject(o, "ap_ssid", AP_SSID);
    cJSON_AddStringToObject(o, "ap_pass", AP_PASS);
    cJSON_AddStringToObject(o, "ap_ip", AP_IP_STR);
    return o;
}

/* ------------------------------------------------------------------ */
/* Scanning                                                           */
/* ------------------------------------------------------------------ */

static void scan_task(void *arg)
{
    (void)arg;

    bool was_connected;
    taskENTER_CRITICAL(&s_status_mux);
    was_connected = s_sta.connected;
    taskEXIT_CRITICAL(&s_status_mux);

    if (!was_connected) {
        /* cancel any in-progress connection attempt before scanning */
        taskENTER_CRITICAL(&s_status_mux);
        s_sta.connecting = false;
        taskEXIT_CRITICAL(&s_status_mux);
        esp_wifi_disconnect();
        vTaskDelay(pdMS_TO_TICKS(150));
    }

    wifi_scan_config_t cfg = {0};
    cfg.show_hidden = true;
    cfg.scan_type = WIFI_SCAN_TYPE_ACTIVE;
    cfg.scan_time.active.min = 20;
    cfg.scan_time.active.max = 100;

    esp_err_t err = ESP_FAIL;
    for (int attempt = 0; attempt < 3; attempt++) {
        err = esp_wifi_scan_start(&cfg, true);
        if (err == ESP_OK) {
            break;
        }
        ESP_LOGW(TAG, "scan_start attempt %d failed: %s", attempt + 1, esp_err_to_name(err));
        vTaskDelay(pdMS_TO_TICKS(250));
    }

    cJSON *arr = NULL;
    if (err == ESP_OK) {
        uint16_t n = 0;
        esp_wifi_scan_get_ap_num(&n);
        if (n > SCAN_MAX_AP) {
            n = SCAN_MAX_AP;
        }
        wifi_ap_record_t *recs = calloc(n ? n : 1, sizeof(wifi_ap_record_t));
        if (recs) {
            uint16_t got = n;
            if (esp_wifi_scan_get_ap_records(&got, recs) == ESP_OK) {
                arr = cJSON_CreateArray();
                for (int i = 0; arr && i < got; i++) {
                    cJSON *o = cJSON_CreateObject();
                    if (!o) {
                        break;
                    }
                    char ssid[33];
                    memcpy(ssid, recs[i].ssid, 32);
                    ssid[32] = '\0';
                    char bssid[18];
                    snprintf(bssid, sizeof(bssid), "%02x:%02x:%02x:%02x:%02x:%02x",
                             recs[i].bssid[0], recs[i].bssid[1], recs[i].bssid[2],
                             recs[i].bssid[3], recs[i].bssid[4], recs[i].bssid[5]);
                    cJSON_AddStringToObject(o, "ssid", ssid);
                    cJSON_AddNumberToObject(o, "rssi", recs[i].rssi);
                    cJSON_AddNumberToObject(o, "channel", recs[i].primary);
                    cJSON_AddNumberToObject(o, "auth", recs[i].authmode);
                    cJSON_AddStringToObject(o, "bssid", bssid);
                    cJSON_AddItemToArray(arr, o);
                }
                ESP_LOGI(TAG, "scan finished: %u APs", (unsigned)got);
            }
            free(recs);
        }
    } else {
        ESP_LOGE(TAG, "scan failed: %s", esp_err_to_name(err));
    }

    xSemaphoreTake(s_scan_lock, portMAX_DELAY);
    if (arr) {
        if (s_scan_results) {
            cJSON_Delete(s_scan_results);
        }
        s_scan_results = arr;
    }
    s_scan_error = (int)err;
    s_scan_done = true;
    s_scanning = false;
    xSemaphoreGive(s_scan_lock);

    /* reconnect station if needed */
    bool has_creds, connected;
    taskENTER_CRITICAL(&s_status_mux);
    has_creds = s_sta.has_creds;
    connected = s_sta.connected;
    taskEXIT_CRITICAL(&s_status_mux);
    if (has_creds && !connected) {
        wifi_req_connect(150);
    }

    vTaskDelete(NULL);
}

esp_err_t wifi_mgr_scan_start(void)
{
    if (s_scanning) {
        return ESP_ERR_INVALID_STATE;
    }
    s_scanning = true;
    xSemaphoreTake(s_scan_lock, portMAX_DELAY);
    s_scan_done = false;
    s_scan_error = 0;
    xSemaphoreGive(s_scan_lock);

    if (xTaskCreate(scan_task, "wifi_scan", 4096, NULL, 5, NULL) != pdPASS) {
        s_scanning = false;
        return ESP_ERR_NO_MEM;
    }
    return ESP_OK;
}

cJSON *wifi_mgr_scan_meta_json(void)
{
    xSemaphoreTake(s_scan_lock, portMAX_DELAY);
    bool scanning = s_scanning;
    bool done = s_scan_done;
    int error = s_scan_error;
    bool has_results = (s_scan_results != NULL);
    xSemaphoreGive(s_scan_lock);

    cJSON *o = cJSON_CreateObject();
    if (!o) {
        return NULL;
    }
    cJSON_AddBoolToObject(o, "scanning", scanning);
    cJSON_AddBoolToObject(o, "done", done);
    cJSON_AddNumberToObject(o, "error", error);
    cJSON_AddBoolToObject(o, "has_results", has_results);
    return o;
}

cJSON *wifi_mgr_scan_results_json(void)
{
    xSemaphoreTake(s_scan_lock, portMAX_DELAY);
    bool scanning = s_scanning;
    bool done = s_scan_done;
    int error = s_scan_error;
    cJSON *dup = s_scan_results ? cJSON_Duplicate(s_scan_results, true) : NULL;
    xSemaphoreGive(s_scan_lock);

    cJSON *o = cJSON_CreateObject();
    if (!o) {
        if (dup) cJSON_Delete(dup);
        return NULL;
    }
    cJSON_AddBoolToObject(o, "scanning", scanning);
    cJSON_AddBoolToObject(o, "done", done);
    cJSON_AddNumberToObject(o, "error", error);
    cJSON_AddItemToObject(o, "results", dup ? dup : cJSON_CreateArray());
    return o;
}

/* ------------------------------------------------------------------ */
/* Connect / forget                                                   */
/* ------------------------------------------------------------------ */

esp_err_t wifi_mgr_connect(const char *ssid, const char *password)
{
    if (!ssid || ssid[0] == '\0' || strlen(ssid) > 32) {
        return ESP_ERR_INVALID_ARG;
    }

    /* password == NULL: reuse the saved password when SSID matches the saved one,
     * otherwise treat it as an open network. */
    char saved_pass[65] = {0};
    bool reuse_saved = false;
    if (password == NULL) {
        taskENTER_CRITICAL(&s_status_mux);
        if (s_sta.has_creds && strcmp(s_ssid, ssid) == 0) {
            strlcpy(saved_pass, s_pass, sizeof(saved_pass));
            reuse_saved = true;
        }
        taskEXIT_CRITICAL(&s_status_mux);
        password = reuse_saved ? saved_pass : "";
    }

    size_t plen = strlen(password);
    if (plen > 64 || (plen > 0 && plen < 8)) {
        return ESP_ERR_INVALID_ARG;
    }

    /* persist */
    nvs_handle_t h;
    esp_err_t err = nvs_open(NVS_NS, NVS_READWRITE, &h);
    if (err != ESP_OK) {
        return err;
    }
    nvs_set_str(h, NVS_KEY_SSID, ssid);
    nvs_set_str(h, NVS_KEY_PASS, password);
    err = nvs_commit(h);
    nvs_close(h);
    if (err != ESP_OK) {
        return err;
    }

    taskENTER_CRITICAL(&s_status_mux);
    strlcpy(s_ssid, ssid, sizeof(s_ssid));
    strlcpy(s_pass, password, sizeof(s_pass));
    s_sta.has_creds = true;
    strlcpy(s_sta.ssid, ssid, sizeof(s_sta.ssid));
    s_sta.connected = false;
    s_sta.connecting = false;
    s_sta.ip[0] = '\0';
    s_sta.rssi = 0;
    s_sta.disconnect_reason = 0;
    taskEXIT_CRITICAL(&s_status_mux);

    wifi_config_t wc = {0};
    memcpy(wc.sta.ssid, ssid, strlen(ssid));
    memcpy(wc.sta.password, password, plen);
    wc.sta.scan_method = WIFI_ALL_CHANNEL_SCAN;
    wc.sta.sort_method = WIFI_CONNECT_AP_BY_SIGNAL;
    wc.sta.threshold.authmode = WIFI_AUTH_OPEN;
    wc.sta.pmf_cfg.capable = true;
    wc.sta.pmf_cfg.required = false;

    err = esp_wifi_set_config(WIFI_IF_STA, &wc);
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "esp_wifi_set_config(STA): %s", esp_err_to_name(err));
        return err;
    }

    esp_wifi_disconnect();        /* ignore result; may not be connected */
    wifi_req_connect(150);
    ESP_LOGI(TAG, "Connecting to \"%s\"...", ssid);
    return ESP_OK;
}

void wifi_mgr_forget(void)
{
    nvs_handle_t h;
    if (nvs_open(NVS_NS, NVS_READWRITE, &h) == ESP_OK) {
        nvs_erase_key(h, NVS_KEY_SSID);
        nvs_erase_key(h, NVS_KEY_PASS);
        nvs_commit(h);
        nvs_close(h);
    }

    taskENTER_CRITICAL(&s_status_mux);
    s_ssid[0] = '\0';
    s_pass[0] = '\0';
    s_sta.has_creds = false;
    s_sta.connected = false;
    s_sta.connecting = false;
    s_sta.ssid[0] = '\0';
    s_sta.ip[0] = '\0';
    s_sta.rssi = 0;
    s_sta.disconnect_reason = 0;
    taskEXIT_CRITICAL(&s_status_mux);

    s_retry_delay_ms = -1;
    esp_wifi_disconnect();
    ESP_LOGI(TAG, "Wi-Fi credentials forgotten");
}
