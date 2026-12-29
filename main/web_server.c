#include "web_server.h"

#include <stdio.h>
#include <string.h>

#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "esp_log.h"
#include "esp_http_server.h"
#include "esp_system.h"
#include "esp_timer.h"
#include "cJSON.h"

#include "board_info.h"
#include "led_rgb.h"
#include "wifi_mgr.h"

static const char *TAG = "web";

/* Embedded web UI (see main/CMakeLists.txt EMBED_TXTFILES "www/index.html") */
extern const uint8_t index_html_start[] asm("_binary_index_html_start");
extern const uint8_t index_html_end[]   asm("_binary_index_html_end");

/* ------------------------------------------------------------------ */
/* helpers                                                            */
/* ------------------------------------------------------------------ */

static esp_err_t send_json(httpd_req_t *req, cJSON *root, const char *status)
{
    char *s = root ? cJSON_PrintUnformatted(root) : NULL;
    if (root) {
        cJSON_Delete(root);
    }
    if (!s) {
        return httpd_resp_send_500(req);
    }
    httpd_resp_set_status(req, status);
    httpd_resp_set_type(req, "application/json; charset=utf-8");
    httpd_resp_set_hdr(req, "Cache-Control", "no-store");
    esp_err_t err = httpd_resp_sendstr(req, s);
    cJSON_free(s);
    return err;
}

static esp_err_t send_error(httpd_req_t *req, const char *status, const char *msg)
{
    cJSON *o = cJSON_CreateObject();
    if (o) {
        cJSON_AddBoolToObject(o, "ok", false);
        cJSON_AddStringToObject(o, "error", msg);
    }
    return send_json(req, o, status);
}

static cJSON *parse_json_body(httpd_req_t *req)
{
    char buf[768];
    int len = req->content_len;
    if (len <= 0 || len >= (int)sizeof(buf)) {
        return NULL;
    }
    int got = 0;
    while (got < len) {
        int r = httpd_req_recv(req, buf + got, len - got);
        if (r == HTTPD_SOCK_ERR_TIMEOUT) {
            continue;
        }
        if (r <= 0) {
            return NULL;
        }
        got += r;
    }
    buf[len] = '\0';
    return cJSON_Parse(buf);
}

static int clampi(int v, int lo, int hi)
{
    if (v < lo) return lo;
    if (v > hi) return hi;
    return v;
}

/* ------------------------------------------------------------------ */
/* handlers                                                           */
/* ------------------------------------------------------------------ */

static esp_err_t root_get(httpd_req_t *req)
{
    size_t len = (size_t)(index_html_end - index_html_start);
    httpd_resp_set_type(req, "text/html; charset=utf-8");
    httpd_resp_set_hdr(req, "Cache-Control", "no-store");
    return httpd_resp_send(req, (const char *)index_html_start, len);
}

static esp_err_t info_get(httpd_req_t *req)
{
    cJSON *root = cJSON_CreateObject();
    if (!root) {
        return send_error(req, "500 Internal Server Error", "out of memory");
    }
    cJSON_AddNumberToObject(root, "uptime_ms", (double)(esp_timer_get_time() / 1000));
    cJSON_AddItemToObject(root, "board", board_info_to_json());
    cJSON_AddItemToObject(root, "wifi", wifi_mgr_status_json());
    cJSON_AddItemToObject(root, "led", led_rgb_state_json());
    cJSON_AddItemToObject(root, "scan", wifi_mgr_scan_meta_json());
    return send_json(req, root, "200 OK");
}

static esp_err_t scan_post(httpd_req_t *req)
{
    esp_err_t err = wifi_mgr_scan_start();
    cJSON *o = cJSON_CreateObject();
    if (!o) {
        return send_error(req, "500 Internal Server Error", "out of memory");
    }
    if (err == ESP_ERR_INVALID_STATE) {
        cJSON_AddBoolToObject(o, "ok", true);
        cJSON_AddBoolToObject(o, "already_running", true);
    } else if (err == ESP_OK) {
        cJSON_AddBoolToObject(o, "ok", true);
        cJSON_AddBoolToObject(o, "started", true);
    } else {
        cJSON_AddBoolToObject(o, "ok", false);
        cJSON_AddStringToObject(o, "error", "无法启动扫描");
    }
    return send_json(req, o, err == ESP_OK || err == ESP_ERR_INVALID_STATE ? "200 OK"
                                                                          : "500 Internal Server Error");
}

static esp_err_t scan_results_get(httpd_req_t *req)
{
    cJSON *o = wifi_mgr_scan_results_json();
    if (!o) {
        return send_error(req, "500 Internal Server Error", "out of memory");
    }
    return send_json(req, o, "200 OK");
}

static esp_err_t wifi_post(httpd_req_t *req)
{
    cJSON *body = parse_json_body(req);
    if (!body || !cJSON_IsObject(body)) {
        if (body) cJSON_Delete(body);
        return send_error(req, "400 Bad Request", "无效的请求内容");
    }

    cJSON *js = cJSON_GetObjectItem(body, "ssid");
    cJSON *jp = cJSON_GetObjectItem(body, "password");
    const char *ssid = (js && cJSON_IsString(js)) ? js->valuestring : NULL;
    /* password omitted (NULL) => reuse saved password if SSID matches, else open network */
    const char *pass = (jp && cJSON_IsString(jp)) ? jp->valuestring : NULL;

    if (!ssid || ssid[0] == '\0' || strlen(ssid) > 32) {
        cJSON_Delete(body);
        return send_error(req, "400 Bad Request", "Wi-Fi 名称需为 1–32 个字符");
    }
    if (pass != NULL) {
        size_t plen = strlen(pass);
        if (plen > 0 && (plen < 8 || plen > 63)) {
            cJSON_Delete(body);
            return send_error(req, "400 Bad Request", "密码需为 8–63 个字符（开放网络请留空）");
        }
    }

    esp_err_t err = wifi_mgr_connect(ssid, pass);
    cJSON_Delete(body);
    if (err != ESP_OK) {
        char msg[80];
        snprintf(msg, sizeof(msg), "保存或应用 Wi-Fi 配置失败 (%s)", esp_err_to_name(err));
        return send_error(req, "500 Internal Server Error", msg);
    }

    cJSON *o = cJSON_CreateObject();
    if (!o) {
        return send_error(req, "500 Internal Server Error", "out of memory");
    }
    cJSON_AddBoolToObject(o, "ok", true);
    return send_json(req, o, "200 OK");
}

static esp_err_t wifi_forget_post(httpd_req_t *req)
{
    wifi_mgr_forget();
    cJSON *o = cJSON_CreateObject();
    if (!o) {
        return send_error(req, "500 Internal Server Error", "out of memory");
    }
    cJSON_AddBoolToObject(o, "ok", true);
    return send_json(req, o, "200 OK");
}

static esp_err_t led_post(httpd_req_t *req)
{
    cJSON *body = parse_json_body(req);
    if (!body || !cJSON_IsObject(body)) {
        if (body) cJSON_Delete(body);
        return send_error(req, "400 Bad Request", "无效的请求内容");
    }

    int pin = -1, r = -1, g = -1, b = -1, brightness = -1;
    const char *mode = NULL;

    cJSON *j = cJSON_GetObjectItem(body, "pin");
    if (j && cJSON_IsNumber(j)) {
        pin = j->valueint;
        if (!led_rgb_valid_pin(pin)) {
            cJSON_Delete(body);
            return send_error(req, "400 Bad Request", "该 GPIO 不可用，请选择其他引脚");
        }
    }
    j = cJSON_GetObjectItem(body, "mode");
    if (j && cJSON_IsString(j)) {
        mode = j->valuestring;
    }
    j = cJSON_GetObjectItem(body, "r");
    if (j && cJSON_IsNumber(j)) r = clampi(j->valueint, 0, 255);
    j = cJSON_GetObjectItem(body, "g");
    if (j && cJSON_IsNumber(j)) g = clampi(j->valueint, 0, 255);
    j = cJSON_GetObjectItem(body, "b");
    if (j && cJSON_IsNumber(j)) b = clampi(j->valueint, 0, 255);
    j = cJSON_GetObjectItem(body, "brightness");
    if (j && cJSON_IsNumber(j)) brightness = clampi(j->valueint, 0, 100);

    if (pin >= 0) {
        led_rgb_request_pin(pin);
    }
    if (mode) {
        if (strcmp(mode, "off") == 0) {
            led_rgb_set_mode(LED_MODE_OFF);
        } else if (strcmp(mode, "solid") == 0) {
            led_rgb_set_mode(LED_MODE_SOLID);
        } else if (strcmp(mode, "breath") == 0) {
            led_rgb_set_mode(LED_MODE_BREATH);
        } else if (strcmp(mode, "rainbow") == 0) {
            led_rgb_set_mode(LED_MODE_RAINBOW);
        } else {
            cJSON_Delete(body);
            return send_error(req, "400 Bad Request", "无效的灯光模式");
        }
    }
    if (r >= 0 || g >= 0 || b >= 0) {
        led_state_t st;
        led_rgb_get_state(&st);
        led_rgb_set_color(r >= 0 ? (uint8_t)r : st.r,
                          g >= 0 ? (uint8_t)g : st.g,
                          b >= 0 ? (uint8_t)b : st.b);
    }
    if (brightness >= 0) {
        led_rgb_set_brightness((uint8_t)brightness);
    }
    cJSON_Delete(body);

    cJSON *o = cJSON_CreateObject();
    if (!o) {
        return send_error(req, "500 Internal Server Error", "out of memory");
    }
    cJSON_AddBoolToObject(o, "ok", true);
    cJSON_AddItemToObject(o, "led", led_rgb_state_json());
    return send_json(req, o, "200 OK");
}

static esp_err_t selftest_get(httpd_req_t *req)
{
    cJSON *o = board_selftest_to_json();
    if (!o) {
        return send_error(req, "500 Internal Server Error", "out of memory");
    }
    return send_json(req, o, "200 OK");
}

static esp_err_t reboot_post(httpd_req_t *req)
{
    cJSON *o = cJSON_CreateObject();
    if (o) {
        cJSON_AddBoolToObject(o, "ok", true);
    }
    esp_err_t err = send_json(req, o, "200 OK");
    vTaskDelay(pdMS_TO_TICKS(400));
    esp_restart();
    return err;
}

/* ------------------------------------------------------------------ */
/* server                                                             */
/* ------------------------------------------------------------------ */

esp_err_t web_server_start(void)
{
    httpd_config_t config = HTTPD_DEFAULT_CONFIG();
    config.stack_size = 8192;
    config.max_uri_handlers = 16;
    config.lru_purge_enable = true;

    httpd_handle_t server = NULL;
    esp_err_t err = httpd_start(&server, &config);
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "httpd_start failed: %s", esp_err_to_name(err));
        return err;
    }

    static const httpd_uri_t uris[] = {
        { .uri = "/",                 .method = HTTP_GET,  .handler = root_get },
        { .uri = "/api/info",         .method = HTTP_GET,  .handler = info_get },
        { .uri = "/api/scan",         .method = HTTP_POST, .handler = scan_post },
        { .uri = "/api/scan/results", .method = HTTP_GET,  .handler = scan_results_get },
        { .uri = "/api/wifi",         .method = HTTP_POST, .handler = wifi_post },
        { .uri = "/api/wifi/forget",  .method = HTTP_POST, .handler = wifi_forget_post },
        { .uri = "/api/led",          .method = HTTP_POST, .handler = led_post },
        { .uri = "/api/selftest",     .method = HTTP_GET,  .handler = selftest_get },
        { .uri = "/api/reboot",       .method = HTTP_POST, .handler = reboot_post },
    };

    for (size_t i = 0; i < sizeof(uris) / sizeof(uris[0]); i++) {
        err = httpd_register_uri_handler(server, &uris[i]);
        if (err != ESP_OK) {
            ESP_LOGE(TAG, "register %s failed: %s", uris[i].uri, esp_err_to_name(err));
            return err;
        }
    }

    ESP_LOGI(TAG, "HTTP server started on port %d (%u handlers)", config.server_port,
             (unsigned)(sizeof(uris) / sizeof(uris[0])));
    return ESP_OK;
}
