#include "web_server.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>

#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "esp_log.h"
#include "esp_http_server.h"
#include "esp_https_server.h"
#include "esp_system.h"
#include "esp_timer.h"
#include "esp_random.h"
#include "lwip/sockets.h"

#include "board_config.h"
#include "config_store.h"
#include "auth.h"
#include "jobs.h"
#include "system_manager.h"
#include "net_tools.h"
#include "scheduler.h"
#include "tunnel_client.h"
#include "ota_manager.h"
#include "yb_protocol.h"
#include "wifi_mgr.h"
#include "led_rgb.h"
#include "device_identity.h"
#include "board_info.h"

static const char *TAG = "web";

extern const uint8_t setup_html_start[] asm("_binary_setup_html_start");
extern const uint8_t setup_html_end[] asm("_binary_setup_html_end");
extern const uint8_t login_html_start[] asm("_binary_login_html_start");
extern const uint8_t login_html_end[] asm("_binary_login_html_end");
extern const uint8_t admin_html_start[] asm("_binary_admin_html_start");
extern const uint8_t admin_html_end[] asm("_binary_admin_html_end");
extern const uint8_t app_css_start[] asm("_binary_app_css_start");
extern const uint8_t app_css_end[] asm("_binary_app_css_end");
extern const uint8_t api_js_start[] asm("_binary_api_js_start");
extern const uint8_t api_js_end[] asm("_binary_api_js_end");
extern const uint8_t ui_js_start[] asm("_binary_ui_js_start");
extern const uint8_t ui_js_end[] asm("_binary_ui_js_end");
extern const uint8_t setup_js_start[] asm("_binary_setup_js_start");
extern const uint8_t setup_js_end[] asm("_binary_setup_js_end");
extern const uint8_t login_js_start[] asm("_binary_login_js_start");
extern const uint8_t login_js_end[] asm("_binary_login_js_end");
extern const uint8_t admin_js_start[] asm("_binary_admin_js_start");
extern const uint8_t admin_js_end[] asm("_binary_admin_js_end");
extern const uint8_t views_js_start[] asm("_binary_views_js_start");
extern const uint8_t views_js_end[] asm("_binary_views_js_end");

static httpd_handle_t s_server;
static httpd_handle_t s_local_server;
static volatile uint32_t s_req_seq;

/* main.c hooks */
void app_schedule_factory_reset(void);
void app_set_ota_paused(bool paused);

typedef struct {
    httpd_req_t *req;
    char request_id[16];
    char peer_ip[16];
    char local_ip[16];
    bool is_get;
    bool authenticated;
    char session_id[65];
} req_ctx_t;

/* ------------------------------------------------------------------------- */
/* Small HTTP / JSON helpers                                                 */
/* ------------------------------------------------------------------------- */

static const char *status_text(int code)
{
    switch (code) {
    case 200: return "200 OK";
    case 201: return "201 Created";
    case 202: return "202 Accepted";
    case 400: return "400 Bad Request";
    case 401: return "401 Unauthorized";
    case 403: return "403 Forbidden";
    case 404: return "404 Not Found";
    case 405: return "405 Method Not Allowed";
    case 408: return "408 Request Timeout";
    case 409: return "409 Conflict";
    case 412: return "412 Precondition Failed";
    case 413: return "413 Payload Too Large";
    case 415: return "415 Unsupported Media Type";
    case 422: return "422 Unprocessable Entity";
    case 428: return "428 Precondition Required";
    case 429: return "429 Too Many Requests";
    case 500: return "500 Internal Server Error";
    case 503: return "503 Service Unavailable";
    default:  return "400 Bad Request";
    }
}

static int64_t now_ms(void) { return esp_timer_get_time() / 1000; }

static void set_no_store(httpd_req_t *req)
{
    httpd_resp_set_hdr(req, "Cache-Control", "no-store");
    httpd_resp_set_hdr(req, "X-Content-Type-Options", "nosniff");
}

static uint32_t fnv1a64_str(const char *s)
{
    uint64_t h = 1469598103934665603ull;
    for (; *s; s++) {
        h ^= (unsigned char)*s;
        h *= 1099511628211ull;
    }
    return (uint32_t)(h ^ (h >> 32));
}

static esp_err_t send_json_root(req_ctx_t *ctx, int status, cJSON *root, bool allow_etag)
{
    if (!root) {
        httpd_resp_send_500(ctx->req);
        return ESP_FAIL;
    }
    char *s = cJSON_PrintUnformatted(root);
    cJSON_Delete(root);
    if (!s) {
        httpd_resp_send_500(ctx->req);
        return ESP_FAIL;
    }
    httpd_req_t *req = ctx->req;
    httpd_resp_set_status(req, status_text(status));
    httpd_resp_set_type(req, "application/json; charset=utf-8");
    set_no_store(req);
    if (allow_etag) {
        char etag[24];
        snprintf(etag, sizeof(etag), "\"%u\"", (unsigned)config_store_revision());
        httpd_resp_set_hdr(req, "ETag", etag);
    }
    esp_err_t err = httpd_resp_send(req, s, HTTPD_RESP_USE_STRLEN);
    cJSON_free(s);
    return err;
}

static esp_err_t send_ok(req_ctx_t *ctx, int status, cJSON *data)
{
    cJSON *root = cJSON_CreateObject();
    if (!root) {
        if (data) cJSON_Delete(data);
        httpd_resp_send_500(ctx->req);
        return ESP_FAIL;
    }
    cJSON_AddStringToObject(root, "requestId", ctx->request_id);
    cJSON_AddNumberToObject(root, "revision", config_store_revision());
    if (data) cJSON_AddItemToObject(root, "data", data);
    else cJSON_AddNullToObject(root, "data");
    return send_json_root(ctx, status, root, ctx->is_get);
}

static esp_err_t send_error(req_ctx_t *ctx, int status, const char *code,
                            const char *field, const char *message, bool retryable,
                            int retry_after_sec)
{
    cJSON *root = cJSON_CreateObject();
    if (!root) {
        httpd_resp_send_500(ctx->req);
        return ESP_FAIL;
    }
    cJSON_AddStringToObject(root, "requestId", ctx->request_id);
    cJSON_AddNumberToObject(root, "revision", config_store_revision());
    cJSON *err = cJSON_CreateObject();
    cJSON_AddStringToObject(err, "code", code ? code : "ERROR");
    if (field && field[0]) cJSON_AddStringToObject(err, "field", field);
    cJSON_AddStringToObject(err, "message", message ? message : "");
    cJSON_AddBoolToObject(err, "retryable", retryable);
    cJSON_AddItemToObject(root, "error", err);
    httpd_req_t *req = ctx->req;
    if (retry_after_sec > 0) {
        char ra[16];
        snprintf(ra, sizeof(ra), "%d", retry_after_sec);
        httpd_resp_set_hdr(req, "Retry-After", ra);
    }
    return send_json_root(ctx, status, root, false);
}

static esp_err_t send_commit_error(req_ctx_t *ctx, esp_err_t err, const char *code,
                                   const char *field, const char *msg)
{
    if (err == ESP_ERR_INVALID_VERSION) {
        return send_error(ctx, 412, code[0] ? code : "VERSION_CONFLICT", field,
                          msg[0] ? msg : "配置已被其他操作修改，请重新加载", false, 0);
    }
    if (err == ESP_ERR_INVALID_ARG) {
        return send_error(ctx, 422, code[0] ? code : "VALIDATION_FAILED", field, msg, false, 0);
    }
    if (err == ESP_ERR_INVALID_SIZE) {
        return send_error(ctx, 413, code[0] ? code : "CONFIG_TOO_LARGE", field, msg, false, 0);
    }
    return send_error(ctx, 500, code[0] ? code : "STORAGE_ERROR", field,
                      msg[0] ? msg : "配置写入失败", true, 0);
}

static bool json_only_fields(cJSON *o, const char *const *names, size_t n, char *bad, size_t bad_sz)
{
    if (!o || !cJSON_IsObject(o)) return false;
    for (const cJSON *c = o->child; c; c = c->next) {
        bool ok = false;
        for (size_t i = 0; i < n; i++) {
            if (strcmp(c->string, names[i]) == 0) { ok = true; break; }
        }
        if (!ok) {
            if (bad && bad_sz) strlcpy(bad, c->string ? c->string : "?", bad_sz);
            return false;
        }
    }
    return true;
}

static bool utf8_len_ok(const char *s, size_t min_len, size_t max_len)
{
    if (!s) return false;
    size_t len = strlen(s);
    if (len < min_len || len > max_len) return false;
    const uint8_t *p = (const uint8_t *)s;
    size_t i = 0;
    while (i < len) {
        uint8_t c = p[i++];
        if (c < 0x20 || c == 0x7F) return false;
        if (c < 0x80) continue;
        int extra;
        uint32_t cp;
        if ((c & 0xE0) == 0xC0) { if (c < 0xC2) return false; extra = 1; cp = c & 0x1F; }
        else if ((c & 0xF0) == 0xE0) { extra = 2; cp = c & 0x0F; }
        else if ((c & 0xF8) == 0xF0) { if (c > 0xF4) return false; extra = 3; cp = c & 0x07; }
        else return false;
        if (i + (size_t)extra > len) return false;
        for (int k = 0; k < extra; k++) {
            uint8_t cc = p[i++];
            if ((cc & 0xC0) != 0x80) return false;
            cp = (cp << 6) | (cc & 0x3F);
        }
        if ((extra == 2 && cp < 0x800) || (extra == 3 && cp < 0x10000) ||
            (cp >= 0xD800 && cp <= 0xDFFF) || cp > 0x10FFFF) return false;
    }
    return true;
}

static bool printable_ascii(const char *s)
{
    if (!s) return false;
    for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
        if (*p < 0x20 || *p > 0x7E) return false;
    }
    return true;
}

/* ------------------------------------------------------------------------- */
/* Request context / socket origin                                           */
/* ------------------------------------------------------------------------- */

static void init_ctx(req_ctx_t *ctx, httpd_req_t *req, bool is_get)
{
    memset(ctx, 0, sizeof(*ctx));
    ctx->req = req;
    ctx->is_get = is_get;
    snprintf(ctx->request_id, sizeof(ctx->request_id), "w%lu",
             (unsigned long)++s_req_seq);
    int fd = httpd_req_to_sockfd(req);
    struct sockaddr_in local, peer;
    socklen_t ll = sizeof(local), pl = sizeof(peer);
    if (fd >= 0 && getsockname(fd, (struct sockaddr *)&local, &ll) == 0) {
        snprintf(ctx->local_ip, sizeof(ctx->local_ip), "%u.%u.%u.%u",
                 (unsigned)((ntohl(local.sin_addr.s_addr) >> 24) & 0xFF),
                 (unsigned)((ntohl(local.sin_addr.s_addr) >> 16) & 0xFF),
                 (unsigned)((ntohl(local.sin_addr.s_addr) >> 8) & 0xFF),
                 (unsigned)(ntohl(local.sin_addr.s_addr) & 0xFF));
    }
    if (fd >= 0 && getpeername(fd, (struct sockaddr *)&peer, &pl) == 0) {
        snprintf(ctx->peer_ip, sizeof(ctx->peer_ip), "%u.%u.%u.%u",
                 (unsigned)((ntohl(peer.sin_addr.s_addr) >> 24) & 0xFF),
                 (unsigned)((ntohl(peer.sin_addr.s_addr) >> 16) & 0xFF),
                 (unsigned)((ntohl(peer.sin_addr.s_addr) >> 8) & 0xFF),
                 (unsigned)(ntohl(peer.sin_addr.s_addr) & 0xFF));
    }
}

static void get_cookie(httpd_req_t *req, const char *name, char *out, size_t out_sz)
{
    out[0] = '\0';
    size_t hlen = httpd_req_get_hdr_value_len(req, "Cookie");
    if (hlen == 0 || hlen > 1024) return;
    char *buf = malloc(hlen + 1);
    if (!buf) return;
    if (httpd_req_get_hdr_value_str(req, "Cookie", buf, hlen + 1) != ESP_OK) {
        free(buf);
        return;
    }
    size_t nlen = strlen(name);
    char *p = buf;
    while (p && *p) {
        while (*p == ' ' || *p == ';') p++;
        if (strncmp(p, name, nlen) == 0 && p[nlen] == '=') {
            p += nlen + 1;
            char *end = strchr(p, ';');
            size_t len = end ? (size_t)(end - p) : strlen(p);
            if (len >= out_sz) len = out_sz - 1;
            memcpy(out, p, len);
            out[len] = '\0';
            break;
        }
        char *nx = strchr(p, ';');
        p = nx ? nx + 1 : NULL;
    }
    free(buf);
}

static bool authority_eq(const char *a, const char *b)
{
    /* strip default https port :443 and compare case-insensitively */
    char aa[128], bb[128];
    strlcpy(aa, a ? a : "", sizeof(aa));
    strlcpy(bb, b ? b : "", sizeof(bb));
    size_t al = strlen(aa), bl = strlen(bb);
    if (al > 4 && strcmp(aa + al - 4, ":443") == 0) aa[al - 4] = '\0';
    if (bl > 4 && strcmp(bb + bl - 4, ":443") == 0) bb[bl - 4] = '\0';
    return strcasecmp(aa, bb) == 0;
}

static bool host_header_valid(req_ctx_t *ctx)
{
    char host[160] = {0};
    if (httpd_req_get_hdr_value_str(ctx->req, "Host", host, sizeof(host)) != ESP_OK || !host[0]) {
        return false;
    }
    /* Accept the device hostname, the socket's local address (when
     * available), the current STA IPv4 address, and the fixed SoftAP
     * addresses. TLS sockets do not always expose a usable local sockaddr,
     * so comparing only ctx->local_ip rejected access via the station IP. */
    if (authority_eq(host, device_identity_hostname())) return true;
    if (ctx->local_ip[0] && authority_eq(host, ctx->local_ip)) return true;
    char sta_ip[16] = {0};
    if (wifi_mgr_get_sta_info(sta_ip, sizeof(sta_ip), NULL, 0) &&
        sta_ip[0] && authority_eq(host, sta_ip)) {
        return true;
    }
    static const char *const ap_ips[] = { "192.168.4.1", "192.168.50.1", "172.20.4.1" };
    for (size_t i = 0; i < sizeof(ap_ips) / sizeof(ap_ips[0]); i++) {
        if (authority_eq(host, ap_ips[i])) return true;
    }
    /* Allow hosts that this device itself has published through the tunnel,
     * so the management UI can be reached via its public HTTPS rule. */
    char bare[160];
    strlcpy(bare, host, sizeof(bare));
    size_t blen = strlen(bare);
    if (blen > 4 && strcmp(bare + blen - 4, ":443") == 0) bare[blen - 4] = '\0';
    if (tunnel_client_is_published_host(bare)) return true;
    return false;
}

static bool check_write_origin(req_ctx_t *ctx)
{
    if (!host_header_valid(ctx)) {
        send_error(ctx, 403, "INVALID_HOST", NULL, "Host 校验失败", false, 0);
        return false;
    }
    char origin[200] = {0};
    if (httpd_req_get_hdr_value_str(ctx->req, "Origin", origin, sizeof(origin)) != ESP_OK ||
        !origin[0]) {
        send_error(ctx, 403, "ORIGIN_REQUIRED", NULL, "缺少同源 Origin", false, 0);
        return false;
    }
    char host[160] = {0};
    httpd_req_get_hdr_value_str(ctx->req, "Host", host, sizeof(host));
    if (strncasecmp(origin, "https://", 8) != 0 || !authority_eq(origin + 8, host)) {
        send_error(ctx, 403, "CROSS_ORIGIN", NULL, "跨域请求被拒绝", false, 0);
        return false;
    }
    return true;
}

static bool require_json_content_type(req_ctx_t *ctx)
{
    char ct[80] = {0};
    if (httpd_req_get_hdr_value_str(ctx->req, "Content-Type", ct, sizeof(ct)) != ESP_OK ||
        strncasecmp(ct, "application/json", 16) != 0) {
        send_error(ctx, 415, "UNSUPPORTED_MEDIA_TYPE", "Content-Type",
                   "请求体必须为 application/json", false, 0);
        return false;
    }
    return true;
}

/* Reads and strictly parses a JSON object body. max_len includes bytes. */
static bool read_json_body(req_ctx_t *ctx, size_t max_len, cJSON **out_json)
{
    *out_json = NULL;
    httpd_req_t *req = ctx->req;
    int total = req->content_len;
    if (total < 0 || (size_t)total > max_len) {
        send_error(ctx, (size_t)total > max_len ? 413 : 400,
                   (size_t)total > max_len ? "PAYLOAD_TOO_LARGE" : "BAD_REQUEST", NULL,
                   "请求体过大", false, 0);
        return false;
    }
    if (!require_json_content_type(ctx)) return false;
    if (total == 0) {
        *out_json = cJSON_CreateObject();
        return *out_json != NULL;
    }
    char *buf = malloc((size_t)total + 1);
    if (!buf) {
        send_error(ctx, 503, "LOW_RESOURCE", NULL, "内存不足", true, 1);
        return false;
    }
    int got = 0, timeouts = 0;
    while (got < total) {
        int r = httpd_req_recv(req, buf + got, (size_t)(total - got));
        if (r == HTTPD_SOCK_ERR_TIMEOUT) {
            if (++timeouts > 10) {
                free(buf);
                send_error(ctx, 408, "REQUEST_TIMEOUT", NULL, "读取请求超时", true, 0);
                return false;
            }
            continue;
        }
        if (r <= 0) {
            free(buf);
            send_error(ctx, 400, "BAD_REQUEST", NULL, "读取请求体失败", false, 0);
            return false;
        }
        got += r;
    }
    buf[total] = '\0';
    if (!yb_json_validate_object_limit(buf, (size_t)total, max_len)) {
        free(buf);
        send_error(ctx, 400, "INVALID_JSON", NULL, "JSON 无效或包含重复键", false, 0);
        return false;
    }
    cJSON *j = cJSON_ParseWithLength(buf, (size_t)total);
    free(buf);
    if (!j || !cJSON_IsObject(j)) {
        if (j) cJSON_Delete(j);
        send_error(ctx, 400, "INVALID_JSON", NULL, "JSON 必须为对象", false, 0);
        return false;
    }
    *out_json = j;
    return true;
}

/* ------------------------------------------------------------------------- */
/* Auth / session helpers                                                    */
/* ------------------------------------------------------------------------- */

static bool ctx_authenticate(req_ctx_t *ctx, bool touch)
{
    char sid[65] = {0};
    get_cookie(ctx->req, "yb_session", sid, sizeof(sid));
    if (sid[0] && auth_validate_session(sid, touch)) {
        ctx->authenticated = true;
        strlcpy(ctx->session_id, sid, sizeof(ctx->session_id));
        return true;
    }
    ctx->authenticated = false;
    ctx->session_id[0] = '\0';
    return false;
}

static bool require_auth(req_ctx_t *ctx, bool csrf)
{
    if (!ctx_authenticate(ctx, true)) {
        send_error(ctx, 401, "UNAUTHORIZED", NULL, "请先登录", false, 0);
        return false;
    }
    if (csrf) {
        char token[128] = {0};
        if (httpd_req_get_hdr_value_str(ctx->req, "X-CSRF-Token", token, sizeof(token)) != ESP_OK) {
            send_error(ctx, 403, "CSRF_MISSING", NULL, "缺少 CSRF 令牌", false, 0);
            return false;
        }
        char expected[65] = {0};
        if (!auth_session_csrf(ctx->session_id, expected) || strcmp(expected, token) != 0) {
            send_error(ctx, 403, "CSRF_INVALID", NULL, "CSRF 令牌无效", false, 0);
            return false;
        }
    }
    return true;
}

static bool require_if_match(req_ctx_t *ctx, uint32_t *out_rev)
{
    char val[48] = {0};
    if (httpd_req_get_hdr_value_str(ctx->req, "If-Match", val, sizeof(val)) != ESP_OK ||
        !val[0]) {
        send_error(ctx, 428, "IF_MATCH_REQUIRED", NULL, "缺少 If-Match", false, 0);
        return false;
    }
    char *p = val;
    while (*p == ' ' || *p == 'W' || *p == '/') p++;
    if (*p == '"') p++;
    char *end = NULL;
    unsigned long v = strtoul(p, &end, 10);
    if (end == p || (*end != '\0' && *end != '"')) {
        send_error(ctx, 428, "IF_MATCH_INVALID", NULL, "If-Match 无效", false, 0);
        return false;
    }
    if ((uint32_t)v != config_store_revision()) {
        send_error(ctx, 412, "VERSION_CONFLICT", NULL, "配置版本已变化，请重新加载", false, 0);
        return false;
    }
    if (out_rev) *out_rev = (uint32_t)v;
    return true;
}

static bool require_confirm(req_ctx_t *ctx, const char *action, uint32_t rev)
{
    char token[80] = {0};
    if (httpd_req_get_hdr_value_str(ctx->req, "X-Confirm-Token", token, sizeof(token)) != ESP_OK ||
        !auth_confirm_consume(ctx->session_id, action, rev, token)) {
        send_error(ctx, 403, "CONFIRM_REQUIRED", NULL, "需要管理员密码二次确认", false, 0);
        return false;
    }
    return true;
}

/* ------------------------------------------------------------------------- */
/* Query helpers / pagination                                                */
/* ------------------------------------------------------------------------- */

static bool query_get(httpd_req_t *req, const char *key, char *out, size_t out_sz)
{
    size_t qlen = httpd_req_get_url_query_len(req);
    if (qlen == 0 || qlen > 500) return false;
    char *q = malloc(qlen + 1);
    if (!q) return false;
    bool ok = false;
    if (httpd_req_get_url_query_str(req, q, qlen + 1) == ESP_OK) {
        if (httpd_query_key_value(q, key, out, out_sz) == ESP_OK) ok = true;
    }
    free(q);
    return ok;
}

static bool query_int(httpd_req_t *req, const char *key, int def_val, int min_v, int max_v,
                      req_ctx_t *ctx, int *out)
{
    char buf[32] = {0};
    if (!query_get(req, key, buf, sizeof(buf))) {
        *out = def_val;
        return true;
    }
    char *end = NULL;
    long v = strtol(buf, &end, 10);
    if (!end || *end != '\0' || v < min_v || v > max_v) {
        char msg[80];
        snprintf(msg, sizeof(msg), "参数 %s 无效（范围 %d～%d）", key, min_v, max_v);
        send_error(ctx, 422, "INVALID_QUERY", key, msg, false, 0);
        return false;
    }
    *out = (int)v;
    return true;
}

/* Slices arr[offset..offset+limit) into data {items,nextCursor}. Consumes arr. */
static esp_err_t send_paged_array(req_ctx_t *ctx, cJSON *arr)
{
    if (!arr) arr = cJSON_CreateArray();
    int total = cJSON_GetArraySize(arr);
    int limit = 20, offset = 0;
    if (!query_int(ctx->req, "limit", 20, 1, 40, ctx, &limit)) {
        cJSON_Delete(arr);
        return ESP_OK;
    }
    char cur[24] = {0};
    if (query_get(ctx->req, "cursor", cur, sizeof(cur))) {
        char *end = NULL;
        long v = strtol(cur, &end, 10);
        if (!end || *end != '\0' || v < 0) {
            cJSON_Delete(arr);
            return send_error(ctx, 422, "INVALID_QUERY", "cursor", "cursor 无效", false, 0);
        }
        offset = (int)v;
    }
    cJSON *items = cJSON_CreateArray();
    for (int i = offset; i < total && i < offset + limit; i++) {
        cJSON *it = cJSON_GetArrayItem(arr, i);
        if (it) cJSON_AddItemToArray(items, cJSON_Duplicate(it, true));
    }
    int next = offset + cJSON_GetArraySize(items);
    cJSON *data = cJSON_CreateObject();
    cJSON_AddItemToObject(data, "items", items);
    if (next < total) {
        char nb[24];
        snprintf(nb, sizeof(nb), "%d", next);
        cJSON_AddStringToObject(data, "nextCursor", nb);
    } else {
        cJSON_AddNullToObject(data, "nextCursor");
    }
    cJSON_Delete(arr);
    return send_ok(ctx, 200, data);
}

/* ------------------------------------------------------------------------- */
/* Static pages / assets                                                     */
/* ------------------------------------------------------------------------- */

typedef struct {
    const char *uri;
    const uint8_t *start;
    const uint8_t *end;
    const char *type;
} asset_t;

static esp_err_t serve_asset(httpd_req_t *req, const asset_t *a)
{
    httpd_resp_set_type(req, a->type);
    httpd_resp_set_hdr(req, "Cache-Control", "no-store");
    /* EMBED_TXTFILES appends a NUL terminator, and _end points past it.
     * Strip that byte: trailing NULs break ES module parsing in browsers. */
    size_t len = (size_t)(a->end - a->start);
    if (len > 0 && a->start[len - 1] == '\0') len--;
    return httpd_resp_send(req, (const char *)a->start, len);
}

static esp_err_t root_get(httpd_req_t *req)
{
    req_ctx_t ctx;
    init_ctx(&ctx, req, true);
    if (wifi_mgr_ap_client_allowed(ctx.local_ip, ctx.peer_ip)) {
        httpd_resp_set_status(req, "303 See Other");
        httpd_resp_set_hdr(req, "Location", "/setup");
        return httpd_resp_send(req, NULL, 0);
    }
    if (ctx_authenticate(&ctx, true)) {
        char loc[96];
        cJSON *snap = config_store_get_snapshot();
        const char *home = "/overview";
        if (snap) {
            const cJSON *menu = cJSON_GetObjectItemCaseSensitive(snap, "menu");
            const cJSON *h = menu ? cJSON_GetObjectItemCaseSensitive(menu, "home") : NULL;
            if (h && cJSON_IsString(h)) home = h->valuestring;
        }
        snprintf(loc, sizeof(loc), "/admin#%s", home);
        if (snap) cJSON_Delete(snap);
        httpd_resp_set_status(req, "303 See Other");
        httpd_resp_set_hdr(req, "Location", loc);
        return httpd_resp_send(req, NULL, 0);
    }
    httpd_resp_set_status(req, "303 See Other");
    httpd_resp_set_hdr(req, "Location", "/login");
    return httpd_resp_send(req, NULL, 0);
}

static esp_err_t send_forbidden_html(httpd_req_t *req, const char *msg)
{
    char html[512];
    snprintf(html, sizeof(html),
             "<!doctype html><meta charset=utf-8><title>YeeBox</title>"
             "<body style=\"font-family:sans-serif;padding:24px\"><h2>403</h2><p>%s</p></body>",
             msg);
    httpd_resp_set_status(req, "403 Forbidden");
    httpd_resp_set_type(req, "text/html; charset=utf-8");
    set_no_store(req);
    return httpd_resp_sendstr(req, html);
}

static esp_err_t setup_page_get(httpd_req_t *req)
{
    req_ctx_t ctx;
    init_ctx(&ctx, req, true);
    if (!wifi_mgr_ap_client_allowed(ctx.local_ip, ctx.peer_ip)) {
        return send_forbidden_html(req, "请连接设备配网热点后访问配网页面");
    }
    set_no_store(req);
    return serve_asset(req, &(asset_t){ .start = setup_html_start, .end = setup_html_end,
                                        .type = "text/html; charset=utf-8" });
}

static esp_err_t login_page_get(httpd_req_t *req)
{
    set_no_store(req);
    return serve_asset(req, &(asset_t){ .start = login_html_start, .end = login_html_end,
                                        .type = "text/html; charset=utf-8" });
}

static esp_err_t admin_page_get(httpd_req_t *req)
{
    req_ctx_t ctx;
    init_ctx(&ctx, req, true);
    if (!ctx_authenticate(&ctx, true)) {
        httpd_resp_set_status(req, "303 See Other");
        httpd_resp_set_hdr(req, "Location", "/login");
        set_no_store(req);
        return httpd_resp_send(req, NULL, 0);
    }
    set_no_store(req);
    return serve_asset(req, &(asset_t){ .start = admin_html_start, .end = admin_html_end,
                                        .type = "text/html; charset=utf-8" });
}

static esp_err_t assets_get(httpd_req_t *req)
{
    static const asset_t assets[] = {
        { "/assets/app.css", app_css_start, app_css_end, "text/css; charset=utf-8" },
        { "/assets/api.js", api_js_start, api_js_end, "text/javascript; charset=utf-8" },
        { "/assets/ui.js", ui_js_start, ui_js_end, "text/javascript; charset=utf-8" },
        { "/assets/setup.js", setup_js_start, setup_js_end, "text/javascript; charset=utf-8" },
        { "/assets/login.js", login_js_start, login_js_end, "text/javascript; charset=utf-8" },
        { "/assets/admin.js", admin_js_start, admin_js_end, "text/javascript; charset=utf-8" },
        { "/assets/views.js", views_js_start, views_js_end, "text/javascript; charset=utf-8" },
    };
    char path[128];
    const char *q = strchr(req->uri, '?');
    size_t n = q ? (size_t)(q - req->uri) : strlen(req->uri);
    if (n >= sizeof(path)) return httpd_resp_send_404(req);
    memcpy(path, req->uri, n);
    path[n] = '\0';
    for (size_t i = 0; i < sizeof(assets) / sizeof(assets[0]); i++) {
        if (strcmp(path, assets[i].uri) == 0) {
            return serve_asset(req, &assets[i]);
        }
    }
    return httpd_resp_send_404(req);
}

/* ------------------------------------------------------------------------- */
/* Auth API                                                                  */
/* ------------------------------------------------------------------------- */

static esp_err_t auth_status_get(req_ctx_t *ctx)
{
    bool auth = ctx_authenticate(ctx, true);
    cJSON *data = cJSON_CreateObject();
    cJSON_AddBoolToObject(data, "authenticated", auth);
    if (auth) {
        char csrf[65] = {0};
        auth_session_csrf(ctx->session_id, csrf);
        cJSON_AddStringToObject(data, "username", YB_AUTH_USERNAME);
        cJSON_AddBoolToObject(data, "defaultPasswordInUse", auth_default_password_in_use());
        cJSON_AddStringToObject(data, "csrfToken", csrf);
        cJSON_AddBoolToObject(data, "accountRecoveryRequired", auth_account_corrupt());
    }
    return send_ok(ctx, 200, data);
}

static esp_err_t auth_login_post(req_ctx_t *ctx)
{
    if (!check_write_origin(ctx)) return ESP_OK;
    cJSON *body = NULL;
    if (!read_json_body(ctx, 8192, &body)) return ESP_OK;
    static const char *const fields[] = { "username", "password" };
    char bad[32] = {0};
    if (!json_only_fields(body, fields, 2, bad, sizeof(bad))) {
        cJSON_Delete(body);
        return send_error(ctx, 422, "UNKNOWN_FIELD", bad, "包含未知字段", false, 0);
    }
    const cJSON *ju = cJSON_GetObjectItemCaseSensitive(body, "username");
    const cJSON *jp = cJSON_GetObjectItemCaseSensitive(body, "password");
    if (!ju || !jp || !cJSON_IsString(ju) || !cJSON_IsString(jp)) {
        cJSON_Delete(body);
        return send_error(ctx, 422, "VALIDATION_FAILED", "username", "账户和密码均为必填字符串", false, 0);
    }
    auth_session_t sess;
    int retry = 0;
    auth_login_result_t r = auth_login(ju->valuestring, jp->valuestring, ctx->peer_ip, &sess, &retry);
    cJSON_Delete(body);
    if (r == AUTH_LOGIN_INVALID) {
        return send_error(ctx, 401, "INVALID_CREDENTIALS", NULL, "账户或密码错误", false, 0);
    }
    if (r == AUTH_LOGIN_RATE_LIMITED) {
        return send_error(ctx, 429, "RATE_LIMITED", NULL, "登录尝试过于频繁，请稍后再试", true,
                          retry > 0 ? retry : 60);
    }
    if (r == AUTH_LOGIN_UNAVAILABLE) {
        return send_error(ctx, 503, "ACCOUNT_RECOVERY_REQUIRED", NULL,
                          "账户记录异常，需要本地恢复", false, 0);
    }
    char cookie[220];
    snprintf(cookie, sizeof(cookie),
             "yb_session=%s; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=43200",
             sess.session_id);
    httpd_resp_set_hdr(ctx->req, "Set-Cookie", cookie);
    cJSON *data = cJSON_CreateObject();
    cJSON_AddBoolToObject(data, "authenticated", true);
    cJSON_AddStringToObject(data, "username", YB_AUTH_USERNAME);
    cJSON_AddBoolToObject(data, "defaultPasswordInUse", sess.default_password);
    cJSON_AddStringToObject(data, "csrfToken", sess.csrf_token);
    syslog_add(ESP_LOG_INFO, "auth", "login_ok", "OK", "", ctx->request_id, -1, NULL);
    return send_ok(ctx, 200, data);
}

static esp_err_t auth_logout_post(req_ctx_t *ctx)
{
    if (!require_auth(ctx, true)) return ESP_OK;
    if (!check_write_origin(ctx)) return ESP_OK;
    auth_logout(ctx->session_id);
    httpd_resp_set_hdr(ctx->req, "Set-Cookie",
                       "yb_session=; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=0");
    return send_ok(ctx, 200, cJSON_CreateObject());
}

static esp_err_t auth_password_put(req_ctx_t *ctx)
{
    if (!require_auth(ctx, true)) return ESP_OK;
    if (!check_write_origin(ctx)) return ESP_OK;
    cJSON *body = NULL;
    if (!read_json_body(ctx, 8192, &body)) return ESP_OK;
    static const char *const fields[] = { "currentPassword", "newPassword" };
    char bad[32] = {0};
    if (!json_only_fields(body, fields, 2, bad, sizeof(bad))) {
        cJSON_Delete(body);
        return send_error(ctx, 422, "UNKNOWN_FIELD", bad, "包含未知字段", false, 0);
    }
    const cJSON *jc = cJSON_GetObjectItemCaseSensitive(body, "currentPassword");
    const cJSON *jn = cJSON_GetObjectItemCaseSensitive(body, "newPassword");
    if (!jc || !jn || !cJSON_IsString(jc) || !cJSON_IsString(jn)) {
        cJSON_Delete(body);
        return send_error(ctx, 422, "VALIDATION_FAILED", "currentPassword", "密码字段无效", false, 0);
    }
    char ec[40] = {0}, em[120] = {0};
    bool ok = auth_change_password(ctx->session_id, jc->valuestring, jn->valuestring,
                                   ec, sizeof(ec), em, sizeof(em));
    cJSON_Delete(body);
    if (!ok) {
        if (strcmp(ec, "INVALID_CURRENT_PASSWORD") == 0) {
            return send_error(ctx, 422, ec, "currentPassword", em, false, 0);
        }
        if (strcmp(ec, "UNAUTHORIZED") == 0) {
            return send_error(ctx, 401, "UNAUTHORIZED", NULL, "会话已失效", false, 0);
        }
        if (strcmp(ec, "ACCOUNT_RECOVERY_REQUIRED") == 0) {
            return send_error(ctx, 503, ec, NULL, "账户记录异常", false, 0);
        }
        return send_error(ctx, 422, ec[0] ? ec : "PASSWORD_CHANGE_FAILED", "newPassword", em, false, 0);
    }
    httpd_resp_set_hdr(ctx->req, "Set-Cookie",
                       "yb_session=; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=0");
    cJSON *data = cJSON_CreateObject();
    cJSON_AddBoolToObject(data, "authenticated", false);
    cJSON_AddBoolToObject(data, "reloginRequired", true);
    return send_ok(ctx, 200, data);
}

static esp_err_t auth_confirm_post(req_ctx_t *ctx)
{
    if (!require_auth(ctx, true)) return ESP_OK;
    if (!check_write_origin(ctx)) return ESP_OK;
    cJSON *body = NULL;
    if (!read_json_body(ctx, 8192, &body)) return ESP_OK;
    static const char *const fields[] = { "password", "action" };
    char bad[32] = {0};
    if (!json_only_fields(body, fields, 2, bad, sizeof(bad))) {
        cJSON_Delete(body);
        return send_error(ctx, 422, "UNKNOWN_FIELD", bad, "包含未知字段", false, 0);
    }
    const cJSON *jp = cJSON_GetObjectItemCaseSensitive(body, "password");
    const cJSON *ja = cJSON_GetObjectItemCaseSensitive(body, "action");
    if (!jp || !ja || !cJSON_IsString(jp) || !cJSON_IsString(ja)) {
        cJSON_Delete(body);
        return send_error(ctx, 422, "VALIDATION_FAILED", "action", "参数无效", false, 0);
    }
    char token[65] = {0};
    char ec[40] = {0}, em[120] = {0};
    char action[24];
    strlcpy(action, ja->valuestring, sizeof(action));
    uint32_t rev = config_store_revision();
    esp_err_t err = auth_confirm_create(ctx->session_id, action, jp->valuestring,
                                        ctx->peer_ip, rev, token, ec, sizeof(ec), em, sizeof(em));
    cJSON_Delete(body);
    if (err != ESP_OK) {
        if (strcmp(ec, "RATE_LIMITED") == 0) {
            return send_error(ctx, 429, "RATE_LIMITED", NULL, em, true, 60);
        }
        if (strcmp(ec, "INVALID_PASSWORD") == 0) {
            return send_error(ctx, 422, "INVALID_PASSWORD", "password", em, false, 0);
        }
        return send_error(ctx, 422, ec[0] ? ec : "CONFIRM_FAILED", NULL, em, false, 0);
    }
    cJSON *data = cJSON_CreateObject();
    cJSON_AddStringToObject(data, "confirmToken", token);
    cJSON_AddNumberToObject(data, "expiresInSec", 60);
    cJSON_AddStringToObject(data, "action", action);
    cJSON_AddNumberToObject(data, "revision", rev);
    return send_ok(ctx, 200, data);
}

/* ------------------------------------------------------------------------- */
/* Provisioning API (anonymous on SoftAP only)                               */
/* ------------------------------------------------------------------------- */

static bool provision_require_peer(req_ctx_t *ctx, bool for_write)
{
    if (!wifi_mgr_ap_client_allowed(ctx->local_ip, ctx->peer_ip)) {
        send_error(ctx, 403, "NOT_AP_CLIENT", NULL, "请连接设备配网热点访问", false, 0);
        return false;
    }
    return true;
}

static bool provision_require_token(req_ctx_t *ctx, bool require_writable, char token_out[33])
{
    char token[64] = {0};
    if (httpd_req_get_hdr_value_str(ctx->req, "X-Provision-Token", token, sizeof(token)) != ESP_OK) {
        send_error(ctx, 403, "PROVISION_TOKEN_REQUIRED", NULL, "缺少配网令牌", false, 0);
        return false;
    }
    if (!wifi_mgr_provision_validate(ctx->local_ip, ctx->peer_ip, token, require_writable)) {
        if (require_writable && !wifi_mgr_ap_writes_allowed()) {
            send_error(ctx, 409, "PROVISION_CLOSED", NULL, "配网窗口已结束写入", false, 0);
        } else {
            send_error(ctx, 403, "PROVISION_TOKEN_INVALID", NULL, "配网令牌无效或已过期", false, 0);
        }
        return false;
    }
    if (token_out) strlcpy(token_out, token, 33);
    return true;
}

typedef struct {
    char ip[16];
    int64_t window_start;
    int count;
} prov_rate_t;
static prov_rate_t s_prov_rate[4];
static portMUX_TYPE s_prov_rate_mux = portMUX_INITIALIZER_UNLOCKED;

static bool prov_connect_rate_check(const char *ip, int *retry_after)
{
    int64_t now = now_ms();
    bool ok = true;
    taskENTER_CRITICAL(&s_prov_rate_mux);
    int slot = -1;
    for (int i = 0; i < 4; i++) {
        if (s_prov_rate[i].ip[0] && strcmp(s_prov_rate[i].ip, ip) == 0) {
            slot = i;
            break;
        }
    }
    if (slot < 0) {
        int oldest = 0;
        for (int i = 0; i < 4; i++) {
            if (!s_prov_rate[i].ip[0]) { oldest = -1; slot = i; break; }
            if (s_prov_rate[i].window_start < s_prov_rate[oldest].window_start) oldest = i;
        }
        if (slot < 0) slot = oldest;
        memset(&s_prov_rate[slot], 0, sizeof(s_prov_rate[slot]));
        strlcpy(s_prov_rate[slot].ip, ip, sizeof(s_prov_rate[slot].ip));
        s_prov_rate[slot].window_start = now;
    }
    if (now - s_prov_rate[slot].window_start >= 60000) {
        s_prov_rate[slot].window_start = now;
        s_prov_rate[slot].count = 0;
    }
    if (s_prov_rate[slot].count >= 5) {
        int rem = (int)((60000 - (now - s_prov_rate[slot].window_start) + 999) / 1000);
        if (retry_after) *retry_after = rem < 1 ? 1 : rem;
        ok = false;
    } else {
        s_prov_rate[slot].count++;
    }
    taskEXIT_CRITICAL(&s_prov_rate_mux);
    return ok;
}

static esp_err_t provision_status_get(req_ctx_t *ctx)
{
    if (!provision_require_peer(ctx, false)) return ESP_OK;
    char token[33] = {0}, phase[24] = {0};
    int expires = 0;
    if (!wifi_mgr_provision_peer_info(ctx->local_ip, ctx->peer_ip, token, &expires,
                                      phase, sizeof(phase))) {
        return send_error(ctx, 403, "NOT_AP_CLIENT", NULL, "配网窗口不可用", false, 0);
    }
    cJSON *data = cJSON_CreateObject();
    cJSON_AddNumberToObject(data, "expiresInSec", expires);
    cJSON_AddStringToObject(data, "phase", phase);
    cJSON_AddStringToObject(data, "provisionToken", token);
    return send_ok(ctx, 200, data);
}

static esp_err_t provision_scan_post(req_ctx_t *ctx)
{
    if (!provision_require_peer(ctx, true)) return ESP_OK;
    if (!check_write_origin(ctx)) return ESP_OK;
    cJSON *body = NULL;
    if (!read_json_body(ctx, 8192, &body)) return ESP_OK;
    if (body->child) {
        char fld[32];
        strlcpy(fld, body->child->string ? body->child->string : "body", sizeof(fld));
        cJSON_Delete(body);
        return send_error(ctx, 422, "UNKNOWN_FIELD", fld, "请提交空对象", false, 0);
    }
    cJSON_Delete(body);
    char token[33] = {0};
    if (!provision_require_token(ctx, true, token)) return ESP_OK;
    if (!wifi_mgr_ap_writes_allowed()) {
        return send_error(ctx, 409, "PROVISION_CLOSED", NULL, "配网窗口已停止接受写入", false, 0);
    }
    cJSON *params = cJSON_CreateObject();
    cJSON_AddBoolToObject(params, "showHidden", false);
    char ec[32] = {0};
    int status = 200, retry = 0;
    yb_job_t *job = wifi_mgr_scan_submit(params, fnv1a64_str(token), NULL, NULL,
                                         ec, sizeof(ec), &status, &retry);
    cJSON_Delete(params);
    if (!job) {
        int st = status ? status : 503;
        return send_error(ctx, st, ec[0] ? ec : "BUSY", NULL,
                          st == 429 ? "扫描过于频繁" : "无法启动扫描", st >= 500 || st == 429,
                          retry);
    }
    cJSON *data = cJSON_CreateObject();
    cJSON_AddStringToObject(data, "operationId", job_id(job));
    cJSON_AddStringToObject(data, "state", "queued");
    return send_ok(ctx, 202, data);
}

static esp_err_t provision_connect_post(req_ctx_t *ctx)
{
    if (!provision_require_peer(ctx, true)) return ESP_OK;
    if (!check_write_origin(ctx)) return ESP_OK;
    cJSON *body = NULL;
    if (!read_json_body(ctx, 8192, &body)) return ESP_OK;
    static const char *const fields[] = { "ssid", "security", "password", "hidden" };
    char bad[32] = {0};
    if (!json_only_fields(body, fields, 4, bad, sizeof(bad))) {
        cJSON_Delete(body);
        return send_error(ctx, 422, "UNKNOWN_FIELD", bad, "包含未知字段", false, 0);
    }
    char token[33] = {0};
    if (!provision_require_token(ctx, true, token)) {
        cJSON_Delete(body);
        return ESP_OK;
    }
    if (!wifi_mgr_ap_writes_allowed()) {
        cJSON_Delete(body);
        return send_error(ctx, 409, "PROVISION_CLOSED", NULL, "配网窗口已停止接受写入", false, 0);
    }
    const cJSON *js = cJSON_GetObjectItemCaseSensitive(body, "ssid");
    const cJSON *jsec = cJSON_GetObjectItemCaseSensitive(body, "security");
    const cJSON *jp = cJSON_GetObjectItemCaseSensitive(body, "password");
    const cJSON *jh = cJSON_GetObjectItemCaseSensitive(body, "hidden");
    const char *ssid = (js && cJSON_IsString(js)) ? js->valuestring : NULL;
    const char *sec = (jsec && cJSON_IsString(jsec)) ? jsec->valuestring : NULL;
    const char *pass = (jp && cJSON_IsString(jp)) ? jp->valuestring : NULL;
    if (!ssid || !utf8_len_ok(ssid, 1, 32)) {
        cJSON_Delete(body);
        return send_error(ctx, 422, "VALIDATION_FAILED", "ssid", "Wi-Fi 名称需为 1～32 字节 UTF-8", false, 0);
    }
    if (!sec || (strcmp(sec, "open") != 0 && strcmp(sec, "wpa2") != 0 && strcmp(sec, "wpa3") != 0)) {
        cJSON_Delete(body);
        return send_error(ctx, 422, "VALIDATION_FAILED", "security", "安全类型必须为 open/wpa2/wpa3", false, 0);
    }
    if (jp && !cJSON_IsString(jp)) {
        cJSON_Delete(body);
        return send_error(ctx, 422, "VALIDATION_FAILED", "password", "密码必须为字符串", false, 0);
    }
    if (jh && !cJSON_IsBool(jh)) {
        cJSON_Delete(body);
        return send_error(ctx, 422, "VALIDATION_FAILED", "hidden", "hidden 必须为布尔值", false, 0);
    }
    bool hidden = jh && cJSON_IsTrue(jh);
    if (strcmp(sec, "open") == 0) {
        if (pass && pass[0]) {
            cJSON_Delete(body);
            return send_error(ctx, 422, "VALIDATION_FAILED", "password", "开放网络不得提供密码", false, 0);
        }
    } else {
        if (!pass || strlen(pass) < 8 || strlen(pass) > 63 || !printable_ascii(pass)) {
            cJSON_Delete(body);
            return send_error(ctx, 422, "VALIDATION_FAILED", "password", "密码需为 8～63 个可打印 ASCII 字符", false, 0);
        }
    }
    int retry = 0;
    if (!prov_connect_rate_check(ctx->peer_ip, &retry)) {
        cJSON_Delete(body);
        return send_error(ctx, 429, "RATE_LIMITED", NULL, "试连次数过多，请稍后再试", true, retry);
    }
    uint64_t owner = fnv1a64_str(token);
    uint32_t rev = config_store_revision();
    char ec[32] = {0};
    int status = 200;
    yb_job_t *job = wifi_mgr_candidate_submit(ssid, sec, pass ? pass : "", hidden, true, rev,
                                              owner, NULL, NULL, ec, sizeof(ec), &status);
    cJSON_Delete(body);
    if (!job) {
        return send_error(ctx, status ? status : 409, ec[0] ? ec : "CONFLICT", NULL,
                          strcmp(ec, "CANDIDATE_ACTIVE") == 0 ? "已有试连正在进行" : "无法提交试连",
                          status == 409, 0);
    }
    cJSON *data = cJSON_CreateObject();
    cJSON_AddStringToObject(data, "operationId", job_id(job));
    cJSON_AddStringToObject(data, "state", "queued");
    return send_ok(ctx, 202, data);
}

static const char *security_from_auth_mode(const char *mode)
{
    if (!mode) return "unknown";
    if (strcmp(mode, "open") == 0) return "open";
    if (strcmp(mode, "wpa3_psk") == 0) return "wpa3";
    if (strcmp(mode, "wpa2_psk") == 0 || strcmp(mode, "wpa_wpa2_psk") == 0 ||
        strcmp(mode, "wpa_psk") == 0) return "wpa2";
    return "unknown";
}

static esp_err_t provision_operation_get(req_ctx_t *ctx, const char *id)
{
    if (!provision_require_peer(ctx, false)) return ESP_OK;
    char token[33] = {0};
    if (!provision_require_token(ctx, false, token)) return ESP_OK;
    uint64_t owner = fnv1a64_str(token);
    yb_job_state_t state;
    uint64_t job_owner = 0;
    if (!jobs_query(id, &state, NULL, 0, NULL, 0, &job_owner)) {
        return send_error(ctx, 404, "OPERATION_NOT_FOUND", NULL, "作业不存在或已过期", false, 0);
    }
    if (job_owner != owner) {
        return send_error(ctx, 403, "FORBIDDEN", NULL, "无权查询该作业", false, 0);
    }
    cJSON *job = jobs_get_json(id);
    if (!job) return send_error(ctx, 404, "OPERATION_NOT_FOUND", NULL, "作业不存在", false, 0);
    const cJSON *jtype = cJSON_GetObjectItemCaseSensitive(job, "type");
    const cJSON *jstate = cJSON_GetObjectItemCaseSensitive(job, "state");
    const cJSON *jphase = cJSON_GetObjectItemCaseSensitive(job, "phase");
    const cJSON *jresult = cJSON_GetObjectItemCaseSensitive(job, "result");
    const cJSON *jerror = cJSON_GetObjectItemCaseSensitive(job, "error");
    const char *type = (jtype && cJSON_IsString(jtype)) ? jtype->valuestring : "";
    const char *state_s = (jstate && cJSON_IsString(jstate)) ? jstate->valuestring : "unknown";
    const char *phase = (jphase && cJSON_IsString(jphase)) ? jphase->valuestring : "queued";

    cJSON *data = cJSON_CreateObject();
    if (strcmp(type, "wifiScan") == 0) {
        cJSON_AddStringToObject(data, "state", state_s);
        cJSON_AddStringToObject(data, "phase", phase);
        if (jresult && cJSON_IsObject((cJSON *)jresult)) {
            cJSON *items = cJSON_CreateArray();
            const cJSON *src = cJSON_GetObjectItemCaseSensitive(jresult, "items");
            for (const cJSON *it = src ? src->child : NULL; it; it = it->next) {
                const cJSON *ssid = cJSON_GetObjectItemCaseSensitive(it, "ssid");
                const cJSON *rssi = cJSON_GetObjectItemCaseSensitive(it, "rssiDbm");
                const cJSON *auth = cJSON_GetObjectItemCaseSensitive(it, "authMode");
                const cJSON *hid = cJSON_GetObjectItemCaseSensitive(it, "hidden");
                cJSON *io = cJSON_CreateObject();
                cJSON_AddStringToObject(io, "ssid", (ssid && cJSON_IsString(ssid)) ? ssid->valuestring : "");
                cJSON_AddNumberToObject(io, "rssiDbm", (rssi && cJSON_IsNumber(rssi)) ? rssi->valuedouble : -127);
                cJSON_AddStringToObject(io, "security",
                                        security_from_auth_mode(auth && cJSON_IsString(auth) ? auth->valuestring : NULL));
                cJSON_AddBoolToObject(io, "hidden", hid && cJSON_IsTrue(hid));
                cJSON_AddItemToArray(items, io);
            }
            cJSON_AddItemToObject(data, "items", items);
        } else if (jerror && cJSON_IsObject((cJSON *)jerror)) {
            const cJSON *ec = cJSON_GetObjectItemCaseSensitive(jerror, "code");
            if (ec && cJSON_IsString(ec)) cJSON_AddStringToObject(data, "code", ec->valuestring);
        }
    } else {
        /* connect operation: phase, code, and management info only on success */
        cJSON_AddStringToObject(data, "state", state_s);
        cJSON_AddStringToObject(data, "phase", phase);
        const cJSON *ok = jresult ? cJSON_GetObjectItemCaseSensitive(jresult, "ok") : NULL;
        const cJSON *code = jresult ? cJSON_GetObjectItemCaseSensitive(jresult, "code") : NULL;
        if (ok && cJSON_IsTrue(ok)) {
            cJSON_AddStringToObject(data, "code", "OK");
            const cJSON *murl = cJSON_GetObjectItemCaseSensitive(jresult, "managementUrl");
            const cJSON *ip = cJSON_GetObjectItemCaseSensitive(jresult, "ip");
            const cJSON *closes = cJSON_GetObjectItemCaseSensitive(jresult, "apClosesInSec");
            if (murl && cJSON_IsString(murl)) cJSON_AddStringToObject(data, "managementUrl", murl->valuestring);
            if (ip && cJSON_IsString(ip)) cJSON_AddStringToObject(data, "ip", ip->valuestring);
            cJSON_AddNumberToObject(data, "apClosesInSec", (closes && cJSON_IsNumber(closes)) ? closes->valuedouble : 60);
        } else if (ok && cJSON_IsFalse(ok)) {
            cJSON_AddStringToObject(data, "code", (code && cJSON_IsString(code)) ? code->valuestring : "FAILED");
        } else if (jerror && cJSON_IsObject((cJSON *)jerror)) {
            const cJSON *ec = cJSON_GetObjectItemCaseSensitive(jerror, "code");
            if (ec && cJSON_IsString(ec)) cJSON_AddStringToObject(data, "code", ec->valuestring);
        } else {
            cJSON_AddNullToObject(data, "code");
        }
    }
    cJSON_Delete(job);
    return send_ok(ctx, 200, data);
}

/* ------------------------------------------------------------------------- */
/* Wi-Fi management API                                                      */
/* ------------------------------------------------------------------------- */

static bool validate_wifi_fields(req_ctx_t *ctx, cJSON *body, bool admin, char *ssid, size_t ssid_sz,
                                 char *sec, size_t sec_sz, char *pass, size_t pass_sz,
                                 bool *hidden, bool *reuse)
{
    static const char *const admin_fields[] = { "ssid", "security", "password", "reusePassword", "hidden" };
    static const char *const prov_fields[] = { "ssid", "security", "password", "hidden" };
    char bad[32] = {0};
    bool ok = admin ? json_only_fields(body, admin_fields, 5, bad, sizeof(bad))
                    : json_only_fields(body, prov_fields, 4, bad, sizeof(bad));
    if (!ok) {
        send_error(ctx, 422, "UNKNOWN_FIELD", bad, "包含未知字段", false, 0);
        return false;
    }
    const cJSON *js = cJSON_GetObjectItemCaseSensitive(body, "ssid");
    const cJSON *jsec = cJSON_GetObjectItemCaseSensitive(body, "security");
    const cJSON *jp = cJSON_GetObjectItemCaseSensitive(body, "password");
    const cJSON *jh = cJSON_GetObjectItemCaseSensitive(body, "hidden");
    const cJSON *jr = admin ? cJSON_GetObjectItemCaseSensitive(body, "reusePassword") : NULL;
    const char *s_s = (js && cJSON_IsString(js)) ? js->valuestring : NULL;
    const char *s_sec = (jsec && cJSON_IsString(jsec)) ? jsec->valuestring : NULL;
    if (!s_s || !utf8_len_ok(s_s, 1, 32)) {
        send_error(ctx, 422, "VALIDATION_FAILED", "ssid", "Wi-Fi 名称需为 1～32 字节 UTF-8", false, 0);
        return false;
    }
    if (!s_sec || (strcmp(s_sec, "open") != 0 && strcmp(s_sec, "wpa2") != 0 &&
                   strcmp(s_sec, "wpa3") != 0)) {
        send_error(ctx, 422, "VALIDATION_FAILED", "security", "安全类型必须为 open/wpa2/wpa3", false, 0);
        return false;
    }
    if (jp && !cJSON_IsString(jp)) {
        send_error(ctx, 422, "VALIDATION_FAILED", "password", "密码必须为字符串", false, 0);
        return false;
    }
    if (jh && !cJSON_IsBool(jh)) {
        send_error(ctx, 422, "VALIDATION_FAILED", "hidden", "hidden 必须为布尔值", false, 0);
        return false;
    }
    if (jr && !cJSON_IsBool(jr)) {
        send_error(ctx, 422, "VALIDATION_FAILED", "reusePassword", "reusePassword 必须为布尔值", false, 0);
        return false;
    }
    bool reuse_v = jr && cJSON_IsTrue(jr);
    const char *s_p = (jp && cJSON_IsString(jp)) ? jp->valuestring : NULL;
    if (reuse_v) {
        if (s_p && s_p[0]) {
            send_error(ctx, 422, "VALIDATION_FAILED", "password", "沿用旧密码时不得同时提供新密码", false, 0);
            return false;
        }
    } else if (strcmp(s_sec, "open") == 0) {
        if (s_p && s_p[0]) {
            send_error(ctx, 422, "VALIDATION_FAILED", "password", "开放网络不得提供密码", false, 0);
            return false;
        }
    } else {
        if (!s_p || strlen(s_p) < 8 || strlen(s_p) > 63 || !printable_ascii(s_p)) {
            send_error(ctx, 422, "VALIDATION_FAILED", "password", "密码需为 8～63 个可打印 ASCII 字符", false, 0);
            return false;
        }
    }
    strlcpy(ssid, s_s, ssid_sz);
    strlcpy(sec, s_sec, sec_sz);
    strlcpy(pass, s_p ? s_p : "", pass_sz);
    *hidden = jh && cJSON_IsTrue(jh);
    if (reuse) *reuse = reuse_v;
    return true;
}

static esp_err_t wifi_get(req_ctx_t *ctx)
{
    if (!require_auth(ctx, false)) return ESP_OK;
    return send_ok(ctx, 200, wifi_mgr_status_json());
}

static esp_err_t wifi_connect_post(req_ctx_t *ctx)
{
    if (!require_auth(ctx, true)) return ESP_OK;
    if (!check_write_origin(ctx)) return ESP_OK;
    uint32_t expected = 0;
    if (!require_if_match(ctx, &expected)) return ESP_OK;
    cJSON *body = NULL;
    if (!read_json_body(ctx, 8192, &body)) return ESP_OK;
    char ssid[33], sec[8], pass[65];
    bool hidden = false, reuse = false;
    if (!validate_wifi_fields(ctx, body, true, ssid, sizeof(ssid), sec, sizeof(sec),
                              pass, sizeof(pass), &hidden, &reuse)) {
        cJSON_Delete(body);
        return ESP_OK;
    }
    cJSON_Delete(body);
    if (reuse) {
        char saved_ssid[33], saved_sec[8], saved_pass[65];
        bool saved_hidden = false;
        if (config_store_wifi_get(saved_ssid, sizeof(saved_ssid), saved_sec, sizeof(saved_sec),
                                  saved_pass, sizeof(saved_pass), &saved_hidden) != ESP_OK) {
            return send_error(ctx, 422, "NO_SAVED_PASSWORD", "reusePassword", "没有可复用的已保存密码", false, 0);
        }
        if (strcmp(saved_ssid, ssid) != 0 || strcmp(saved_sec, sec) != 0) {
            return send_error(ctx, 422, "REUSE_NOT_ALLOWED", "reusePassword",
                              "仅相同 SSID 且相同安全类型可沿用旧密码", false, 0);
        }
        strlcpy(pass, saved_pass, sizeof(pass));
        memset(saved_pass, 0, sizeof(saved_pass));
    }
    char ec[32] = {0};
    int status = 200;
    yb_job_t *job = wifi_mgr_candidate_submit(ssid, sec, pass, hidden, false, expected, 0,
                                              NULL, NULL, ec, sizeof(ec), &status);
    memset(pass, 0, sizeof(pass));
    if (!job) {
        return send_error(ctx, status ? status : 409, ec[0] ? ec : "CONFLICT", NULL,
                          strcmp(ec, "CANDIDATE_ACTIVE") == 0 ? "已有试连正在进行" : "无法提交试连",
                          status == 409, 0);
    }
    cJSON *data = cJSON_CreateObject();
    cJSON_AddStringToObject(data, "jobId", job_id(job));
    cJSON_AddStringToObject(data, "state", "queued");
    return send_ok(ctx, 202, data);
}

static esp_err_t wifi_reconnect_post(req_ctx_t *ctx)
{
    if (!require_auth(ctx, true)) return ESP_OK;
    if (!check_write_origin(ctx)) return ESP_OK;
    if (!config_store_wifi_has_saved()) {
        return send_error(ctx, 409, "NO_SAVED_NETWORK", NULL, "没有已保存的 Wi-Fi 网络", false, 0);
    }
    wifi_mgr_reconnect_now();
    cJSON *data = cJSON_CreateObject();
    cJSON_AddBoolToObject(data, "triggered", true);
    return send_ok(ctx, 202, data);
}

static esp_err_t wifi_forget_post(req_ctx_t *ctx)
{
    if (!require_auth(ctx, true)) return ESP_OK;
    if (!check_write_origin(ctx)) return ESP_OK;
    uint32_t expected = 0;
    if (!require_if_match(ctx, &expected)) return ESP_OK;
    cJSON *body = NULL;
    if (!read_json_body(ctx, 8192, &body)) return ESP_OK;
    if (body->child) {
        cJSON_Delete(body);
        return send_error(ctx, 422, "UNKNOWN_FIELD", "body", "请提交空对象", false, 0);
    }
    cJSON_Delete(body);
    uint32_t rev = config_store_revision();
    if (!require_confirm(ctx, "wifi_forget", rev)) return ESP_OK;
    /* open recovery AP first, then clear credentials */
    wifi_mgr_forget(true);
    cJSON *snap = config_store_get_snapshot();
    if (!snap) return send_error(ctx, 500, "INTERNAL_ERROR", NULL, "读取配置失败", true, 0);
    cJSON *wifi = cJSON_GetObjectItemCaseSensitive(snap, "wifi");
    if (wifi) {
        cJSON_ReplaceItemInObjectCaseSensitive(wifi, "profileId", cJSON_CreateString(""));
        cJSON_ReplaceItemInObjectCaseSensitive(wifi, "networkPrefix", cJSON_CreateString(""));
    }
    uint32_t new_rev = 0;
    char ec[40] = {0}, ef[40] = {0}, em[120] = {0};
    esp_err_t err = config_store_commit(snap, expected, "wifi_forget", &new_rev,
                                        ec, sizeof(ec), ef, sizeof(ef), em, sizeof(em));
    cJSON_Delete(snap);
    if (err != ESP_OK) {
        return send_commit_error(ctx, err, ec, ef, em);
    }
    cJSON *data = cJSON_CreateObject();
    cJSON_AddBoolToObject(data, "forgotten", true);
    cJSON_AddStringToObject(data, "apState", "recovery");
    return send_ok(ctx, 200, data);
}

static esp_err_t wifi_ap_post(req_ctx_t *ctx)
{
    if (!require_auth(ctx, true)) return ESP_OK;
    if (!check_write_origin(ctx)) return ESP_OK;
    cJSON *body = NULL;
    if (!read_json_body(ctx, 8192, &body)) return ESP_OK;
    static const char *const fields[] = { "enabled" };
    char bad[32] = {0};
    if (!json_only_fields(body, fields, 1, bad, sizeof(bad))) {
        cJSON_Delete(body);
        return send_error(ctx, 422, "UNKNOWN_FIELD", bad, "包含未知字段", false, 0);
    }
    const cJSON *je = cJSON_GetObjectItemCaseSensitive(body, "enabled");
    if (!je || !cJSON_IsBool(je)) {
        cJSON_Delete(body);
        return send_error(ctx, 422, "VALIDATION_FAILED", "enabled", "enabled 必须为布尔值", false, 0);
    }
    bool enabled = cJSON_IsTrue(je);
    cJSON_Delete(body);
    if (enabled) {
        wifi_mgr_open_ap_window(false);
    } else if (!wifi_mgr_ap_set_enabled(false)) {
        return send_error(ctx, 409, "AP_REQUIRED", "enabled", "仅剩热点管理通道时不能关闭热点", false, 0);
    }
    cJSON *st = wifi_mgr_status_json();
    cJSON *data = cJSON_CreateObject();
    if (st) {
        const cJSON *ap = cJSON_GetObjectItemCaseSensitive(st, "apState");
        const cJSON *ip = cJSON_GetObjectItemCaseSensitive(st, "apIp");
        const cJSON *exp = cJSON_GetObjectItemCaseSensitive(st, "apExpiresInSec");
        cJSON_AddItemToObject(data, "apState", cJSON_Duplicate(ap, true));
        cJSON_AddItemToObject(data, "apIp", cJSON_Duplicate(ip, true));
        cJSON_AddItemToObject(data, "apExpiresInSec", cJSON_Duplicate(exp, true));
        cJSON_Delete(st);
    }
    return send_ok(ctx, 200, data);
}

static esp_err_t wifi_scan_post(req_ctx_t *ctx)
{
    if (!require_auth(ctx, true)) return ESP_OK;
    if (!check_write_origin(ctx)) return ESP_OK;
    cJSON *body = NULL;
    if (!read_json_body(ctx, 8192, &body)) return ESP_OK;
    static const char *const fields[] = { "showHidden" };
    char bad[32] = {0};
    if (!json_only_fields(body, fields, 1, bad, sizeof(bad))) {
        cJSON_Delete(body);
        return send_error(ctx, 422, "UNKNOWN_FIELD", bad, "包含未知字段", false, 0);
    }
    const cJSON *sh = cJSON_GetObjectItemCaseSensitive(body, "showHidden");
    if (sh && !cJSON_IsBool(sh)) {
        cJSON_Delete(body);
        return send_error(ctx, 422, "VALIDATION_FAILED", "showHidden", "showHidden 必须为布尔值", false, 0);
    }
    char ec[32] = {0};
    int status = 200, retry = 0;
    yb_job_t *job = wifi_mgr_scan_submit(body, 0, NULL, NULL, ec, sizeof(ec), &status, &retry);
    cJSON_Delete(body);
    if (!job) {
        int st = status ? status : 503;
        return send_error(ctx, st, ec[0] ? ec : "BUSY", NULL,
                          st == 429 ? "两次扫描间隔至少 30 秒" : "无法启动扫描",
                          st >= 500 || st == 429, retry);
    }
    cJSON *data = cJSON_CreateObject();
    cJSON_AddStringToObject(data, "jobId", job_id(job));
    cJSON_AddStringToObject(data, "state", "queued");
    return send_ok(ctx, 202, data);
}

static esp_err_t wifi_scan_get(req_ctx_t *ctx)
{
    if (!require_auth(ctx, false)) return ESP_OK;
    return send_ok(ctx, 200, wifi_mgr_scan_cache_json());
}

/* ------------------------------------------------------------------------- */
/* Tunnel API                                                                */
/* ------------------------------------------------------------------------- */

static bool json_set_item(cJSON *obj, const char *key, cJSON *item)
{
    if (!obj || !key || !item) {
        if (item) cJSON_Delete(item);
        return false;
    }
    if (cJSON_GetObjectItemCaseSensitive(obj, key)) {
        if (cJSON_ReplaceItemInObjectCaseSensitive(obj, key, item)) return true;
        cJSON_Delete(item);
        return false;
    }
    if (cJSON_AddItemToObject(obj, key, item)) return true;
    cJSON_Delete(item);
    return false;
}

static cJSON *build_server_view(void)
{
    cJSON *snap = config_store_get_snapshot();
    cJSON *out = cJSON_CreateObject();
    if (!out) { if (snap) cJSON_Delete(snap); return NULL; }
    if (!snap) return out;
    const cJSON *tun = cJSON_GetObjectItemCaseSensitive(snap, "tunnel");
    cJSON_AddStringToObject(out, "host", YB_TUNNEL_SERVER_HOST);
    cJSON_AddNumberToObject(out, "port", YB_TUNNEL_SERVER_PORT);
    cJSON_AddStringToObject(out, "tlsServerName", YB_TUNNEL_SERVER_TLS_NAME);
    char tunnel_id[17] = {0};
    if (device_identity_tunnel_id(tunnel_id) == ESP_OK) {
        cJSON_AddStringToObject(out, "deviceId", tunnel_id);
    } else {
        cJSON_AddNullToObject(out, "deviceId");
    }
    const cJSON *en = tun ? cJSON_GetObjectItemCaseSensitive(tun, "enabled") : NULL;
    cJSON_AddBoolToObject(out, "enabled", cJSON_IsTrue(en));
    const cJSON *ms = tun ? cJSON_GetObjectItemCaseSensitive(tun, "maxSessions") : NULL;
    cJSON_AddNumberToObject(out, "maxSessions",
                            (ms && cJSON_IsNumber(ms)) ? ms->valueint : YB_BOARD_MAX_SESSIONS);
    cJSON_AddNumberToObject(out, "boardMaxSessions", YB_BOARD_MAX_SESSIONS);
    const cJSON *extra = tun ? cJSON_GetObjectItemCaseSensitive(tun, "extraTargetCidrs") : NULL;
    cJSON_AddItemToObject(out, "extraTargetCidrs",
                          extra ? cJSON_Duplicate(extra, true) : cJSON_CreateArray());
    cJSON_AddBoolToObject(out, "tokenSet", config_store_get_tunnel_token(NULL));
    cJSON_AddStringToObject(out, "accessPrefix", "https://");
    cJSON_AddStringToObject(out, "accessSuffix", "." YB_TUNNEL_PUBLIC_SUFFIX);
    cJSON_Delete(snap);
    return out;
}

/* Builds candidate tunnel config from request body. Only token, enable state,
 * maxSessions and extraTargetCidrs are writable; host/port/tls/deviceId are
 * fixed and rejected if supplied. token_action: 0 reuse, 1 set new, 2 clear. */
static bool build_tunnel_candidate(req_ctx_t *ctx, cJSON *body, bool require_enabled,
                                   cJSON **out_tunnel, char token_out[44], int *token_action,
                                   bool *identity_changed)
{
    static const char *const fields[] = { "enabled", "deviceToken", "maxSessions", "extraTargetCidrs" };
    char bad[32] = {0};
    if (!json_only_fields(body, fields, 4, bad, sizeof(bad))) {
        if (bad[0]) {
            bool read_only = strcmp(bad, "host") == 0 || strcmp(bad, "port") == 0 ||
                             strcmp(bad, "tlsServerName") == 0 || strcmp(bad, "deviceId") == 0;
            send_error(ctx, 422, read_only ? "READ_ONLY_FIELD" : "UNKNOWN_FIELD",
                       bad, read_only ? "接入地址与设备 ID 固定，不允许通过接口覆盖" : "包含未知字段", false, 0);
        } else {
            send_error(ctx, 422, "UNKNOWN_FIELD", "body", "包含未知字段", false, 0);
        }
        return false;
    }
    cJSON *snap = config_store_get_snapshot();
    if (!snap) {
        send_error(ctx, 500, "INTERNAL_ERROR", NULL, "读取配置失败", true, 0);
        return false;
    }
    const cJSON *old_tun = cJSON_GetObjectItemCaseSensitive(snap, "tunnel");
    cJSON *tun = cJSON_CreateObject();
    if (!tun) { cJSON_Delete(snap); send_error(ctx, 500, "INTERNAL_ERROR", NULL, "内存不足", true, 0); return false; }
    const cJSON *en_j = cJSON_GetObjectItemCaseSensitive(body, "enabled");
    if (en_j && !cJSON_IsBool(en_j)) {
        cJSON_Delete(tun); cJSON_Delete(snap);
        send_error(ctx, 422, "VALIDATION_FAILED", "enabled", "enabled 必须为布尔值", false, 0);
        return false;
    }
    const cJSON *jt = cJSON_GetObjectItemCaseSensitive(body, "deviceToken");
    char saved_token[44] = {0};
    bool has_saved_token = config_store_get_tunnel_token(saved_token);
    enum { ACT_REUSE = 0, ACT_SET = 1, ACT_CLEAR = 2 };
    int action = ACT_REUSE;
    char new_token[44] = {0};
    if (jt) {
        if (cJSON_IsNull(jt)) {
            action = ACT_CLEAR;
        } else if (cJSON_IsString(jt)) {
            if (!yb_valid_token(jt->valuestring)) {
                cJSON_Delete(tun); cJSON_Delete(snap);
                send_error(ctx, 422, "VALIDATION_FAILED", "deviceToken", "令牌需为 43 字符无填充 Base64URL", false, 0);
                return false;
            }
            action = ACT_SET;
            strlcpy(new_token, jt->valuestring, sizeof(new_token));
        } else {
            cJSON_Delete(tun); cJSON_Delete(snap);
            send_error(ctx, 422, "VALIDATION_FAILED", "deviceToken", "deviceToken 无效", false, 0);
            return false;
        }
    }
    bool old_enabled = cJSON_IsTrue(old_tun ? cJSON_GetObjectItemCaseSensitive(old_tun, "enabled") : NULL);
    bool enabled;
    if (en_j) enabled = cJSON_IsTrue(en_j);
    else if (require_enabled) enabled = true;
    else if (action == ACT_SET) enabled = true; /* first save+connect only needs token */
    else if (action == ACT_CLEAR) enabled = false;
    else enabled = old_enabled;
    if (require_enabled) enabled = true;
    if (enabled && action == ACT_CLEAR) {
        cJSON_Delete(tun); cJSON_Delete(snap);
        send_error(ctx, 422, "VALIDATION_FAILED", "deviceToken", "启用时不能清空令牌", false, 0);
        return false;
    }
    if (enabled && action == ACT_REUSE && !has_saved_token) {
        cJSON_Delete(tun); cJSON_Delete(snap);
        send_error(ctx, 422, "VALIDATION_FAILED", "deviceToken", "启用前请填写设备令牌", false, 0);
        return false;
    }
    cJSON_AddBoolToObject(tun, "enabled", enabled);
    cJSON_AddStringToObject(tun, "host", YB_TUNNEL_SERVER_HOST);
    cJSON_AddNumberToObject(tun, "port", YB_TUNNEL_SERVER_PORT);
    cJSON_AddStringToObject(tun, "tlsServerName", YB_TUNNEL_SERVER_TLS_NAME);
    cJSON_AddStringToObject(tun, "deviceId", "");
    const cJSON *v = cJSON_GetObjectItemCaseSensitive(body, "maxSessions");
    if (v) {
        if (!cJSON_IsNumber(v)) {
            cJSON_Delete(tun); cJSON_Delete(snap);
            send_error(ctx, 422, "VALIDATION_FAILED", "maxSessions", "maxSessions 必须为整数", false, 0);
            return false;
        }
        cJSON_AddNumberToObject(tun, "maxSessions", v->valueint);
    } else {
        const cJSON *old_ms = old_tun ? cJSON_GetObjectItemCaseSensitive(old_tun, "maxSessions") : NULL;
        cJSON_AddNumberToObject(tun, "maxSessions",
                                (old_ms && cJSON_IsNumber(old_ms)) ? old_ms->valueint : YB_BOARD_MAX_SESSIONS);
    }
    v = cJSON_GetObjectItemCaseSensitive(body, "extraTargetCidrs");
    if (v) {
        cJSON_AddItemToObject(tun, "extraTargetCidrs", cJSON_Duplicate(v, true));
    } else {
        const cJSON *old_extra = old_tun ? cJSON_GetObjectItemCaseSensitive(old_tun, "extraTargetCidrs") : NULL;
        cJSON_AddItemToObject(tun, "extraTargetCidrs",
                              old_extra ? cJSON_Duplicate(old_extra, true) : cJSON_CreateArray());
    }
    const cJSON *bp = old_tun ? cJSON_GetObjectItemCaseSensitive(old_tun, "boundProfileId") : NULL;
    const cJSON *bpre = old_tun ? cJSON_GetObjectItemCaseSensitive(old_tun, "boundPrefix") : NULL;
    const cJSON *br = old_tun ? cJSON_GetObjectItemCaseSensitive(old_tun, "bindReviewRequired") : NULL;
    char bound_pid[33] = {0}, bound_pref[20] = {0};
    if (bp && cJSON_IsString(bp)) strlcpy(bound_pid, bp->valuestring, sizeof(bound_pid));
    if (bpre && cJSON_IsString(bpre)) strlcpy(bound_pref, bpre->valuestring, sizeof(bound_pref));
    if (enabled && !require_enabled && bound_pid[0] == '\0' && bound_pref[0] == '\0') {
        char wid[33] = {0}, pref[20] = {0}, ip[16] = {0};
        if (wifi_mgr_get_wifi_info(wid, sizeof(wid), pref, sizeof(pref), ip, sizeof(ip)) &&
            wid[0] && pref[0]) {
            strlcpy(bound_pid, wid, sizeof(bound_pid));
            strlcpy(bound_pref, pref, sizeof(bound_pref));
        }
    }
    cJSON_AddStringToObject(tun, "boundProfileId", bound_pid);
    cJSON_AddStringToObject(tun, "boundPrefix", bound_pref);
    cJSON_AddBoolToObject(tun, "bindReviewRequired", cJSON_IsTrue(br));
    config_normalize_tunnel(tun);
    char ec[40] = {0}, ef[40] = {0}, em[120] = {0};
    if (!config_validate_tunnel_server(tun, ec, sizeof(ec), ef, sizeof(ef), em, sizeof(em))) {
        cJSON_Delete(tun); cJSON_Delete(snap);
        send_error(ctx, 422, ec[0] ? ec : "VALIDATION_FAILED", ef, em, false, 0);
        return false;
    }
    bool token_changed = action == ACT_SET ? (!has_saved_token || strcmp(saved_token, new_token) != 0)
                                           : (action == ACT_CLEAR && has_saved_token);
    if (identity_changed) *identity_changed = token_changed || (enabled != old_enabled);
    if (token_action) *token_action = action;
    if (token_out) strlcpy(token_out, new_token, 44);
    memset(saved_token, 0, sizeof(saved_token));
    cJSON_Delete(snap);
    *out_tunnel = tun;
    return true;
}

static esp_err_t tunnel_server_get(req_ctx_t *ctx)
{
    if (!require_auth(ctx, false)) return ESP_OK;
    return send_ok(ctx, 200, build_server_view());
}

static esp_err_t tunnel_server_put(req_ctx_t *ctx)
{
    if (!require_auth(ctx, true)) return ESP_OK;
    if (!check_write_origin(ctx)) return ESP_OK;
    uint32_t expected = 0;
    if (!require_if_match(ctx, &expected)) return ESP_OK;
    cJSON *body = NULL;
    if (!read_json_body(ctx, 8192, &body)) return ESP_OK;
    cJSON *tun = NULL;
    char token[44] = {0};
    int token_action = 0;
    if (!build_tunnel_candidate(ctx, body, false, &tun, token, &token_action, NULL)) {
        cJSON_Delete(body);
        return ESP_OK;
    }
    cJSON_Delete(body);
    cJSON *snap = config_store_get_snapshot();
    if (!snap) {
        cJSON_Delete(tun);
        memset(token, 0, sizeof(token));
        return send_error(ctx, 500, "INTERNAL_ERROR", NULL, "读取配置失败", true, 0);
    }
    if (!json_set_item(snap, "tunnel", tun)) {
        cJSON_Delete(tun);
        cJSON_Delete(snap);
        memset(token, 0, sizeof(token));
        return send_error(ctx, 500, "INTERNAL_ERROR", NULL, "构造配置失败", true, 0);
    }
    uint32_t new_rev = 0;
    char ec[40] = {0}, ef[40] = {0}, em[120] = {0};
    esp_err_t err = config_store_commit_with_token(snap, expected, "tunnel_server",
                                                   token_action != 0,
                                                   token_action == 1 ? token : NULL,
                                                   &new_rev,
                                                   ec, sizeof(ec), ef, sizeof(ef), em, sizeof(em));
    cJSON_Delete(snap);
    memset(token, 0, sizeof(token));
    if (err != ESP_OK) {
        return send_commit_error(ctx, err, ec, ef, em);
    }
    tunnel_client_notify_config_changed();
    return send_ok(ctx, 200, build_server_view());
}

static esp_err_t tunnel_server_test_post(req_ctx_t *ctx)
{
    if (!require_auth(ctx, true)) return ESP_OK;
    if (!check_write_origin(ctx)) return ESP_OK;
    cJSON *body = NULL;
    if (!read_json_body(ctx, 8192, &body)) return ESP_OK;
    cJSON *tun = NULL;
    char token[44] = {0};
    int token_action = 0;
    if (!build_tunnel_candidate(ctx, body, true, &tun, token, &token_action, NULL)) {
        cJSON_Delete(body);
        return ESP_OK;
    }
    cJSON_Delete(body);
    char saved_token[44] = {0};
    if (token_action == 0 && config_store_get_tunnel_token(saved_token)) {
        strlcpy(token, saved_token, sizeof(token));
    }
    memset(saved_token, 0, sizeof(saved_token));
    if (!system_can_start_tool() || system_maintenance_lock()) {
        cJSON_Delete(tun);
        memset(token, 0, sizeof(token));
        return send_error(ctx, 503, "LOW_RESOURCE", NULL, "设备资源不足或正在维护", true, 5);
    }
    char device_id[17] = {0};
    if (device_identity_tunnel_id(device_id) != ESP_OK) {
        cJSON_Delete(tun);
        memset(token, 0, sizeof(token));
        return send_error(ctx, 500, "IDENTITY_UNAVAILABLE", NULL, "设备身份读取失败", true, 0);
    }
    const cJSON *vm = cJSON_GetObjectItemCaseSensitive(tun, "maxSessions");
    cJSON *res = tunnel_client_probe_server(YB_TUNNEL_SERVER_HOST, (int)YB_TUNNEL_SERVER_PORT,
                                            YB_TUNNEL_SERVER_TLS_NAME, device_id,
                                            token, vm ? vm->valueint : YB_BOARD_MAX_SESSIONS,
                                            NULL, NULL, 0, NULL, 0);
    memset(token, 0, sizeof(token));
    memset(saved_token, 0, sizeof(saved_token));
    cJSON_Delete(tun);
    if (!res) return send_error(ctx, 503, "LOW_RESOURCE", NULL, "内存不足", true, 1);
    return send_ok(ctx, 200, res);
}

static esp_err_t tunnel_reconnect_post(req_ctx_t *ctx)
{
    if (!require_auth(ctx, true)) return ESP_OK;
    if (!check_write_origin(ctx)) return ESP_OK;
    if (!tunnel_client_is_ready()) {
        esp_err_t ierr = tunnel_client_init();
        if (ierr != ESP_OK) {
            return send_error(ctx, 503, "LOW_RESOURCE", NULL,
                              "穿透任务尚未就绪，资源恢复后可再次重连", true, 5);
        }
        tunnel_client_notify_config_changed();
        cJSON *data = cJSON_CreateObject();
        cJSON_AddBoolToObject(data, "triggered", true);
        cJSON_AddNumberToObject(data, "sessionsAffected", 0);
        cJSON_AddStringToObject(data, "message", "穿透组件已恢复，正在重新连接");
        return send_ok(ctx, 202, data);
    }
    int affected = 0;
    tunnel_reconnect_result_t rc = tunnel_client_manual_reconnect_ex(&affected);
    if (rc == TUNNEL_RECONNECT_WAIT_REVIEW) {
        return send_error(ctx, 409, "NETWORK_REVIEW_REQUIRED", NULL,
                          "当前网络需要管理员复核，手动重连不会解除暂停", false, 0);
    }
    if (rc == TUNNEL_RECONNECT_DISABLED) {
        return send_error(ctx, 409, "TUNNEL_DISABLED", NULL,
                          "内网穿透未启用或当前已暂停", false, 0);
    }
    cJSON *data = cJSON_CreateObject();
    if (rc == TUNNEL_RECONNECT_ALREADY_IN_PROGRESS) {
        cJSON_AddBoolToObject(data, "triggered", false);
        cJSON_AddNumberToObject(data, "sessionsAffected", 0);
        cJSON_AddStringToObject(data, "message", "连接正在进行中，不会重复拨号");
    } else {
        cJSON_AddBoolToObject(data, "triggered", true);
        cJSON_AddNumberToObject(data, "sessionsAffected", affected);
        cJSON_AddStringToObject(data, "message",
                                affected > 0 ? "已请求重连，将中断当前会话" : "已请求重连");
    }
    return send_ok(ctx, 202, data);
}

static esp_err_t tunnel_status_get(req_ctx_t *ctx)
{
    if (!require_auth(ctx, false)) return ESP_OK;
    return send_ok(ctx, 200, tunnel_client_status_json());
}

static esp_err_t tunnel_confirm_network_post(req_ctx_t *ctx)
{
    if (!require_auth(ctx, true)) return ESP_OK;
    if (!check_write_origin(ctx)) return ESP_OK;
    uint32_t expected = 0;
    if (!require_if_match(ctx, &expected)) return ESP_OK;
    cJSON *body = NULL;
    if (!read_json_body(ctx, 8192, &body)) return ESP_OK;
    if (body->child) {
        cJSON_Delete(body);
        return send_error(ctx, 422, "UNKNOWN_FIELD", "body", "请提交空对象", false, 0);
    }
    cJSON_Delete(body);
    if (!require_confirm(ctx, "tunnel_confirm_network", expected)) return ESP_OK;
    char profile[33] = {0}, prefix[20] = {0}, ip[16] = {0};
    if (!wifi_mgr_get_wifi_info(profile, sizeof(profile), prefix, sizeof(prefix), ip, sizeof(ip)) ||
        !profile[0] || !prefix[0]) {
        return send_error(ctx, 409, "NETWORK_OFFLINE", NULL, "STA 尚未获得有效网络", false, 0);
    }
    cJSON *snap = config_store_get_snapshot();
    if (!snap) return send_error(ctx, 500, "INTERNAL_ERROR", NULL, "读取配置失败", true, 0);
    cJSON *tun = cJSON_GetObjectItemCaseSensitive(snap, "tunnel");
    if (!tun || !cJSON_IsObject(tun)) {
        cJSON_Delete(snap);
        return send_error(ctx, 500, "INTERNAL_ERROR", NULL, "配置损坏", true, 0);
    }
    json_set_item(tun, "boundProfileId", cJSON_CreateString(profile));
    json_set_item(tun, "boundPrefix", cJSON_CreateString(prefix));
    json_set_item(tun, "bindReviewRequired", cJSON_CreateBool(false));
    uint32_t new_rev = 0;
    char ec[40] = {0}, ef[40] = {0}, em[120] = {0};
    esp_err_t err = config_store_commit(snap, expected, "tunnel_binding", &new_rev,
                                        ec, sizeof(ec), ef, sizeof(ef), em, sizeof(em));
    cJSON_Delete(snap);
    if (err != ESP_OK) return send_commit_error(ctx, err, ec, ef, em);
    cJSON *data = cJSON_CreateObject();
    cJSON_AddStringToObject(data, "boundProfileId", profile);
    cJSON_AddStringToObject(data, "boundPrefix", prefix);
    cJSON_AddBoolToObject(data, "networkReviewRequired", false);
    return send_ok(ctx, 200, data);
}

static cJSON *snapshot_rules_array(cJSON **snap_out)
{
    cJSON *snap = config_store_get_snapshot();
    if (snap_out) *snap_out = snap;
    if (!snap) return NULL;
    return cJSON_GetObjectItemCaseSensitive(snap, "rules");
}

static cJSON *find_rule_in(cJSON *rules, const char *id)
{
    for (cJSON *r = rules ? rules->child : NULL; r; r = r->next) {
        const cJSON *jid = cJSON_GetObjectItemCaseSensitive(r, "id");
        if (jid && cJSON_IsString(jid) && strcmp(jid->valuestring, id) == 0) return r;
    }
    return NULL;
}

static esp_err_t tunnel_rules_get(req_ctx_t *ctx)
{
    if (!require_auth(ctx, false)) return ESP_OK;
    cJSON *arr = tunnel_client_rules_view();
    return send_paged_array(ctx, arr);
}

static int max_sessions_from_snapshot(cJSON *snap)
{
    const cJSON *tun = cJSON_GetObjectItemCaseSensitive(snap, "tunnel");
    const cJSON *ms = tun ? cJSON_GetObjectItemCaseSensitive(tun, "maxSessions") : NULL;
    if (ms && cJSON_IsNumber(ms) && ms->valueint >= 1 && ms->valueint <= YB_BOARD_MAX_SESSIONS) {
        return ms->valueint;
    }
    return YB_BOARD_MAX_SESSIONS;
}

static void generate_rule_id(char out[33], const cJSON *rules)
{
    for (int attempt = 0; attempt < 32; attempt++) {
        uint32_t r = esp_random();
        snprintf(out, 33, "r%08lx", (unsigned long)r);
        bool exists = false;
        for (const cJSON *it = rules ? rules->child : NULL; it; it = it->next) {
            const cJSON *jid = cJSON_GetObjectItemCaseSensitive(it, "id");
            if (jid && cJSON_IsString(jid) && strcmp(jid->valuestring, out) == 0) {
                exists = true;
                break;
            }
        }
        if (!exists) return;
    }
    snprintf(out, 33, "r%08lx%04x", (unsigned long)esp_random(), (unsigned)(esp_random() & 0xffff));
}

static bool prepare_rule_for_write(cJSON *rule, const cJSON *rules, const char *path_id)
{
    if (!rule || !cJSON_IsObject(rule)) return false;
    const cJSON *jid = cJSON_GetObjectItemCaseSensitive(rule, "id");
    char id[33] = {0};
    if (path_id) {
        strlcpy(id, path_id, sizeof(id));
        if (!jid || !cJSON_IsString(jid)) {
            if (!json_set_item(rule, "id", cJSON_CreateString(id))) return false;
        }
    } else if (!jid || !cJSON_IsString(jid) || jid->valuestring[0] == '\0') {
        generate_rule_id(id, rules);
        if (!json_set_item(rule, "id", cJSON_CreateString(id))) return false;
    } else {
        strlcpy(id, jid->valuestring, sizeof(id));
    }
    const cJSON *jn = cJSON_GetObjectItemCaseSensitive(rule, "name");
    if (!jn || !cJSON_IsString(jn) || jn->valuestring[0] == '\0') {
        char auto_name[64];
        snprintf(auto_name, sizeof(auto_name), "规则 %s", id);
        if (!json_set_item(rule, "name", cJSON_CreateString(auto_name))) return false;
    }
    const cJSON *svc = cJSON_GetObjectItemCaseSensitive(rule, "serviceType");
    const char *sv = (svc && cJSON_IsString(svc)) ? svc->valuestring : "tcp";
    const cJSON *tp = cJSON_GetObjectItemCaseSensitive(rule, "targetPort");
    if ((!tp || !cJSON_IsNumber(tp) || tp->valueint <= 0) &&
        (strcmp(sv, "http") == 0 || strcmp(sv, "https") == 0)) {
        if (!json_set_item(rule, "targetPort",
                           cJSON_CreateNumber(strcmp(sv, "http") == 0 ? 80 : 443))) {
            return false;
        }
    }
    if (strcmp(sv, "https") == 0) {
        const cJSON *tn = cJSON_GetObjectItemCaseSensitive(rule, "tlsName");
        if (!tn || (cJSON_IsString(tn) && tn->valuestring[0] == '\0')) {
            const cJSON *th = cJSON_GetObjectItemCaseSensitive(rule, "targetHost");
            if (th && cJSON_IsString(th)) {
                if (!json_set_item(rule, "tlsName", cJSON_CreateString(th->valuestring))) {
                    return false;
                }
            }
        }
    }
    return true;
}

static esp_err_t tunnel_rules_post(req_ctx_t *ctx)
{
    if (!require_auth(ctx, true)) return ESP_OK;
    if (!check_write_origin(ctx)) return ESP_OK;
    uint32_t expected = 0;
    if (!require_if_match(ctx, &expected)) return ESP_OK;
    cJSON *body = NULL;
    if (!read_json_body(ctx, 8192, &body)) return ESP_OK;
    cJSON *snap = NULL;
    cJSON *rules = snapshot_rules_array(&snap);
    if (!rules) {
        cJSON_Delete(body);
        return send_error(ctx, 500, "INTERNAL_ERROR", NULL, "读取配置失败", true, 0);
    }
    int max_sessions = max_sessions_from_snapshot(snap);
    if (!prepare_rule_for_write(body, rules, NULL)) {
        cJSON_Delete(body);
        cJSON_Delete(snap);
        return send_error(ctx, 500, "INTERNAL_ERROR", NULL, "构造规则失败", true, 0);
    }
    config_normalize_rule(body, max_sessions);
    const cJSON *jid = cJSON_GetObjectItemCaseSensitive(body, "id");
    char id[33] = {0};
    if (jid && cJSON_IsString(jid)) strlcpy(id, jid->valuestring, sizeof(id));
    if (find_rule_in(rules, id)) {
        cJSON_Delete(body);
        cJSON_Delete(snap);
        return send_error(ctx, 409, "RULE_EXISTS", "id", "规则 ID 已存在", false, 0);
    }
    cJSON_AddItemToArray(rules, cJSON_Duplicate(body, true));
    cJSON_Delete(body);
    uint32_t new_rev = 0;
    char ec[40] = {0}, ef[40] = {0}, em[120] = {0};
    esp_err_t err = config_store_commit(snap, expected, "tunnel_rule", &new_rev,
                                        ec, sizeof(ec), ef, sizeof(ef), em, sizeof(em));
    cJSON_Delete(snap);
    if (err != ESP_OK) return send_commit_error(ctx, err, ec, ef, em);
    cJSON *view = tunnel_client_rule_view(id);
    return send_ok(ctx, 201, view);
}

static bool route_rule_id(const char *rest, char *id, size_t id_sz, const char **action_out)
{
    const char *slash = strchr(rest, '/');
    size_t n = slash ? (size_t)(slash - rest) : strlen(rest);
    if (n == 0 || n >= id_sz) return false;
    memcpy(id, rest, n);
    id[n] = '\0';
    if (action_out) *action_out = slash ? slash + 1 : "";
    return true;
}

static esp_err_t tunnel_rule_get(req_ctx_t *ctx, const char *id)
{
    if (!require_auth(ctx, false)) return ESP_OK;
    cJSON *view = tunnel_client_rule_view(id);
    if (!view) return send_error(ctx, 404, "RULE_NOT_FOUND", NULL, "规则不存在", false, 0);
    return send_ok(ctx, 200, view);
}

static esp_err_t tunnel_rule_put(req_ctx_t *ctx, const char *id)
{
    if (!require_auth(ctx, true)) return ESP_OK;
    if (!check_write_origin(ctx)) return ESP_OK;
    uint32_t expected = 0;
    if (!require_if_match(ctx, &expected)) return ESP_OK;
    cJSON *body = NULL;
    if (!read_json_body(ctx, 8192, &body)) return ESP_OK;
    cJSON *snap = NULL;
    cJSON *rules = snapshot_rules_array(&snap);
    if (!rules) {
        cJSON_Delete(body);
        return send_error(ctx, 500, "INTERNAL_ERROR", NULL, "读取配置失败", true, 0);
    }
    const cJSON *jid0 = cJSON_GetObjectItemCaseSensitive(body, "id");
    if (jid0 && (!cJSON_IsString(jid0) || strcmp(jid0->valuestring, id) != 0)) {
        cJSON_Delete(body);
        cJSON_Delete(snap);
        return send_error(ctx, 422, "VALIDATION_FAILED", "id", "规则 ID 必须与路径一致且只读", false, 0);
    }
    cJSON *cur = find_rule_in(rules, id);
    if (!cur) {
        cJSON_Delete(body);
        cJSON_Delete(snap);
        return send_error(ctx, 404, "RULE_NOT_FOUND", NULL, "规则不存在", false, 0);
    }
    if (!prepare_rule_for_write(body, rules, id)) {
        cJSON_Delete(body);
        cJSON_Delete(snap);
        return send_error(ctx, 500, "INTERNAL_ERROR", NULL, "构造规则失败", true, 0);
    }
    config_normalize_rule(body, max_sessions_from_snapshot(snap));
    /* replace in place preserving array order */
    cJSON *copy = cJSON_Duplicate(body, true);
    cJSON_Delete(body);
    cJSON_ReplaceItemViaPointer(rules, cur, copy);
    uint32_t new_rev = 0;
    char ec[40] = {0}, ef[40] = {0}, em[120] = {0};
    esp_err_t err = config_store_commit(snap, expected, "tunnel_rule", &new_rev,
                                        ec, sizeof(ec), ef, sizeof(ef), em, sizeof(em));
    cJSON_Delete(snap);
    if (err != ESP_OK) return send_commit_error(ctx, err, ec, ef, em);
    return send_ok(ctx, 200, tunnel_client_rule_view(id));
}

static esp_err_t tunnel_rule_delete(req_ctx_t *ctx, const char *id)
{
    if (!require_auth(ctx, true)) return ESP_OK;
    if (!check_write_origin(ctx)) return ESP_OK;
    uint32_t expected = 0;
    if (!require_if_match(ctx, &expected)) return ESP_OK;
    cJSON *snap = NULL;
    cJSON *rules = snapshot_rules_array(&snap);
    if (!rules) return send_error(ctx, 500, "INTERNAL_ERROR", NULL, "读取配置失败", true, 0);
    cJSON *cur = find_rule_in(rules, id);
    if (!cur) {
        cJSON_Delete(snap);
        return send_error(ctx, 404, "RULE_NOT_FOUND", NULL, "规则不存在", false, 0);
    }
    int del_idx = -1;
    for (int i = 0; i < cJSON_GetArraySize(rules); i++) {
        if (cJSON_GetArrayItem(rules, i) == cur) { del_idx = i; break; }
    }
    if (del_idx < 0) {
        cJSON_Delete(snap);
        return send_error(ctx, 404, "RULE_NOT_FOUND", NULL, "规则不存在", false, 0);
    }
    cJSON_DeleteItemFromArray(rules, del_idx);
    uint32_t new_rev = 0;
    char ec[40] = {0}, ef[40] = {0}, em[120] = {0};
    esp_err_t err = config_store_commit(snap, expected, "tunnel_rule", &new_rev,
                                        ec, sizeof(ec), ef, sizeof(ef), em, sizeof(em));
    cJSON_Delete(snap);
    if (err != ESP_OK) return send_commit_error(ctx, err, ec, ef, em);
    cJSON *data = cJSON_CreateObject();
    cJSON_AddStringToObject(data, "id", id);
    cJSON_AddBoolToObject(data, "deleted", true);
    return send_ok(ctx, 200, data);
}

static esp_err_t tunnel_rule_enable_disable(req_ctx_t *ctx, const char *id, bool enable)
{
    if (!require_auth(ctx, true)) return ESP_OK;
    if (!check_write_origin(ctx)) return ESP_OK;
    uint32_t expected = 0;
    if (!require_if_match(ctx, &expected)) return ESP_OK;
    cJSON *snap = NULL;
    cJSON *rules = snapshot_rules_array(&snap);
    if (!rules) return send_error(ctx, 500, "INTERNAL_ERROR", NULL, "读取配置失败", true, 0);
    cJSON *cur = find_rule_in(rules, id);
    if (!cur) {
        cJSON_Delete(snap);
        return send_error(ctx, 404, "RULE_NOT_FOUND", NULL, "规则不存在", false, 0);
    }
    if (!json_set_item(cur, "enabled", cJSON_CreateBool(enable))) {
        cJSON_Delete(snap);
        return send_error(ctx, 500, "INTERNAL_ERROR", NULL, "更新规则状态失败", true, 0);
    }
    uint32_t new_rev = 0;
    char ec[40] = {0}, ef[40] = {0}, em[120] = {0};
    esp_err_t err = config_store_commit(snap, expected, "tunnel_rule", &new_rev,
                                        ec, sizeof(ec), ef, sizeof(ef), em, sizeof(em));
    cJSON_Delete(snap);
    if (err != ESP_OK) return send_commit_error(ctx, err, ec, ef, em);
    return send_ok(ctx, 200, tunnel_client_rule_view(id));
}

static esp_err_t tunnel_rule_retry_post(req_ctx_t *ctx, const char *id)
{
    if (!require_auth(ctx, true)) return ESP_OK;
    if (!check_write_origin(ctx)) return ESP_OK;
    char ec[40] = {0}, em[120] = {0};
    if (!tunnel_client_rule_retry(id, ec, sizeof(ec), em, sizeof(em))) {
        int st = strcmp(ec, "NOT_FOUND") == 0 ? 404 : 409;
        return send_error(ctx, st, ec[0] ? ec : "INVALID_STATE", NULL, em, false, 0);
    }
    cJSON *view = tunnel_client_rule_view(id);
    return send_ok(ctx, 200, view);
}

static esp_err_t tunnel_rule_test_post(req_ctx_t *ctx, const char *id)
{
    if (!require_auth(ctx, true)) return ESP_OK;
    if (!check_write_origin(ctx)) return ESP_OK;
    cJSON *body = NULL;
    if (!read_json_body(ctx, 8192, &body)) return ESP_OK;
    if (body->child) {
        cJSON_Delete(body);
        return send_error(ctx, 422, "UNKNOWN_FIELD", "body", "请提交空对象", false, 0);
    }
    cJSON_Delete(body);
    cJSON *snap = NULL;
    cJSON *rules = snapshot_rules_array(&snap);
    if (!rules) return send_error(ctx, 500, "INTERNAL_ERROR", NULL, "读取配置失败", true, 0);
    cJSON *rule = find_rule_in(rules, id);
    if (!rule) {
        cJSON_Delete(snap);
        return send_error(ctx, 404, "RULE_NOT_FOUND", NULL, "规则不存在", false, 0);
    }
    const cJSON *th = cJSON_GetObjectItemCaseSensitive(rule, "targetHost");
    const cJSON *tp = cJSON_GetObjectItemCaseSensitive(rule, "targetPort");
    const cJSON *ct = cJSON_GetObjectItemCaseSensitive(rule, "connectTimeoutMs");
    char host[254] = {0};
    int port = 0, timeout = 5000;
    if (th && cJSON_IsString(th)) strlcpy(host, th->valuestring, sizeof(host));
    if (tp && cJSON_IsNumber(tp)) port = tp->valueint;
    if (ct && cJSON_IsNumber(ct)) timeout = ct->valueint;
    cJSON_Delete(snap);
    bool reachable = false;
    char code[32] = {0};
    uint32_t duration = 0;
    net_tools_test_target(host, port, timeout, &reachable, code, sizeof(code), &duration);
    tunnel_client_rule_probe_update(id, host, port, reachable, code);
    cJSON *data = cJSON_CreateObject();
    cJSON_AddBoolToObject(data, "ok", reachable);
    cJSON_AddBoolToObject(data, "reachable", reachable);
    cJSON_AddStringToObject(data, "code", code[0] ? code : (reachable ? "OK" : "UNREACHABLE"));
    cJSON_AddNumberToObject(data, "durationMs", duration);
    cJSON_AddStringToObject(data, "message", reachable ? "端口可连接，尚未验证网站或证书"
                                                        : "目标端口不可连接");
    return send_ok(ctx, 200, data);
}

static esp_err_t tunnel_sessions_get(req_ctx_t *ctx)
{
    if (!require_auth(ctx, false)) return ESP_OK;
    cJSON *arr = tunnel_client_sessions_json();
    if (!arr) return send_error(ctx, 500, "INTERNAL_ERROR", NULL, "内存不足", true, 0);
    char rule_filter[40] = {0};
    if (query_get(ctx->req, "ruleId", rule_filter, sizeof(rule_filter)) && rule_filter[0]) {
        cJSON *filtered = cJSON_CreateArray();
        for (cJSON *it = arr->child; it; it = it->next) {
            const cJSON *rid = cJSON_GetObjectItemCaseSensitive(it, "ruleId");
            if (rid && cJSON_IsString(rid) && strcmp(rid->valuestring, rule_filter) == 0) {
                cJSON_AddItemToArray(filtered, cJSON_Duplicate(it, true));
            }
        }
        cJSON_Delete(arr);
        arr = filtered;
    }
    return send_paged_array(ctx, arr);
}

static esp_err_t tunnel_session_delete(req_ctx_t *ctx, const char *id)
{
    if (!require_auth(ctx, true)) return ESP_OK;
    if (!check_write_origin(ctx)) return ESP_OK;
    if (!tunnel_client_disconnect_session(id)) {
        return send_error(ctx, 404, "SESSION_NOT_FOUND", NULL, "会话不存在", false, 0);
    }
    cJSON *data = cJSON_CreateObject();
    cJSON_AddStringToObject(data, "id", id);
    cJSON_AddBoolToObject(data, "disconnected", true);
    return send_ok(ctx, 200, data);
}

static esp_err_t tunnel_stats_get(req_ctx_t *ctx)
{
    if (!require_auth(ctx, false)) return ESP_OK;
    return send_ok(ctx, 200, tunnel_client_stats_json());
}

/* ------------------------------------------------------------------------- */
/* Tools / jobs / tasks                                                      */
/* ------------------------------------------------------------------------- */

static esp_err_t diagnostics_post(req_ctx_t *ctx)
{
    if (!require_auth(ctx, true)) return ESP_OK;
    if (!check_write_origin(ctx)) return ESP_OK;
    cJSON *body = NULL;
    if (!read_json_body(ctx, 8192, &body)) return ESP_OK;
    char ec[40] = {0}, ef[40] = {0}, em[120] = {0};
    if (!config_validate_diag_params(body, true, ec, sizeof(ec), ef, sizeof(ef), em, sizeof(em))) {
        cJSON_Delete(body);
        return send_error(ctx, 422, ec[0] ? ec : "VALIDATION_FAILED", ef, em, false, 0);
    }
    /* reject literal out-of-scope targets early */
    const cJSON *jh = cJSON_GetObjectItemCaseSensitive(body, "host");
    if (jh && cJSON_IsString(jh) && config_host_is_ipv4(jh->valuestring) &&
        !net_tools_ip_in_scope(jh->valuestring, NULL, 0)) {
        cJSON_Delete(body);
        return send_error(ctx, 422, "TARGET_DENIED", "host", "目标地址不在当前授权范围内", false, 0);
    }
    if (!system_can_start_tool()) {
        cJSON_Delete(body);
        return send_error(ctx, 503, "LOW_RESOURCE", NULL, "设备资源不足或正在维护", true, 5);
    }
    yb_job_t *job = net_tools_submit_diagnostic(body, 0, NULL, NULL);
    cJSON_Delete(body);
    if (!job) {
        return send_error(ctx, 503, "BUSY", NULL, "作业队列已满", true, 1);
    }
    cJSON *data = cJSON_CreateObject();
    cJSON_AddStringToObject(data, "jobId", job_id(job));
    cJSON_AddStringToObject(data, "state", "queued");
    return send_ok(ctx, 202, data);
}

static esp_err_t job_get(req_ctx_t *ctx, const char *id)
{
    if (!require_auth(ctx, false)) return ESP_OK;
    cJSON *j = jobs_get_json(id);
    if (!j) return send_error(ctx, 404, "JOB_NOT_FOUND", NULL, "作业不存在或已过期", false, 0);
    return send_ok(ctx, 200, j);
}

static esp_err_t job_delete(req_ctx_t *ctx, const char *id)
{
    if (!require_auth(ctx, true)) return ESP_OK;
    if (!check_write_origin(ctx)) return ESP_OK;
    int r = jobs_cancel(id);
    if (r < 0) return send_error(ctx, 404, "JOB_NOT_FOUND", NULL, "作业不存在", false, 0);
    cJSON *data = cJSON_CreateObject();
    cJSON_AddStringToObject(data, "id", id);
    cJSON_AddBoolToObject(data, "canceled", true);
    return send_ok(ctx, 200, data);
}

static esp_err_t tasks_get(req_ctx_t *ctx)
{
    if (!require_auth(ctx, false)) return ESP_OK;
    cJSON *arr = scheduler_tasks_view();
    return send_paged_array(ctx, arr);
}

static esp_err_t task_get(req_ctx_t *ctx, const char *id)
{
    if (!require_auth(ctx, false)) return ESP_OK;
    char ec[32] = {0}, em[80] = {0};
    cJSON *view = scheduler_task_view(id, ec, sizeof(ec), em, sizeof(em));
    if (!view) return send_error(ctx, 404, "TASK_NOT_FOUND", NULL, "任务不存在", false, 0);
    return send_ok(ctx, 200, view);
}

static esp_err_t task_create_or_replace(req_ctx_t *ctx, const char *id, bool replace)
{
    if (!require_auth(ctx, true)) return ESP_OK;
    if (!check_write_origin(ctx)) return ESP_OK;
    uint32_t expected = 0;
    if (!require_if_match(ctx, &expected)) return ESP_OK;
    cJSON *body = NULL;
    if (!read_json_body(ctx, 8192, &body)) return ESP_OK;
    config_normalize_task(body);
    const cJSON *jid = cJSON_GetObjectItemCaseSensitive(body, "id");
    if (!jid || !cJSON_IsString(jid)) {
        cJSON_Delete(body);
        return send_error(ctx, 422, "VALIDATION_FAILED", "id", "缺少任务 ID", false, 0);
    }
    if (replace && strcmp(jid->valuestring, id) != 0) {
        cJSON_Delete(body);
        return send_error(ctx, 422, "VALIDATION_FAILED", "id", "任务 ID 必须与路径一致且只读", false, 0);
    }
    char tid[33];
    strlcpy(tid, jid->valuestring, sizeof(tid));
    cJSON *snap = config_store_get_snapshot();
    if (!snap) {
        cJSON_Delete(body);
        return send_error(ctx, 500, "INTERNAL_ERROR", NULL, "读取配置失败", true, 0);
    }
    cJSON *tasks = cJSON_GetObjectItemCaseSensitive(snap, "tasks");
    int cur_index = -1;
    for (int i = 0; i < cJSON_GetArraySize(tasks); i++) {
        cJSON *t = cJSON_GetArrayItem(tasks, i);
        const cJSON *qid = cJSON_GetObjectItemCaseSensitive(t, "id");
        if (qid && cJSON_IsString(qid) && strcmp(qid->valuestring, tid) == 0) cur_index = i;
    }
    if (replace && cur_index < 0) {
        cJSON_Delete(body);
        cJSON_Delete(snap);
        return send_error(ctx, 404, "TASK_NOT_FOUND", NULL, "任务不存在", false, 0);
    }
    if (!replace && cur_index >= 0) {
        cJSON_Delete(body);
        cJSON_Delete(snap);
        return send_error(ctx, 409, "TASK_EXISTS", "id", "任务 ID 已存在", false, 0);
    }
    if (!replace) {
        if (cJSON_GetArraySize(tasks) >= YB_BOARD_MAX_TASKS) {
            cJSON_Delete(body);
            cJSON_Delete(snap);
            return send_error(ctx, 409, "TASK_LIMIT", NULL, "定时任务数量已达上限", false, 0);
        }
        cJSON_AddItemToArray(tasks, cJSON_Duplicate(body, true));
    } else {
        cJSON_ReplaceItemViaPointer(tasks, cJSON_GetArrayItem(tasks, cur_index),
                                    cJSON_Duplicate(body, true));
    }
    cJSON_Delete(body);
    uint32_t new_rev = 0;
    char ec[40] = {0}, ef[40] = {0}, em[120] = {0};
    esp_err_t err = config_store_commit(snap, expected, "task", &new_rev,
                                        ec, sizeof(ec), ef, sizeof(ef), em, sizeof(em));
    cJSON_Delete(snap);
    if (err != ESP_OK) return send_commit_error(ctx, err, ec, ef, em);
    char vc[32] = {0}, vm[80] = {0};
    return send_ok(ctx, replace ? 200 : 201, scheduler_task_view(tid, vc, sizeof(vc), vm, sizeof(vm)));
}

static esp_err_t task_modify(req_ctx_t *ctx, const char *id, const char *action)
{
    if (strcmp(action, "runs") == 0) {
        if (!require_auth(ctx, false)) return ESP_OK;
        cJSON *arr = scheduler_runs_for_task(id);
        return send_paged_array(ctx, arr);
    }
    if (!require_auth(ctx, true)) return ESP_OK;
    if (!check_write_origin(ctx)) return ESP_OK;
    if (strcmp(action, "enable") == 0 || strcmp(action, "disable") == 0) {
        uint32_t expected = 0;
        if (!require_if_match(ctx, &expected)) return ESP_OK;
        cJSON *snap = config_store_get_snapshot();
        if (!snap) return send_error(ctx, 500, "INTERNAL_ERROR", NULL, "读取配置失败", true, 0);
        cJSON *tasks = cJSON_GetObjectItemCaseSensitive(snap, "tasks");
        cJSON *found = NULL;
        for (cJSON *t = tasks ? tasks->child : NULL; t; t = t->next) {
            const cJSON *qid = cJSON_GetObjectItemCaseSensitive(t, "id");
            if (qid && cJSON_IsString(qid) && strcmp(qid->valuestring, id) == 0) { found = t; break; }
        }
        if (!found) {
            cJSON_Delete(snap);
            return send_error(ctx, 404, "TASK_NOT_FOUND", NULL, "任务不存在", false, 0);
        }
        cJSON_ReplaceItemInObjectCaseSensitive(found, "enabled", cJSON_CreateBool(strcmp(action, "enable") == 0));
        uint32_t new_rev = 0;
        char ec[40] = {0}, ef[40] = {0}, em[120] = {0};
        esp_err_t err = config_store_commit(snap, expected, "task", &new_rev,
                                            ec, sizeof(ec), ef, sizeof(ef), em, sizeof(em));
        cJSON_Delete(snap);
        if (err != ESP_OK) return send_commit_error(ctx, err, ec, ef, em);
        char vc[32] = {0}, vm[80] = {0};
        return send_ok(ctx, 200, scheduler_task_view(id, vc, sizeof(vc), vm, sizeof(vm)));
    }
    if (strcmp(action, "run") == 0) {
        cJSON *body = NULL;
        if (!read_json_body(ctx, 8192, &body)) return ESP_OK;
        cJSON_Delete(body);
        char ec[32] = {0}, em[80] = {0};
        char job_id_buf[16] = {0};
        int rc = scheduler_run_now(id, job_id_buf, sizeof(job_id_buf), ec, sizeof(ec), em, sizeof(em));
        if (rc != 0) {
            int st = strcmp(ec, "NOT_FOUND") == 0 ? 404 : 409;
            return send_error(ctx, st, ec[0] ? ec : "INVALID_STATE", NULL, em, false, 0);
        }
        cJSON *data = cJSON_CreateObject();
        cJSON_AddStringToObject(data, "jobId", job_id_buf);
        cJSON_AddStringToObject(data, "state", "queued");
        return send_ok(ctx, 202, data);
    }
    return send_error(ctx, 404, "NOT_FOUND", NULL, "接口不存在", false, 0);
}

static esp_err_t task_delete(req_ctx_t *ctx, const char *id)
{
    if (!require_auth(ctx, true)) return ESP_OK;
    if (!check_write_origin(ctx)) return ESP_OK;
    uint32_t expected = 0;
    if (!require_if_match(ctx, &expected)) return ESP_OK;
    cJSON *snap = config_store_get_snapshot();
    if (!snap) return send_error(ctx, 500, "INTERNAL_ERROR", NULL, "读取配置失败", true, 0);
    cJSON *tasks = cJSON_GetObjectItemCaseSensitive(snap, "tasks");
    int idx = -1;
    for (int i = 0; i < cJSON_GetArraySize(tasks); i++) {
        cJSON *t = cJSON_GetArrayItem(tasks, i);
        const cJSON *qid = cJSON_GetObjectItemCaseSensitive(t, "id");
        if (qid && cJSON_IsString(qid) && strcmp(qid->valuestring, id) == 0) idx = i;
    }
    if (idx < 0) {
        cJSON_Delete(snap);
        return send_error(ctx, 404, "TASK_NOT_FOUND", NULL, "任务不存在", false, 0);
    }
    cJSON_DeleteItemFromArray(tasks, idx);
    uint32_t new_rev = 0;
    char ec[40] = {0}, ef[40] = {0}, em[120] = {0};
    esp_err_t err = config_store_commit(snap, expected, "task", &new_rev,
                                        ec, sizeof(ec), ef, sizeof(ef), em, sizeof(em));
    cJSON_Delete(snap);
    if (err != ESP_OK) return send_commit_error(ctx, err, ec, ef, em);
    cJSON *data = cJSON_CreateObject();
    cJSON_AddStringToObject(data, "id", id);
    cJSON_AddBoolToObject(data, "deleted", true);
    return send_ok(ctx, 200, data);
}

/* ------------------------------------------------------------------------- */
/* System API                                                                */
/* ------------------------------------------------------------------------- */

static esp_err_t system_status_get(req_ctx_t *ctx)
{
    if (!require_auth(ctx, false)) return ESP_OK;
    return send_ok(ctx, 200, system_status_json());
}

static esp_err_t system_settings_get(req_ctx_t *ctx)
{
    if (!require_auth(ctx, false)) return ESP_OK;
    cJSON *snap = config_store_get_snapshot();
    if (!snap) return send_error(ctx, 500, "INTERNAL_ERROR", NULL, "读取配置失败", true, 0);
    cJSON *settings = cJSON_Duplicate(cJSON_GetObjectItemCaseSensitive(snap, "settings"), true);
    cJSON_Delete(snap);
    return send_ok(ctx, 200, settings);
}

static esp_err_t system_settings_put(req_ctx_t *ctx)
{
    if (!require_auth(ctx, true)) return ESP_OK;
    if (!check_write_origin(ctx)) return ESP_OK;
    uint32_t expected = 0;
    if (!require_if_match(ctx, &expected)) return ESP_OK;
    cJSON *body = NULL;
    if (!read_json_body(ctx, 8192, &body)) return ESP_OK;
    char fld[48] = {0}, msg[160] = {0};
    if (!system_validate_settings(body, fld, sizeof(fld), msg, sizeof(msg))) {
        cJSON_Delete(body);
        return send_error(ctx, 422, "VALIDATION_FAILED", fld, msg, false, 0);
    }
    cJSON *snap = config_store_get_snapshot();
    if (!snap) {
        cJSON_Delete(body);
        return send_error(ctx, 500, "INTERNAL_ERROR", NULL, "读取配置失败", true, 0);
    }
    cJSON_ReplaceItemInObjectCaseSensitive(snap, "settings", cJSON_Duplicate(body, true));
    uint32_t new_rev = 0;
    char ec[40] = {0}, ef[40] = {0}, em[120] = {0};
    esp_err_t err = config_store_commit(snap, expected, "settings", &new_rev,
                                        ec, sizeof(ec), ef, sizeof(ef), em, sizeof(em));
    cJSON_Delete(snap);
    if (err != ESP_OK) {
        cJSON_Delete(body);
        return send_commit_error(ctx, err, ec, ef, em);
    }
    system_apply_settings(body);
    return send_ok(ctx, 200, body);
}

static esp_err_t system_menu_get(req_ctx_t *ctx)
{
    if (!require_auth(ctx, false)) return ESP_OK;
    return send_ok(ctx, 200, system_menu_json());
}

static esp_err_t system_menu_put(req_ctx_t *ctx)
{
    if (!require_auth(ctx, true)) return ESP_OK;
    if (!check_write_origin(ctx)) return ESP_OK;
    uint32_t expected = 0;
    if (!require_if_match(ctx, &expected)) return ESP_OK;
    cJSON *body = NULL;
    if (!read_json_body(ctx, 8192, &body)) return ESP_OK;
    char fld[48] = {0}, msg[160] = {0};
    if (!system_validate_menu(body, fld, sizeof(fld), msg, sizeof(msg))) {
        cJSON_Delete(body);
        return send_error(ctx, 422, "VALIDATION_FAILED", fld, msg, false, 0);
    }
    cJSON *snap = config_store_get_snapshot();
    if (!snap) {
        cJSON_Delete(body);
        return send_error(ctx, 500, "INTERNAL_ERROR", NULL, "读取配置失败", true, 0);
    }
    cJSON_ReplaceItemInObjectCaseSensitive(snap, "menu", cJSON_Duplicate(body, true));
    uint32_t new_rev = 0;
    char ec[40] = {0}, ef[40] = {0}, em[120] = {0};
    esp_err_t err = config_store_commit(snap, expected, "menu", &new_rev,
                                        ec, sizeof(ec), ef, sizeof(ef), em, sizeof(em));
    cJSON_Delete(snap);
    cJSON_Delete(body);
    if (err != ESP_OK) return send_commit_error(ctx, err, ec, ef, em);
    return send_ok(ctx, 200, system_menu_json());
}

static esp_err_t system_time_sync_post(req_ctx_t *ctx)
{
    if (!require_auth(ctx, true)) return ESP_OK;
    if (!check_write_origin(ctx)) return ESP_OK;
    cJSON *body = NULL;
    if (!read_json_body(ctx, 8192, &body)) return ESP_OK;
    if (body->child) {
        cJSON_Delete(body);
        return send_error(ctx, 422, "UNKNOWN_FIELD", "body", "请提交空对象", false, 0);
    }
    cJSON_Delete(body);
    if (!system_time_is_fresh() && system_time_state() == SYSTEM_TIME_UNSYNCED) {
        /* still allow attempt; sync_now handles network state */
    }
    return send_ok(ctx, 200, system_time_sync_now());
}

static esp_err_t system_led_get(req_ctx_t *ctx)
{
    if (!require_auth(ctx, false)) return ESP_OK;
    cJSON *data = cJSON_CreateObject();
#if YB_BOARD_HAS_RGB
    cJSON_AddBoolToObject(data, "supported", true);
    cJSON_AddItemToObject(data, "led", led_rgb_state_json());
#else
    cJSON_AddBoolToObject(data, "supported", false);
    cJSON_AddNullToObject(data, "led");
#endif
    return send_ok(ctx, 200, data);
}

static esp_err_t system_led_put(req_ctx_t *ctx)
{
    if (!require_auth(ctx, true)) return ESP_OK;
    if (!check_write_origin(ctx)) return ESP_OK;
    cJSON *body = NULL;
    if (!read_json_body(ctx, 8192, &body)) return ESP_OK;
#if !YB_BOARD_HAS_RGB
    cJSON_Delete(body);
    return send_error(ctx, 409, "UNSUPPORTED", NULL, "当前板型不支持 RGB 灯", false, 0);
#else
    static const char *const fields[] = { "mode", "r", "g", "b", "brightness", "pin" };
    char bad[32] = {0};
    if (!json_only_fields(body, fields, 6, bad, sizeof(bad))) {
        cJSON_Delete(body);
        return send_error(ctx, 422, "UNKNOWN_FIELD", bad, "包含未知字段", false, 0);
    }
    int pin = -1, r = -1, g = -1, b = -1, bright = -1;
    const char *mode = NULL;
    const cJSON *j;
    j = cJSON_GetObjectItemCaseSensitive(body, "pin");
    if (j) {
        if (!cJSON_IsNumber(j) || j->valueint < 0 || !led_rgb_valid_pin(j->valueint)) {
            cJSON_Delete(body);
            return send_error(ctx, 422, "INVALID_PIN", "pin", "该 GPIO 不可用", false, 0);
        }
        pin = j->valueint;
    }
    j = cJSON_GetObjectItemCaseSensitive(body, "mode");
    if (j) {
        if (!cJSON_IsString(j)) {
            cJSON_Delete(body);
            return send_error(ctx, 422, "VALIDATION_FAILED", "mode", "模式无效", false, 0);
        }
        mode = j->valuestring;
        if (strcmp(mode, "off") && strcmp(mode, "solid") && strcmp(mode, "breath") &&
            strcmp(mode, "rainbow")) {
            cJSON_Delete(body);
            return send_error(ctx, 422, "VALIDATION_FAILED", "mode", "模式无效", false, 0);
        }
    }
    const char *names[] = { "r", "g", "b" };
    int *vals[] = { &r, &g, &b };
    for (int i = 0; i < 3; i++) {
        j = cJSON_GetObjectItemCaseSensitive(body, names[i]);
        if (j) {
            if (!cJSON_IsNumber(j) || j->valuedouble < 0 || j->valuedouble > 255) {
                cJSON_Delete(body);
                return send_error(ctx, 422, "VALIDATION_FAILED", names[i], "颜色值需为 0～255", false, 0);
            }
            *vals[i] = (int)j->valuedouble;
        }
    }
    j = cJSON_GetObjectItemCaseSensitive(body, "brightness");
    if (j) {
        if (!cJSON_IsNumber(j) || j->valuedouble < 0 || j->valuedouble > 100) {
            cJSON_Delete(body);
            return send_error(ctx, 422, "VALIDATION_FAILED", "brightness", "亮度需为 0～100", false, 0);
        }
        bright = (int)j->valuedouble;
    }
    cJSON_Delete(body);
    if (pin >= 0) led_rgb_request_pin(pin);
    if (mode) {
        if (!strcmp(mode, "off")) led_rgb_set_mode(LED_MODE_OFF);
        else if (!strcmp(mode, "solid")) led_rgb_set_mode(LED_MODE_SOLID);
        else if (!strcmp(mode, "breath")) led_rgb_set_mode(LED_MODE_BREATH);
        else if (!strcmp(mode, "rainbow")) led_rgb_set_mode(LED_MODE_RAINBOW);
    }
    led_state_t st;
    led_rgb_get_state(&st);
    if (r >= 0 || g >= 0 || b >= 0) {
        led_rgb_set_color(r >= 0 ? (uint8_t)r : st.r, g >= 0 ? (uint8_t)g : st.g,
                          b >= 0 ? (uint8_t)b : st.b);
    }
    if (bright >= 0) led_rgb_set_brightness((uint8_t)bright);
    cJSON *data = cJSON_CreateObject();
    cJSON_AddBoolToObject(data, "supported", true);
    cJSON_AddItemToObject(data, "led", led_rgb_state_json());
    return send_ok(ctx, 200, data);
#endif
}

static esp_err_t system_selftest_post(req_ctx_t *ctx)
{
    if (!require_auth(ctx, true)) return ESP_OK;
    if (!check_write_origin(ctx)) return ESP_OK;
    cJSON *body = NULL;
    if (!read_json_body(ctx, 8192, &body)) return ESP_OK;
    if (body->child) {
        cJSON_Delete(body);
        return send_error(ctx, 422, "UNKNOWN_FIELD", "body", "请提交空对象", false, 0);
    }
    cJSON_Delete(body);
    if (!system_can_run_selftest()) {
        return send_error(ctx, 409, "BUSY", NULL, "存在活动会话、升级或资源不足", true, 2);
    }
    char *job_id = system_selftest_submit();
    if (!job_id) return send_error(ctx, 503, "BUSY", NULL, "无法提交自检作业", true, 1);
    cJSON *data = cJSON_CreateObject();
    cJSON_AddStringToObject(data, "jobId", job_id);
    cJSON_AddStringToObject(data, "state", "queued");
    free(job_id);
    return send_ok(ctx, 202, data);
}

typedef struct {
    httpd_req_t *req;
    bool failed;
} chunk_ctx_t;

static void ndjson_chunk_cb(const char *line, void *arg)
{
    chunk_ctx_t *c = (chunk_ctx_t *)arg;
    if (c->failed) return;
    if (httpd_resp_send_chunk(c->req, line, HTTPD_RESP_USE_STRLEN) != ESP_OK) c->failed = true;
}

static esp_err_t system_logs_get(req_ctx_t *ctx)
{
    if (!require_auth(ctx, false)) return ESP_OK;
    char module[24] = {0}, level[16] = {0}, rule[40] = {0}, cursor[24] = {0}, format[16] = {0};
    query_get(ctx->req, "module", module, sizeof(module));
    query_get(ctx->req, "level", level, sizeof(level));
    if (level[0] && strcasecmp(level, "error") && strcasecmp(level, "warn") &&
        strcasecmp(level, "info") && strcasecmp(level, "debug")) {
        return send_error(ctx, 422, "INVALID_QUERY", "level", "未知日志级别", false, 0);
    }
    query_get(ctx->req, "ruleId", rule, sizeof(rule));
    query_get(ctx->req, "format", format, sizeof(format));
    int limit = 20;
    if (!query_int(ctx->req, "limit", 20, 1, 40, ctx, &limit)) return ESP_OK;
    query_get(ctx->req, "cursor", cursor, sizeof(cursor));
    if (strcmp(format, "ndjson") == 0) {
        httpd_resp_set_status(ctx->req, "200 OK");
        httpd_resp_set_type(ctx->req, "application/x-ndjson; charset=utf-8");
        set_no_store(ctx->req);
        chunk_ctx_t nctx = { .req = ctx->req, .failed = false };
        system_logs_export(module[0] ? module : NULL, level[0] ? level : NULL,
                           rule[0] ? rule : NULL, ndjson_chunk_cb, &nctx);
        return httpd_resp_send_chunk(ctx->req, NULL, 0);
    }
    char *next_cursor = NULL;
    cJSON *res = system_logs_query(module[0] ? module : NULL, level[0] ? level : NULL,
                                   rule[0] ? rule : NULL, cursor[0] ? cursor : NULL, limit,
                                   &next_cursor);
    if (!res) return send_error(ctx, 422, "INVALID_QUERY", "cursor", "cursor 无效", false, 0);
    if (next_cursor) {
        cJSON_AddStringToObject(res, "nextCursor", next_cursor);
        free(next_cursor);
    }
    return send_ok(ctx, 200, res);
}

static esp_err_t system_backup_get(req_ctx_t *ctx)
{
    if (!require_auth(ctx, false)) return ESP_OK;
    cJSON *backup = system_backup_json();
    if (!backup) return send_error(ctx, 500, "INTERNAL_ERROR", NULL, "导出失败", true, 0);
    return send_ok(ctx, 200, backup);
}

static esp_err_t system_restore_post(req_ctx_t *ctx)
{
    if (!require_auth(ctx, true)) return ESP_OK;
    if (!check_write_origin(ctx)) return ESP_OK;
    cJSON *body = NULL;
    if (!read_json_body(ctx, YB_CFG_MAX_SNAPSHOT_BYTES + 4096, &body)) return ESP_OK;
    static const char *const fields[] = { "dryRun", "config" };
    char bad[32] = {0};
    if (!json_only_fields(body, fields, 2, bad, sizeof(bad))) {
        cJSON_Delete(body);
        return send_error(ctx, 422, "UNKNOWN_FIELD", bad, "包含未知字段", false, 0);
    }
    const cJSON *jdr = cJSON_GetObjectItemCaseSensitive(body, "dryRun");
    const cJSON *cfg = cJSON_GetObjectItemCaseSensitive(body, "config");
    if (!jdr || !cJSON_IsBool(jdr) || !cfg || !cJSON_IsObject((cJSON *)cfg)) {
        cJSON_Delete(body);
        return send_error(ctx, 422, "VALIDATION_FAILED", "config", "参数无效", false, 0);
    }
    bool dry_run = cJSON_IsTrue(jdr);
    if (dry_run) {
        cJSON *res = system_restore_dry_run(cfg);
        cJSON_Delete(body);
        if (!res) return send_error(ctx, 500, "INTERNAL_ERROR", NULL, "预检失败", true, 0);
        const cJSON *valid = cJSON_GetObjectItemCaseSensitive(res, "valid");
        if (!cJSON_IsTrue((cJSON *)valid)) {
            const cJSON *err = cJSON_GetObjectItemCaseSensitive(res, "error");
            const cJSON *ec = err ? cJSON_GetObjectItemCaseSensitive(err, "code") : NULL;
            const cJSON *em = err ? cJSON_GetObjectItemCaseSensitive(err, "message") : NULL;
            const cJSON *ef = err ? cJSON_GetObjectItemCaseSensitive(err, "field") : NULL;
            char code[40] = "BACKUP_INVALID", msg[160] = "备份校验失败", field[48] = {0};
            if (ec && cJSON_IsString(ec)) strlcpy(code, ec->valuestring, sizeof(code));
            if (em && cJSON_IsString(em)) strlcpy(msg, em->valuestring, sizeof(msg));
            if (ef && cJSON_IsString(ef)) strlcpy(field, ef->valuestring, sizeof(field));
            cJSON_Delete(res);
            return send_error(ctx, 422, code, field[0] ? field : NULL, msg, false, 0);
        }
        return send_ok(ctx, 200, res);
    }
    uint32_t expected = 0;
    if (!require_if_match(ctx, &expected)) {
        cJSON_Delete(body);
        return ESP_OK;
    }
    if (!require_confirm(ctx, "restore", expected)) {
        cJSON_Delete(body);
        return ESP_OK;
    }
    uint32_t new_rev = 0;
    char ec[40] = {0}, em[160] = {0};
    esp_err_t err = system_restore_apply(cfg, expected, &new_rev, ec, sizeof(ec), em, sizeof(em));
    cJSON_Delete(body);
    if (err != ESP_OK) {
        if (err == ESP_ERR_INVALID_VERSION) {
            return send_error(ctx, 412, "VERSION_CONFLICT", NULL, "配置版本已变化，请重新加载", false, 0);
        }
        if (err == ESP_ERR_INVALID_ARG) {
            return send_error(ctx, 422, ec[0] ? ec : "BACKUP_INVALID", NULL, em, false, 0);
        }
        return send_error(ctx, 500, ec[0] ? ec : "STORAGE_ERROR", NULL, em, true, 0);
    }
    cJSON *data = cJSON_CreateObject();
    cJSON_AddBoolToObject(data, "restored", true);
    cJSON_AddNumberToObject(data, "revision", new_rev);
    return send_ok(ctx, 200, data);
}

static esp_err_t system_reboot_post(req_ctx_t *ctx)
{
    if (!require_auth(ctx, true)) return ESP_OK;
    if (!check_write_origin(ctx)) return ESP_OK;
    cJSON *body = NULL;
    if (!read_json_body(ctx, 8192, &body)) return ESP_OK;
    if (body->child) {
        cJSON_Delete(body);
        return send_error(ctx, 422, "UNKNOWN_FIELD", "body", "请提交空对象", false, 0);
    }
    cJSON_Delete(body);
    uint32_t rev = config_store_revision();
    if (!require_confirm(ctx, "reboot", rev)) return ESP_OK;
    system_set_maintenance_lock(true);
    cJSON *data = cJSON_CreateObject();
    cJSON_AddBoolToObject(data, "rebooting", true);
    esp_err_t err = send_ok(ctx, 200, data);
    system_reboot_soon(500);
    return err;
}

static esp_err_t system_reset_post(req_ctx_t *ctx)
{
    if (!require_auth(ctx, true)) return ESP_OK;
    if (!check_write_origin(ctx)) return ESP_OK;
    cJSON *body = NULL;
    if (!read_json_body(ctx, 8192, &body)) return ESP_OK;
    if (body->child) {
        cJSON_Delete(body);
        return send_error(ctx, 422, "UNKNOWN_FIELD", "body", "请提交空对象", false, 0);
    }
    cJSON_Delete(body);
    uint32_t rev = config_store_revision();
    if (!require_confirm(ctx, "reset", rev)) return ESP_OK;
    cJSON *data = cJSON_CreateObject();
    cJSON_AddBoolToObject(data, "resetting", true);
    esp_err_t err = send_ok(ctx, 200, data);
    app_schedule_factory_reset();
    return err;
}

static esp_err_t system_ota_get(req_ctx_t *ctx)
{
    if (!require_auth(ctx, false)) return ESP_OK;
    return send_ok(ctx, 200, ota_manager_status_json());
}

static bool ota_read_exact(httpd_req_t *req, uint8_t *buf, size_t len, int64_t *last_data_ms,
                           int64_t deadline_ms)
{
    size_t got = 0;
    int timeouts = 0;
    while (got < len) {
        int r = httpd_req_recv(req, (char *)buf + got, len - got);
        if (r == HTTPD_SOCK_ERR_TIMEOUT) {
            if (++timeouts > 30) return false;
            if (now_ms() - *last_data_ms > 30000 || now_ms() > deadline_ms) return false;
            continue;
        }
        if (r <= 0) return false;
        got += (size_t)r;
        *last_data_ms = now_ms();
        if (now_ms() > deadline_ms) return false;
    }
    return true;
}

static int ota_error_status(const char *code)
{
    if (strcmp(code, "OTA_TOO_LARGE") == 0) return 413;
    if (strcmp(code, "OTA_BOARD_MISMATCH") == 0 || strcmp(code, "OTA_VERSION_REJECTED") == 0 ||
        strcmp(code, "OTA_VERIFY_FAILED") == 0) return 422;
    if (strcmp(code, "OTA_BUSY") == 0 || strcmp(code, "OTA_NOT_READY") == 0 ||
        strcmp(code, "OTA_BOOT_SET_FAILED") == 0 || strcmp(code, "OTA_INTERRUPTED") == 0) return 409;
    return 500;
}

static esp_err_t system_ota_post(req_ctx_t *ctx)
{
    if (!require_auth(ctx, true)) return ESP_OK;
    if (!check_write_origin(ctx)) return ESP_OK;
    httpd_req_t *req = ctx->req;
    char ct[80] = {0};
    if (httpd_req_get_hdr_value_str(req, "Content-Type", ct, sizeof(ct)) != ESP_OK ||
        strncasecmp(ct, "application/octet-stream", 24) != 0) {
        return send_error(ctx, 415, "UNSUPPORTED_MEDIA_TYPE", "Content-Type",
                          "固件上传必须使用 application/octet-stream", false, 0);
    }
    if (req->content_len <= 0) {
        return send_error(ctx, 400, "CONTENT_LENGTH_REQUIRED", NULL, "必须携带 Content-Length", false, 0);
    }
    uint32_t total = (uint32_t)req->content_len;
    uint32_t rev = config_store_revision();
    if (!require_confirm(ctx, "ota", rev)) return ESP_OK;

    /* ota_manager_begin consumes the header before the streaming loop. */
    const size_t chunk_cap = 1024;
    uint8_t *chunk = malloc(chunk_cap);
    if (!chunk) {
        return send_error(ctx, 503, "LOW_RESOURCE", NULL, "内存不足，无法启动固件升级", true, 5);
    }
    size_t header_len = total < 512 ? total : 512;
    int64_t start_ms = now_ms();
    int64_t deadline_ms = start_ms + 10 * 60 * 1000;
    int64_t last_data_ms = start_ms;
    if (!ota_read_exact(req, chunk, header_len, &last_data_ms, deadline_ms)) {
        free(chunk);
        return send_error(ctx, 400, "OTA_INTERRUPTED", NULL, "读取固件头失败", true, 0);
    }
    char to_version[33] = {0}, code[40] = {0}, msg[160] = {0};
    if (!ota_manager_preflight(total, chunk, header_len, to_version, sizeof(to_version),
                               code, sizeof(code), msg, sizeof(msg))) {
        free(chunk);
        return send_error(ctx, ota_error_status(code), code, NULL, msg, false, 0);
    }
    esp_err_t err = ota_manager_begin(total, chunk, header_len, code, sizeof(code), msg, sizeof(msg));
    if (err != ESP_OK) {
        free(chunk);
        int st = ota_error_status(code);
        return send_error(ctx, st, code[0] ? code : "OTA_WRITE_FAILED", NULL, msg, false, 0);
    }
    uint32_t received = (uint32_t)header_len;
    while (received < total) {
        size_t want = total - received;
        if (want > chunk_cap) want = chunk_cap;
        int r = httpd_req_recv(req, (char *)chunk, want);
        if (r == HTTPD_SOCK_ERR_TIMEOUT) {
            if (now_ms() - last_data_ms > 30000) {
                free(chunk);
                ota_manager_abort(true, "OTA_INTERRUPTED", "上传空闲超过 30 秒");
                return send_error(ctx, 408, "OTA_INTERRUPTED", NULL, "上传空闲超时", true, 0);
            }
            if (now_ms() > deadline_ms) {
                free(chunk);
                ota_manager_abort(true, "OTA_INTERRUPTED", "上传超过 10 分钟");
                return send_error(ctx, 408, "OTA_INTERRUPTED", NULL, "上传超时", false, 0);
            }
            continue;
        }
        if (r <= 0) {
            free(chunk);
            ota_manager_abort(true, "OTA_INTERRUPTED", "客户端中断上传");
            return ESP_FAIL;
        }
        last_data_ms = now_ms();
        if (now_ms() > deadline_ms) {
            free(chunk);
            ota_manager_abort(true, "OTA_INTERRUPTED", "上传超过 10 分钟");
            return send_error(ctx, 408, "OTA_INTERRUPTED", NULL, "上传超时", false, 0);
        }
        err = ota_manager_write(chunk, (size_t)r, code, sizeof(code), msg, sizeof(msg));
        if (err != ESP_OK) {
            free(chunk);
            return send_error(ctx, ota_error_status(code), code[0] ? code : "OTA_WRITE_FAILED",
                              NULL, msg, false, 0);
        }
        received += (uint32_t)r;
    }
    /* Free streaming buffer before RSA-3072 signature verification. */
    free(chunk);
    err = ota_manager_finish(received, code, sizeof(code), msg, sizeof(msg));
    if (err != ESP_OK) {
        return send_error(ctx, ota_error_status(code), code[0] ? code : "OTA_VERIFY_FAILED",
                          NULL, msg, false, 0);
    }
    cJSON *data = cJSON_CreateObject();
    cJSON_AddStringToObject(data, "state", "rebooting");
    cJSON_AddStringToObject(data, "toVersion", to_version);
    esp_err_t send_err = send_ok(ctx, 202, data);
    ota_manager_reboot();
    return send_err;
}

/* ------------------------------------------------------------------------- */
/* API router                                                                */
/* ------------------------------------------------------------------------- */

static void strip_path(const char *uri, char *out, size_t out_sz)
{
    const char *q = strchr(uri, '?');
    size_t n = q ? (size_t)(q - uri) : strlen(uri);
    if (n >= out_sz) n = out_sz - 1;
    memcpy(out, uri, n);
    out[n] = '\0';
}

/* returns true if handled */
static bool route_api(req_ctx_t *ctx, const char *method)
{
    char path[256];
    strip_path(ctx->req->uri, path, sizeof(path));
    if (strncmp(path, "/api/v1/", 8) != 0) {
        send_error(ctx, 404, "NOT_FOUND", NULL, "接口不存在", false, 0);
        return true;
    }
    const char *r = path + 8; /* after /api/v1/ */

    if (strcmp(method, "GET") == 0) {
        if (strcmp(r, "auth/status") == 0) { auth_status_get(ctx); return true; }
        if (strcmp(r, "provision/status") == 0) { provision_status_get(ctx); return true; }
        if (strncmp(r, "provision/operations/", 21) == 0) {
            provision_operation_get(ctx, r + 21);
            return true;
        }
        if (strcmp(r, "wifi") == 0) { wifi_get(ctx); return true; }
        if (strcmp(r, "wifi/scan") == 0) { wifi_scan_get(ctx); return true; }
        if (strcmp(r, "tunnel/server") == 0) { tunnel_server_get(ctx); return true; }
        if (strcmp(r, "tunnel/status") == 0) { tunnel_status_get(ctx); return true; }
        if (strcmp(r, "tunnel/rules") == 0) { tunnel_rules_get(ctx); return true; }
        if (strncmp(r, "tunnel/rules/", 13) == 0) {
            char id[40]; const char *act = NULL;
            if (route_rule_id(r + 13, id, sizeof(id), &act) && act && !act[0]) {
                tunnel_rule_get(ctx, id);
            } else {
                send_error(ctx, 404, "NOT_FOUND", NULL, "接口不存在", false, 0);
            }
            return true;
        }
        if (strcmp(r, "tunnel/sessions") == 0) { tunnel_sessions_get(ctx); return true; }
        if (strcmp(r, "tunnel/stats") == 0) { tunnel_stats_get(ctx); return true; }
        if (strncmp(r, "jobs/", 5) == 0) { job_get(ctx, r + 5); return true; }
        if (strcmp(r, "tasks") == 0) { tasks_get(ctx); return true; }
        if (strncmp(r, "tasks/", 6) == 0) {
            const char *rest = r + 6;
            const char *slash = strchr(rest, '/');
            char id[40];
            if (!slash) {
                if (strlen(rest) < sizeof(id)) { strlcpy(id, rest, sizeof(id)); task_get(ctx, id); }
                else send_error(ctx, 404, "NOT_FOUND", NULL, "接口不存在", false, 0);
            } else {
                size_t n = (size_t)(slash - rest);
                if (n < sizeof(id)) {
                    memcpy(id, rest, n); id[n] = '\0';
                    if (strcmp(slash + 1, "runs") == 0) task_modify(ctx, id, "runs");
                    else send_error(ctx, 404, "NOT_FOUND", NULL, "接口不存在", false, 0);
                } else send_error(ctx, 404, "NOT_FOUND", NULL, "接口不存在", false, 0);
            }
            return true;
        }
        if (strcmp(r, "system/status") == 0) { system_status_get(ctx); return true; }
        if (strcmp(r, "system/settings") == 0) { system_settings_get(ctx); return true; }
        if (strcmp(r, "system/menu") == 0) { system_menu_get(ctx); return true; }
        if (strcmp(r, "system/led") == 0) { system_led_get(ctx); return true; }
        if (strcmp(r, "system/logs") == 0) { system_logs_get(ctx); return true; }
        if (strcmp(r, "system/backup") == 0) { system_backup_get(ctx); return true; }
        if (strcmp(r, "system/ota") == 0) { system_ota_get(ctx); return true; }
        send_error(ctx, 404, "NOT_FOUND", NULL, "接口不存在", false, 0);
        return true;
    }
    if (strcmp(method, "POST") == 0) {
        if (strcmp(r, "auth/login") == 0) { auth_login_post(ctx); return true; }
        if (strcmp(r, "auth/logout") == 0) { auth_logout_post(ctx); return true; }
        if (strcmp(r, "auth/confirm") == 0) { auth_confirm_post(ctx); return true; }
        if (strcmp(r, "provision/scan") == 0) { provision_scan_post(ctx); return true; }
        if (strcmp(r, "provision/connect") == 0) { provision_connect_post(ctx); return true; }
        if (strcmp(r, "wifi/connect") == 0) { wifi_connect_post(ctx); return true; }
        if (strcmp(r, "wifi/reconnect") == 0) { wifi_reconnect_post(ctx); return true; }
        if (strcmp(r, "wifi/forget") == 0) { wifi_forget_post(ctx); return true; }
        if (strcmp(r, "wifi/ap") == 0) { wifi_ap_post(ctx); return true; }
        if (strcmp(r, "wifi/scan") == 0) { wifi_scan_post(ctx); return true; }
        if (strcmp(r, "tunnel/server/test") == 0) { tunnel_server_test_post(ctx); return true; }
        if (strcmp(r, "tunnel/reconnect") == 0) { tunnel_reconnect_post(ctx); return true; }
        if (strcmp(r, "tunnel/confirm-network") == 0) { tunnel_confirm_network_post(ctx); return true; }
        if (strcmp(r, "tunnel/rules") == 0) { tunnel_rules_post(ctx); return true; }
        if (strncmp(r, "tunnel/rules/", 13) == 0) {
            const char *rest = r + 13;
            const char *slash = strchr(rest, '/');
            if (slash) {
                char id[40];
                size_t n = (size_t)(slash - rest);
                if (n < sizeof(id)) {
                    memcpy(id, rest, n); id[n] = '\0';
                    const char *act = slash + 1;
                    if (strcmp(act, "enable") == 0) tunnel_rule_enable_disable(ctx, id, true);
                    else if (strcmp(act, "disable") == 0) tunnel_rule_enable_disable(ctx, id, false);
                    else if (strcmp(act, "retry") == 0) tunnel_rule_retry_post(ctx, id);
                    else if (strcmp(act, "test") == 0) tunnel_rule_test_post(ctx, id);
                    else send_error(ctx, 404, "NOT_FOUND", NULL, "接口不存在", false, 0);
                    return true;
                }
            }
            send_error(ctx, 404, "NOT_FOUND", NULL, "接口不存在", false, 0);
            return true;
        }
        if (strcmp(r, "tools/diagnostics") == 0) { diagnostics_post(ctx); return true; }
        if (strcmp(r, "tasks") == 0) { task_create_or_replace(ctx, "", false); return true; }
        if (strncmp(r, "tasks/", 6) == 0) {
            const char *rest = r + 6;
            const char *slash = strchr(rest, '/');
            if (slash) {
                char id[40];
                size_t n = (size_t)(slash - rest);
                if (n < sizeof(id)) {
                    memcpy(id, rest, n); id[n] = '\0';
                    task_modify(ctx, id, slash + 1);
                    return true;
                }
            }
            send_error(ctx, 404, "NOT_FOUND", NULL, "接口不存在", false, 0);
            return true;
        }
        if (strcmp(r, "system/time/sync") == 0) { system_time_sync_post(ctx); return true; }
        if (strcmp(r, "system/selftest") == 0) { system_selftest_post(ctx); return true; }
        if (strcmp(r, "system/restore") == 0) { system_restore_post(ctx); return true; }
        if (strcmp(r, "system/reboot") == 0) { system_reboot_post(ctx); return true; }
        if (strcmp(r, "system/reset") == 0) { system_reset_post(ctx); return true; }
        if (strcmp(r, "system/ota") == 0) { system_ota_post(ctx); return true; }
        /* generic POST helpers that use require_auth internally */
        send_error(ctx, 404, "NOT_FOUND", NULL, "接口不存在", false, 0);
        return true;
    }
    if (strcmp(method, "PUT") == 0) {
        if (strcmp(r, "auth/password") == 0) { auth_password_put(ctx); return true; }
        if (strcmp(r, "tunnel/server") == 0) { tunnel_server_put(ctx); return true; }
        if (strncmp(r, "tunnel/rules/", 13) == 0) {
            char id[40]; const char *act = NULL;
            if (route_rule_id(r + 13, id, sizeof(id), &act) && act && !act[0]) {
                tunnel_rule_put(ctx, id);
            } else send_error(ctx, 404, "NOT_FOUND", NULL, "接口不存在", false, 0);
            return true;
        }
        if (strncmp(r, "tasks/", 6) == 0) {
            task_create_or_replace(ctx, r + 6, true);
            return true;
        }
        if (strcmp(r, "system/settings") == 0) { system_settings_put(ctx); return true; }
        if (strcmp(r, "system/menu") == 0) { system_menu_put(ctx); return true; }
        if (strcmp(r, "system/led") == 0) { system_led_put(ctx); return true; }
        send_error(ctx, 404, "NOT_FOUND", NULL, "接口不存在", false, 0);
        return true;
    }
    if (strcmp(method, "DELETE") == 0) {
        if (strncmp(r, "tunnel/rules/", 13) == 0) {
            tunnel_rule_delete(ctx, r + 13);
            return true;
        }
        if (strncmp(r, "tunnel/sessions/", 16) == 0) {
            tunnel_session_delete(ctx, r + 16);
            return true;
        }
        if (strncmp(r, "jobs/", 5) == 0) { job_delete(ctx, r + 5); return true; }
        if (strncmp(r, "tasks/", 6) == 0) { task_delete(ctx, r + 6); return true; }
        send_error(ctx, 404, "NOT_FOUND", NULL, "接口不存在", false, 0);
        return true;
    }
    send_error(ctx, 405, "METHOD_NOT_ALLOWED", NULL, "方法不允许", false, 0);
    return true;
}

/* ------------------------------------------------------------------------- */
/* HTTP handlers                                                             */
/* ------------------------------------------------------------------------- */

static esp_err_t api_handler(httpd_req_t *req, const char *method)
{
    req_ctx_t ctx;
    init_ctx(&ctx, req, strcmp(method, "GET") == 0);
    route_api(&ctx, method);
    return ESP_OK;
}

static esp_err_t api_get(httpd_req_t *req) { return api_handler(req, "GET"); }
static esp_err_t api_post(httpd_req_t *req) { return api_handler(req, "POST"); }
static esp_err_t api_put(httpd_req_t *req) { return api_handler(req, "PUT"); }
static esp_err_t api_delete(httpd_req_t *req) { return api_handler(req, "DELETE"); }

static esp_err_t legacy_api_handler(httpd_req_t *req)
{
    req_ctx_t ctx;
    init_ctx(&ctx, req, false);
    return send_error(&ctx, 404, "NOT_FOUND", NULL, "接口已移除或不存在", false, 0);
}

/* ------------------------------------------------------------------------- */
/* Server start / self-check                                                 */
/* ------------------------------------------------------------------------- */

bool web_server_running(void)
{
    return s_server != NULL;
}

typedef struct {
    esp_err_t (*handler)(httpd_req_t *);
    bool loopback_only;
} route_entry_t;

static route_entry_t s_routes[32];
static int s_route_count;

static bool local_peer_allowed(httpd_req_t *req)
{
    int fd = httpd_req_to_sockfd(req);
    if (fd < 0) return false;
    struct sockaddr_in peer;
    memset(&peer, 0, sizeof(peer));
    socklen_t plen = sizeof(peer);
    if (getpeername(fd, (struct sockaddr *)&peer, &plen) != 0 || peer.sin_family != AF_INET) {
        return false;
    }
    uint32_t ip = ntohl(peer.sin_addr.s_addr);
    if ((ip >> 24) == 127) return true;
    char peer_ip[16];
    snprintf(peer_ip, sizeof(peer_ip), "%u.%u.%u.%u",
             (unsigned)((ip >> 24) & 0xFF), (unsigned)((ip >> 16) & 0xFF),
             (unsigned)((ip >> 8) & 0xFF), (unsigned)(ip & 0xFF));
    char sta_ip[16] = {0};
    return wifi_mgr_get_sta_info(sta_ip, sizeof(sta_ip), NULL, 0) &&
           sta_ip[0] && strcmp(peer_ip, sta_ip) == 0;
}

static esp_err_t route_dispatch(httpd_req_t *req)
{
    route_entry_t *e = (route_entry_t *)req->user_ctx;
    if (!e || !e->handler) return ESP_ERR_NOT_FOUND;
    if (e->loopback_only && !local_peer_allowed(req)) {
        httpd_resp_send_err(req, HTTPD_403_FORBIDDEN, "forbidden");
        return ESP_OK;
    }
    return e->handler(req);
}

static esp_err_t register_route(httpd_handle_t server, const char *uri, httpd_method_t method,
                                esp_err_t (*handler)(httpd_req_t *), bool loopback_only)
{
    if (s_route_count >= (int)(sizeof(s_routes) / sizeof(s_routes[0]))) return ESP_ERR_NO_MEM;
    route_entry_t *e = &s_routes[s_route_count++];
    e->handler = handler;
    e->loopback_only = loopback_only;
    httpd_uri_t u = {
        .uri = uri,
        .method = method,
        .handler = route_dispatch,
        .user_ctx = e,
    };
    return httpd_register_uri_handler(server, &u);
}

static esp_err_t register_all_routes(httpd_handle_t server, bool loopback_only)
{
    static const struct {
        const char *uri;
        httpd_method_t method;
        esp_err_t (*handler)(httpd_req_t *);
    } routes[] = {
        { "/", HTTP_GET, root_get },
        { "/setup", HTTP_GET, setup_page_get },
        { "/login", HTTP_GET, login_page_get },
        { "/admin", HTTP_GET, admin_page_get },
        { "/assets/*", HTTP_GET, assets_get },
        { "/api/v1/*", HTTP_GET, api_get },
        { "/api/v1/*", HTTP_POST, api_post },
        { "/api/v1/*", HTTP_PUT, api_put },
        { "/api/v1/*", HTTP_DELETE, api_delete },
        { "/api/*", HTTP_GET, legacy_api_handler },
        { "/api/*", HTTP_POST, legacy_api_handler },
        { "/api/*", HTTP_PUT, legacy_api_handler },
        { "/api/*", HTTP_DELETE, legacy_api_handler },
    };
    for (size_t i = 0; i < sizeof(routes) / sizeof(routes[0]); i++) {
        esp_err_t err = register_route(server, routes[i].uri, routes[i].method,
                                       routes[i].handler, loopback_only);
        if (err != ESP_OK) {
            ESP_LOGE(TAG, "register %s failed: %s", routes[i].uri, esp_err_to_name(err));
            return err;
        }
    }
    return ESP_OK;
}

esp_err_t web_server_start(void)
{
    if (s_server) return ESP_OK;
    size_t cert_len = 0, key_len = 0;
    const char *cert = device_identity_cert_pem(&cert_len);
    const char *key = device_identity_key_pem(&key_len);
    if (!cert || cert_len == 0 || !key || key_len == 0) {
        ESP_LOGE(TAG, "management certificate unavailable");
        return ESP_ERR_INVALID_STATE;
    }
    httpd_ssl_config_t cfg = HTTPD_SSL_CONFIG_DEFAULT();
    cfg.httpd.max_open_sockets = YB_BOARD_MAX_HTTP_SOCKETS;
    cfg.httpd.lru_purge_enable = true;
    cfg.httpd.max_uri_handlers = 28;
    cfg.httpd.max_resp_headers = 12;
    cfg.httpd.stack_size = 10240;
    cfg.httpd.task_priority = 5;
    cfg.httpd.recv_wait_timeout = 5;
    cfg.httpd.send_wait_timeout = 10;
    cfg.httpd.backlog_conn = 4;
    cfg.httpd.uri_match_fn = httpd_uri_match_wildcard;
    cfg.servercert = (const uint8_t *)cert;
    cfg.servercert_len = cert_len + 1;
    cfg.prvtkey_pem = (const uint8_t *)key;
    cfg.prvtkey_len = key_len + 1;
    cfg.transport_mode = HTTPD_SSL_TRANSPORT_SECURE;
    cfg.port_secure = 443;
    cfg.tls_handshake_timeout_ms = 5000;

    esp_err_t err = httpd_ssl_start(&s_server, &cfg);
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "httpd_ssl_start failed: %s", esp_err_to_name(err));
        s_server = NULL;
        return err;
    }
    err = register_all_routes(s_server, false);
    if (err != ESP_OK) {
        httpd_ssl_stop(s_server);
        s_server = NULL;
        return err;
    }
    /* httpd_ssl_start() copied both PEM buffers; release the boot copies. */
    device_identity_release_pem();
    ESP_LOGI(TAG, "HTTPS server started on port 443 (max sockets %d)", YB_BOARD_MAX_HTTP_SOCKETS);

    /* Loopback/self-only plain HTTP listener used when a tunnel rule exposes
     * this management UI. Avoids a second TLS handshake per proxied request. */
    if (!s_local_server) {
        httpd_config_t lcfg = HTTPD_DEFAULT_CONFIG();
        lcfg.server_port = YB_MGMT_LOCAL_HTTP_PORT;
        lcfg.ctrl_port = ESP_HTTPD_DEF_CTRL_PORT + 2;
        lcfg.max_open_sockets = 2;
        lcfg.lru_purge_enable = true;
        lcfg.max_uri_handlers = 28;
        lcfg.max_resp_headers = 12;
        lcfg.stack_size = 10240;
        lcfg.task_priority = 5;
        lcfg.recv_wait_timeout = 5;
        lcfg.send_wait_timeout = 10;
        lcfg.backlog_conn = 4;
        lcfg.uri_match_fn = httpd_uri_match_wildcard;
        esp_err_t lerr = httpd_start(&s_local_server, &lcfg);
        if (lerr == ESP_OK) {
            lerr = register_all_routes(s_local_server, true);
            if (lerr != ESP_OK) {
                httpd_stop(s_local_server);
                s_local_server = NULL;
            }
        }
        if (lerr != ESP_OK) {
            ESP_LOGW(TAG, "local management HTTP listener unavailable: %s", esp_err_to_name(lerr));
            s_local_server = NULL;
        } else {
            ESP_LOGI(TAG, "local management HTTP listener on port %d", YB_MGMT_LOCAL_HTTP_PORT);
        }
    }
    return ESP_OK;
}
