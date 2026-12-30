#include "config_store.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "board_config.h"
#include "yb_protocol.h"

/* ------------------------------------------------------------------------- */
/* Built-in menu table                                                       */
/* ------------------------------------------------------------------------- */

static const config_menu_item_t s_menu_items[] = {
    { "/overview", "运行概览", "/", false, true },
    { "/wifi", "Wi-Fi 管理", "/", true, false },
    { "/wifi/connection", "网络连接", "/wifi", false, false },
    { "/wifi/hotspot", "配网热点", "/wifi", false, false },
    { "/tunnel", "内网穿透", "/", true, false },
    { "/tunnel/server", "服务器配置", "/tunnel", false, false },
    { "/tunnel/rules", "映射规则", "/tunnel", false, false },
    { "/tunnel/sessions", "会话与流量", "/tunnel", false, false },
    { "/tools", "工具", "/", true, false },
    { "/tools/wifi", "Wi-Fi 分析", "/tools", false, false },
    { "/tools/diagnostics", "网络诊断", "/tools", false, false },
    { "/tools/tasks", "定时任务", "/tools", false, false },
    { "/system", "系统管理", "/", true, true },
    { "/system/device", "设备信息", "/system", false, false },
    { "/system/settings", "基本设置", "/system", false, false },
    { "/system/menu", "菜单配置", "/system", false, true },
    { "/system/account", "账户安全", "/system", false, true },
    { "/system/logs", "运行日志", "/system", false, false },
    { "/system/ota", "固件升级", "/system", false, true },
    { "/system/maintenance", "备份与维护", "/system", false, false },
};

const config_menu_item_t *config_menu_items(size_t *count)
{
    if (count) *count = sizeof(s_menu_items) / sizeof(s_menu_items[0]);
    return s_menu_items;
}

static const config_menu_item_t *find_menu_item(const char *id)
{
    if (!id) return NULL;
    for (size_t i = 0; i < sizeof(s_menu_items) / sizeof(s_menu_items[0]); i++) {
        if (strcmp(s_menu_items[i].id, id) == 0) return &s_menu_items[i];
    }
    return NULL;
}

/* ------------------------------------------------------------------------- */
/* Generic JSON helpers                                                      */
/* ------------------------------------------------------------------------- */

static bool only_fields(const cJSON *o, const char *const *allowed, size_t n, char *bad, size_t bad_sz)
{
    if (!o || !cJSON_IsObject(o)) return false;
    for (const cJSON *c = o->child; c; c = c->next) {
        bool ok = false;
        for (size_t i = 0; i < n; i++) {
            if (strcmp(c->string, allowed[i]) == 0) {
                ok = true;
                break;
            }
        }
        if (!ok) {
            if (bad && bad_sz) strlcpy(bad, c->string ? c->string : "?", bad_sz);
            return false;
        }
    }
    return true;
}

static bool get_int(const cJSON *o, const char *name, long long lo, long long hi, long long *out)
{
    const cJSON *it = cJSON_GetObjectItemCaseSensitive(o, name);
    if (!it || !cJSON_IsNumber(it)) return false;
    double d = it->valuedouble;
    if (!(d >= (double)lo && d <= (double)hi)) return false;
    long long v = (long long)d;
    if ((double)v != d) return false;
    if (out) *out = v;
    return true;
}

static const char *get_str_p(const cJSON *o, const char *name, bool *present)
{
    const cJSON *it = cJSON_GetObjectItemCaseSensitive(o, name);
    if (present) *present = (it != NULL);
    if (!it || !cJSON_IsString(it) || !it->valuestring) return NULL;
    return it->valuestring;
}

static const char *get_str_2(const cJSON *o, const char *name)
{
    return get_str_p(o, name, NULL);
}

#define GET_STR_PICK(_1, _2, _3, NAME, ...) NAME
#define get_str(...) GET_STR_PICK(__VA_ARGS__, get_str_p, get_str_2)(__VA_ARGS__)

static bool get_bool(const cJSON *o, const char *name, bool *out, bool *present)
{
    const cJSON *it = cJSON_GetObjectItemCaseSensitive(o, name);
    if (present) *present = (it != NULL);
    if (!it || !cJSON_IsBool(it)) return false;
    *out = cJSON_IsTrue(it);
    return true;
}

static bool utf8_len_valid(const char *s, size_t min_len, size_t max_len)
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

/* ------------------------------------------------------------------------- */
/* IP / host helpers                                                         */
/* ------------------------------------------------------------------------- */

bool config_host_is_ipv4(const char *s)
{
    return s && yb_valid_ipv4(s);
}

bool config_validate_hostname(const char *s)
{
    if (!s) return false;
    size_t n = strlen(s);
    if (n < 1 || n > 253) return false;
    if (s[0] == '.' || s[n - 1] == '.') return false;
    size_t label_len = 0;
    bool label_has_alpha = false;
    for (size_t i = 0; i < n; i++) {
        char c = s[i];
        if (c == '.') {
            if (label_len == 0 || label_len > 63) return false;
            if (s[i - 1] == '-') return false;
            label_len = 0;
            label_has_alpha = false;
            continue;
        }
        bool alnum = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9');
        if (!alnum && c != '-') return false;
        if (c >= 'a' && c <= 'z') label_has_alpha = true;
        if (c >= 'A' && c <= 'Z') label_has_alpha = true;
        if (c == '-' && label_len == 0) return false;
        label_len++;
        if (label_len > 63) return false;
    }
    if (label_len == 0 || label_len > 63) return false;
    if (s[n - 1] == '-') return false;
    /* Reject all-numeric dotted quad that is not a valid IPv4 (e.g. 999.1.1.1). */
    bool all_digits_dots = true;
    for (size_t i = 0; i < n; i++) {
        if (!((s[i] >= '0' && s[i] <= '9') || s[i] == '.')) {
            all_digits_dots = false;
            break;
        }
    }
    if (all_digits_dots && !yb_valid_ipv4(s)) return false;
    (void)label_has_alpha;
    return true;
}

bool config_validate_host_or_ipv4(const char *s)
{
    if (!s || !s[0]) return false;
    if (config_host_is_ipv4(s)) return true;
    return config_validate_hostname(s);
}

static uint32_t ip_to_u32(const char *s)
{
    unsigned a = 0, b = 0, c = 0, d = 0;
    if (sscanf(s, "%u.%u.%u.%u", &a, &b, &c, &d) != 4) return 0;
    return (a << 24) | (b << 16) | (c << 8) | d;
}

bool config_normalize_cidr(const char *in, char out[20])
{
    if (!in || !out) return false;
    if (yb_valid_ipv4(in)) {
        snprintf(out, 20, "%s/32", in);
        return true;
    }
    if (yb_valid_cidr_v4(in)) {
        strlcpy(out, in, 20);
        return true;
    }
    return false;
}

static int cidr_prefix(const char *cidr)
{
    const char *slash = strchr(cidr, '/');
    if (!slash) return -1;
    return atoi(slash + 1);
}

bool config_ipv4_in_cidr(const char *ip, const char *cidr)
{
    if (!ip || !cidr || !yb_valid_ipv4(ip) || !yb_valid_cidr_v4(cidr)) return false;
    int prefix = cidr_prefix(cidr);
    uint32_t addr = ip_to_u32(ip);
    uint32_t net = ip_to_u32(cidr);
    if (prefix <= 0) return true;
    uint32_t mask = 0xFFFFFFFFu << (32 - prefix);
    return (addr & mask) == net;
}

bool config_ipv4_private(const char *ip)
{
    if (!ip || !yb_valid_ipv4(ip)) return false;
    uint32_t a = ip_to_u32(ip);
    if ((a & 0xFF000000u) == 0x0A000000u) return true;        /* 10/8 */
    if ((a & 0xFFF00000u) == 0xAC100000u) return true;        /* 172.16/12 */
    if ((a & 0xFFFF0000u) == 0xC0A80000u) return true;        /* 192.168/16 */
    return false;
}

/* ------------------------------------------------------------------------- */
/* Settings                                                                  */
/* ------------------------------------------------------------------------- */

bool config_validate_settings(const cJSON *settings, char *field, size_t field_sz,
                              char *msg, size_t msg_sz)
{
    if (field && field_sz) field[0] = '\0';
    if (msg && msg_sz) msg[0] = '\0';
    static const char *const fields[] = { "deviceName", "utcOffsetMin", "ntpServers", "logLevel" };
    char bad[32] = {0};
    if (!only_fields(settings, fields, 4, bad, sizeof(bad))) {
        if (field && field_sz) strlcpy(field, bad[0] ? bad : "settings", field_sz);
        if (msg && msg_sz) strlcpy(msg, "包含未知字段", msg_sz);
        return false;
    }
    bool present = false;
    const char *name = get_str(settings, "deviceName", &present);
    if (!present || !name || !utf8_len_valid(name, 1, 32)) {
        if (field && field_sz) strlcpy(field, "deviceName", field_sz);
        if (msg && msg_sz) strlcpy(msg, "设备名需为 1～32 字节 UTF-8 文本", msg_sz);
        return false;
    }
    long long off = 0;
    if (!get_int(settings, "utcOffsetMin", -720, 840, &off) || (off % 15) != 0) {
        if (field && field_sz) strlcpy(field, "utcOffsetMin", field_sz);
        if (msg && msg_sz) strlcpy(msg, "UTC 偏移需为 -720～840 且为 15 的倍数", msg_sz);
        return false;
    }
    const cJSON *servers = cJSON_GetObjectItemCaseSensitive(settings, "ntpServers");
    if (!servers || !cJSON_IsArray(servers)) {
        if (field && field_sz) strlcpy(field, "ntpServers", field_sz);
        if (msg && msg_sz) strlcpy(msg, "NTP 服务器需为数组", msg_sz);
        return false;
    }
    int n = cJSON_GetArraySize(servers);
    if (n < 1 || n > 3) {
        if (field && field_sz) strlcpy(field, "ntpServers", field_sz);
        if (msg && msg_sz) strlcpy(msg, "NTP 服务器需为 1～3 个", msg_sz);
        return false;
    }
    int idx = 0;
    for (const cJSON *it = servers->child; it; it = it->next, idx++) {
        if (!cJSON_IsString(it) || !it->valuestring ||
            strlen(it->valuestring) > 253 || !config_validate_host_or_ipv4(it->valuestring)) {
            if (field && field_sz) snprintf(field, field_sz, "ntpServers[%d]", idx);
            if (msg && msg_sz) strlcpy(msg, "NTP 主机名或 IPv4 无效", msg_sz);
            return false;
        }
    }
    const char *lvl = get_str(settings, "logLevel", &present);
    if (!present || !lvl ||
        (strcmp(lvl, "error") != 0 && strcmp(lvl, "warn") != 0 &&
         strcmp(lvl, "info") != 0 && strcmp(lvl, "debug") != 0)) {
        if (field && field_sz) strlcpy(field, "logLevel", field_sz);
        if (msg && msg_sz) strlcpy(msg, "日志级别需为 error/warn/info/debug", msg_sz);
        return false;
    }
    return true;
}

/* ------------------------------------------------------------------------- */
/* Menu                                                                      */
/* ------------------------------------------------------------------------- */

static bool menu_item_visible(const char *id, const cJSON *hidden)
{
    const config_menu_item_t *item = find_menu_item(id);
    if (!item) return false;
    for (const cJSON *h = hidden ? hidden->child : NULL; h; h = h->next) {
        if (!cJSON_IsString(h)) continue;
        if (strcmp(h->valuestring, id) == 0) return false;
        if (!item->is_group && strcmp(h->valuestring, item->parent) == 0) return false;
    }
    return true;
}

bool config_validate_menu(const cJSON *menu, char *field, size_t field_sz,
                          char *msg, size_t msg_sz)
{
    if (field && field_sz) field[0] = '\0';
    if (msg && msg_sz) msg[0] = '\0';
    static const char *const fields[] = { "home", "hidden", "order" };
    char bad[64] = {0};
    if (!only_fields(menu, fields, 3, bad, sizeof(bad))) {
        if (field && field_sz) strlcpy(field, bad[0] ? bad : "menu", field_sz);
        if (msg && msg_sz) strlcpy(msg, "菜单配置包含未知字段", msg_sz);
        return false;
    }
    bool present = false;
    const char *home = get_str(menu, "home", &present);
    if (!present || !home) {
        if (field && field_sz) strlcpy(field, "home", field_sz);
        if (msg && msg_sz) strlcpy(msg, "默认页无效", msg_sz);
        return false;
    }
    const cJSON *hidden = cJSON_GetObjectItemCaseSensitive(menu, "hidden");
    if (!hidden || !cJSON_IsArray(hidden)) {
        if (field && field_sz) strlcpy(field, "hidden", field_sz);
        if (msg && msg_sz) strlcpy(msg, "hidden 需为数组", msg_sz);
        return false;
    }
    /* validate hidden entries */
    int hi = 0;
    for (const cJSON *h = hidden->child; h; h = h->next, hi++) {
        if (!cJSON_IsString(h) || !h->valuestring) {
            if (field && field_sz) snprintf(field, field_sz, "hidden[%d]", hi);
            if (msg && msg_sz) strlcpy(msg, "隐藏项必须为字符串", msg_sz);
            return false;
        }
        const config_menu_item_t *item = find_menu_item(h->valuestring);
        if (!item) {
            if (field && field_sz) snprintf(field, field_sz, "hidden[%d]", hi);
            if (msg && msg_sz) strlcpy(msg, "隐藏项不是已知页面", msg_sz);
            return false;
        }
        if (item->fixed_visible) {
            if (field && field_sz) snprintf(field, field_sz, "hidden[%d]", hi);
            if (msg && msg_sz) strlcpy(msg, "固定入口不可隐藏", msg_sz);
            return false;
        }
        for (const cJSON *h2 = hidden->child; h2 != h; h2 = h2->next) {
            if (cJSON_IsString(h2) && strcmp(h2->valuestring, h->valuestring) == 0) {
                if (field && field_sz) snprintf(field, field_sz, "hidden[%d]", hi);
                if (msg && msg_sz) strlcpy(msg, "隐藏项重复", msg_sz);
                return false;
            }
        }
    }
    const config_menu_item_t *home_item = find_menu_item(home);
    if (!home_item || home_item->is_group) {
        if (field && field_sz) strlcpy(field, "home", field_sz);
        if (msg && msg_sz) strlcpy(msg, "默认页必须是页面路径", msg_sz);
        return false;
    }
    if (!menu_item_visible(home, hidden)) {
        if (field && field_sz) strlcpy(field, "home", field_sz);
        if (msg && msg_sz) strlcpy(msg, "默认页不可处于隐藏状态", msg_sz);
        return false;
    }

    const cJSON *order = cJSON_GetObjectItemCaseSensitive(menu, "order");
    if (!order || !cJSON_IsObject(order)) {
        if (field && field_sz) strlcpy(field, "order", field_sz);
        if (msg && msg_sz) strlcpy(msg, "order 需为对象", msg_sz);
        return false;
    }
    for (const cJSON *entry = order->child; entry; entry = entry->next) {
        const char *parent_id = entry->string;
        const config_menu_item_t *parent = NULL;
        if (strcmp(parent_id, "/") == 0) {
            parent = NULL;
        } else {
            parent = find_menu_item(parent_id);
            if (!parent || !parent->is_group) {
                if (field && field_sz) snprintf(field, field_sz, "order.%s", parent_id);
                if (msg && msg_sz) strlcpy(msg, "order 的父路径必须为分组", msg_sz);
                return false;
            }
        }
        if (!cJSON_IsArray(entry)) {
            if (field && field_sz) snprintf(field, field_sz, "order.%s", parent_id);
            if (msg && msg_sz) strlcpy(msg, "order 项需为数组", msg_sz);
            return false;
        }
        int idx = 0;
        for (const cJSON *el = entry->child; el; el = el->next, idx++) {
            if (!cJSON_IsString(el) || !el->valuestring) {
                if (field && field_sz) snprintf(field, field_sz, "order.%s[%d]", parent_id, idx);
                if (msg && msg_sz) strlcpy(msg, "排序项必须为字符串", msg_sz);
                return false;
            }
            const config_menu_item_t *child = find_menu_item(el->valuestring);
            const char *expected_parent = parent ? parent->id : "/";
            if (!child || strcmp(child->parent, expected_parent) != 0) {
                if (field && field_sz) snprintf(field, field_sz, "order.%s[%d]", parent_id, idx);
                if (msg && msg_sz) strlcpy(msg, "排序项不属于该父级", msg_sz);
                return false;
            }
            for (const cJSON *el2 = entry->child; el2 != el; el2 = el2->next) {
                if (cJSON_IsString(el2) && strcmp(el2->valuestring, el->valuestring) == 0) {
                    if (field && field_sz) snprintf(field, field_sz, "order.%s[%d]", parent_id, idx);
                    if (msg && msg_sz) strlcpy(msg, "排序项重复", msg_sz);
                    return false;
                }
            }
            /* ensure child not listed in another parent's order array */
            for (const cJSON *other = order->child; other != entry; other = other->next) {
                if (!cJSON_IsArray(other)) continue;
                for (const cJSON *o2 = other->child; o2; o2 = o2->next) {
                    if (cJSON_IsString(o2) && strcmp(o2->valuestring, el->valuestring) == 0) {
                        if (field && field_sz) snprintf(field, field_sz, "order.%s[%d]", parent_id, idx);
                        if (msg && msg_sz) strlcpy(msg, "排序项不能跨父级出现", msg_sz);
                        return false;
                    }
                }
            }
        }
    }
    return true;
}

/* ------------------------------------------------------------------------- */
/* Tunnel server                                                             */
/* ------------------------------------------------------------------------- */

static void set_err(char *field, size_t fsz, char *msg, size_t msz,
                    char *code, size_t csz, const char *fc, const char *m, const char *c)
{
    if (field && fsz) strlcpy(field, fc, fsz);
    if (msg && msz) strlcpy(msg, m, msz);
    if (code && csz) strlcpy(code, c, csz);
}

bool config_validate_subdomain(const char *s)
{
    if (!s || s[0] == '\0') return true;
    return yb_valid_subdomain_label(s);
}

bool config_validate_tls_name(const char *s)
{
    if (!s || s[0] == '\0') return true;
    return yb_valid_tls_name(s);
}

void config_normalize_tunnel(cJSON *tunnel)
{
    if (!tunnel || !cJSON_IsObject(tunnel)) return;
    if (!cJSON_GetObjectItemCaseSensitive(tunnel, "enabled"))
        cJSON_AddBoolToObject(tunnel, "enabled", false);
    /* Access endpoint is fixed; normalize/override legacy fields. */
    if (cJSON_GetObjectItemCaseSensitive(tunnel, "host"))
        cJSON_ReplaceItemInObjectCaseSensitive(tunnel, "host", cJSON_CreateString(YB_TUNNEL_SERVER_HOST));
    else
        cJSON_AddStringToObject(tunnel, "host", YB_TUNNEL_SERVER_HOST);
    if (cJSON_GetObjectItemCaseSensitive(tunnel, "port"))
        cJSON_ReplaceItemInObjectCaseSensitive(tunnel, "port", cJSON_CreateNumber(YB_TUNNEL_SERVER_PORT));
    else
        cJSON_AddNumberToObject(tunnel, "port", YB_TUNNEL_SERVER_PORT);
    if (cJSON_GetObjectItemCaseSensitive(tunnel, "tlsServerName"))
        cJSON_ReplaceItemInObjectCaseSensitive(tunnel, "tlsServerName", cJSON_CreateString(YB_TUNNEL_SERVER_TLS_NAME));
    else
        cJSON_AddStringToObject(tunnel, "tlsServerName", YB_TUNNEL_SERVER_TLS_NAME);
    if (cJSON_GetObjectItemCaseSensitive(tunnel, "deviceId"))
        cJSON_ReplaceItemInObjectCaseSensitive(tunnel, "deviceId", cJSON_CreateString(""));
    else
        cJSON_AddStringToObject(tunnel, "deviceId", "");
    if (!cJSON_GetObjectItemCaseSensitive(tunnel, "maxSessions"))
        cJSON_AddNumberToObject(tunnel, "maxSessions", YB_BOARD_MAX_SESSIONS);
    if (!cJSON_GetObjectItemCaseSensitive(tunnel, "extraTargetCidrs"))
        cJSON_AddItemToObject(tunnel, "extraTargetCidrs", cJSON_CreateArray());
    if (!cJSON_GetObjectItemCaseSensitive(tunnel, "boundProfileId"))
        cJSON_AddStringToObject(tunnel, "boundProfileId", "");
    if (!cJSON_GetObjectItemCaseSensitive(tunnel, "boundPrefix"))
        cJSON_AddStringToObject(tunnel, "boundPrefix", "");
    if (!cJSON_GetObjectItemCaseSensitive(tunnel, "bindReviewRequired"))
        cJSON_AddBoolToObject(tunnel, "bindReviewRequired", false);
    cJSON *arr = cJSON_GetObjectItemCaseSensitive(tunnel, "extraTargetCidrs");
    if (arr && cJSON_IsArray(arr)) {
        cJSON *norm = cJSON_CreateArray();
        if (!norm) return;
        for (cJSON *it = arr->child; it; it = it->next) {
            if (cJSON_IsString(it) && it->valuestring) {
                char buf[20];
                if (config_normalize_cidr(it->valuestring, buf)) {
                    cJSON_AddItemToArray(norm, cJSON_CreateString(buf));
                    continue;
                }
            }
            cJSON_AddItemToArray(norm, cJSON_CreateString(cJSON_IsString(it) ? it->valuestring : ""));
        }
        cJSON_ReplaceItemInObjectCaseSensitive(tunnel, "extraTargetCidrs", norm);
    }
}

bool config_validate_tunnel_server(const cJSON *tunnel, char *code, size_t code_sz,
                                   char *field, size_t field_sz, char *msg, size_t msg_sz)
{
    if (field && field_sz) field[0] = '\0';
    if (msg && msg_sz) msg[0] = '\0';
    if (code && code_sz) strlcpy(code, "VALIDATION_FAILED", code_sz);
    static const char *const fields[] = {
        "enabled", "host", "port", "tlsServerName", "deviceId", "maxSessions",
        "extraTargetCidrs", "boundProfileId", "boundPrefix", "bindReviewRequired",
    };
    char bad[32] = {0};
    if (!only_fields(tunnel, fields, 10, bad, sizeof(bad))) {
        set_err(field, field_sz, msg, msg_sz, code, code_sz,
                bad[0] ? bad : "tunnel", "服务器配置包含未知字段", "VALIDATION_FAILED");
        return false;
    }
    bool enabled = false;
    if (!get_bool(tunnel, "enabled", &enabled, NULL)) {
        set_err(field, field_sz, msg, msg_sz, code, code_sz,
                "enabled", "enabled 必须为布尔值", "VALIDATION_FAILED");
        return false;
    }
    bool present = false;
    const char *host = get_str(tunnel, "host", &present);
    if (!present || !host) {
        set_err(field, field_sz, msg, msg_sz, code, code_sz,
                "host", "服务器主机名或 IPv4 无效", "VALIDATION_FAILED");
        return false;
    }
    if (strcmp(host, YB_TUNNEL_SERVER_HOST) != 0) {
        set_err(field, field_sz, msg, msg_sz, code, code_sz,
                "host", "接入地址固定为 link.pubapp.dev，不可修改", "VALIDATION_FAILED");
        return false;
    }
    long long port = 0;
    if (!get_int(tunnel, "port", 1, 65535, &port)) {
        set_err(field, field_sz, msg, msg_sz, code, code_sz,
                "port", "接入端口需为 1～65535", "VALIDATION_FAILED");
        return false;
    }
    if (port != (long long)YB_TUNNEL_SERVER_PORT) {
        set_err(field, field_sz, msg, msg_sz, code, code_sz,
                "port", "接入端口固定为 7443，不可修改", "VALIDATION_FAILED");
        return false;
    }
    const char *tls_name = get_str(tunnel, "tlsServerName", &present);
    if (!present || !tls_name) {
        set_err(field, field_sz, msg, msg_sz, code, code_sz,
                "tlsServerName", "TLS 域名无效", "VALIDATION_FAILED");
        return false;
    }
    if (strcmp(tls_name, YB_TUNNEL_SERVER_TLS_NAME) != 0) {
        set_err(field, field_sz, msg, msg_sz, code, code_sz,
                "tlsServerName", "TLS 证书校验名固定为 link.pubapp.dev，不可修改", "VALIDATION_FAILED");
        return false;
    }
    const char *devid = get_str(tunnel, "deviceId", &present);
    if (!present || !devid || devid[0] != '\0') {
        set_err(field, field_sz, msg, msg_sz, code, code_sz,
                "deviceId", "设备 ID 由固件自动生成，不可手填", "VALIDATION_FAILED");
        return false;
    }
    (void)enabled;
    long long max_sessions = 0;
    if (!get_int(tunnel, "maxSessions", 1, YB_BOARD_MAX_SESSIONS, &max_sessions)) {
        set_err(field, field_sz, msg, msg_sz, code, code_sz,
                "maxSessions", "最大并发会话数超出板卡上限", "VALIDATION_FAILED");
        return false;
    }
    const cJSON *extra = cJSON_GetObjectItemCaseSensitive(tunnel, "extraTargetCidrs");
    if (!extra || !cJSON_IsArray(extra)) {
        set_err(field, field_sz, msg, msg_sz, code, code_sz,
                "extraTargetCidrs", "额外授权网段需为数组", "VALIDATION_FAILED");
        return false;
    }
    int ec = cJSON_GetArraySize(extra);
    if (ec > 4) {
        set_err(field, field_sz, msg, msg_sz, code, code_sz,
                "extraTargetCidrs", "额外授权网段最多 4 段", "VALIDATION_FAILED");
        return false;
    }
    int ei = 0;
    for (const cJSON *it = extra->child; it; it = it->next, ei++) {
        if (!cJSON_IsString(it) || !it->valuestring || !yb_valid_cidr_v4(it->valuestring)) {
            set_err(field, field_sz, msg, msg_sz, code, code_sz,
                    "extraTargetCidrs", "额外授权网段格式无效", "VALIDATION_FAILED");
            return false;
        }
        int prefix = cidr_prefix(it->valuestring);
        char net_ip[20];
        const char *slash = strchr(it->valuestring, '/');
        if (!slash || prefix < 1 || (size_t)(slash - it->valuestring) >= sizeof(net_ip)) {
            set_err(field, field_sz, msg, msg_sz, code, code_sz,
                    "extraTargetCidrs", "额外授权网段必须为私网 IPv4 网段", "VALIDATION_FAILED");
            return false;
        }
        memcpy(net_ip, it->valuestring, (size_t)(slash - it->valuestring));
        net_ip[slash - it->valuestring] = '\0';
        if (!config_ipv4_private(net_ip)) {
            set_err(field, field_sz, msg, msg_sz, code, code_sz,
                    "extraTargetCidrs", "额外授权网段必须为私网 IPv4 网段", "VALIDATION_FAILED");
            return false;
        }
        for (const cJSON *prev = extra->child; prev != it; prev = prev->next) {
            if (cJSON_IsString(prev) && strcmp(prev->valuestring, it->valuestring) == 0) {
                set_err(field, field_sz, msg, msg_sz, code, code_sz,
                        "extraTargetCidrs", "额外授权网段重复", "VALIDATION_FAILED");
                return false;
            }
        }
    }
    const char *bound_pid = get_str(tunnel, "boundProfileId", &present);
    if (!present || !bound_pid || strlen(bound_pid) > 32) {
        set_err(field, field_sz, msg, msg_sz, code, code_sz,
                "boundProfileId", "绑定信息无效", "VALIDATION_FAILED");
        return false;
    }
    const char *bound_prefix = get_str(tunnel, "boundPrefix", &present);
    if (!present || !bound_prefix) {
        set_err(field, field_sz, msg, msg_sz, code, code_sz,
                "boundPrefix", "绑定信息无效", "VALIDATION_FAILED");
        return false;
    }
    if (bound_prefix[0] && !yb_valid_cidr_v4(bound_prefix)) {
        set_err(field, field_sz, msg, msg_sz, code, code_sz,
                "boundPrefix", "绑定网段无效", "VALIDATION_FAILED");
        return false;
    }
    const cJSON *bind_review = cJSON_GetObjectItemCaseSensitive(tunnel, "bindReviewRequired");
    if (bind_review && !cJSON_IsBool(bind_review)) {
        set_err(field, field_sz, msg, msg_sz, code, code_sz,
                "bindReviewRequired", "绑定复核标记无效", "VALIDATION_FAILED");
        return false;
    }
    return true;
}

/* ------------------------------------------------------------------------- */
/* Rules                                                                     */
/* ------------------------------------------------------------------------- */

static void normalize_subdomain_in_place(cJSON *rule)
{
    cJSON *sub = cJSON_GetObjectItemCaseSensitive(rule, "subdomain");
    if (!sub) return;
    if (!cJSON_IsString(sub) || !sub->valuestring) return;
    const char *src = sub->valuestring;
    char buf[256];
    size_t n = strlen(src);
    if (n >= sizeof(buf)) return;
    while (*src == ' ' || *src == '\t' || *src == '\r' || *src == '\n') src++;
    n = strlen(src);
    while (n > 0 && (src[n - 1] == ' ' || src[n - 1] == '\t' || src[n - 1] == '\r' || src[n - 1] == '\n')) n--;
    if (n >= sizeof(buf)) return;
    memcpy(buf, src, n);
    buf[n] = '\0';
    for (size_t i = 0; i < n; i++) {
        if (buf[i] >= 'A' && buf[i] <= 'Z') buf[i] = (char)(buf[i] - 'A' + 'a');
    }
    cJSON_ReplaceItemInObjectCaseSensitive(rule, "subdomain", cJSON_CreateString(buf));
}

static void normalize_tls_name_in_place(cJSON *rule)
{
    cJSON *tn = cJSON_GetObjectItemCaseSensitive(rule, "tlsName");
    if (!tn) return;
    if (!cJSON_IsString(tn) || !tn->valuestring) return;
    const char *src = tn->valuestring;
    char buf[260];
    size_t n = strlen(src);
    if (n >= sizeof(buf)) return;
    while (*src == ' ' || *src == '\t' || *src == '\r' || *src == '\n') src++;
    n = strlen(src);
    while (n > 0 && (src[n - 1] == ' ' || src[n - 1] == '\t' || src[n - 1] == '\r' || src[n - 1] == '\n')) n--;
    if (n >= sizeof(buf)) return;
    memcpy(buf, src, n);
    buf[n] = '\0';
    for (size_t i = 0; i < n; i++) {
        if (buf[i] >= 'A' && buf[i] <= 'Z') buf[i] = (char)(buf[i] - 'A' + 'a');
    }
    cJSON_ReplaceItemInObjectCaseSensitive(rule, "tlsName", cJSON_CreateString(buf));
}

void config_normalize_rule(cJSON *rule, int device_max_sessions)
{
    if (!rule || !cJSON_IsObject(rule)) return;
    if (device_max_sessions < 1) device_max_sessions = 1;
    const cJSON *st = cJSON_GetObjectItemCaseSensitive(rule, "serviceType");
    const char *svc = (st && cJSON_IsString(st)) ? st->valuestring : "tcp";
    if (!st) cJSON_AddStringToObject(rule, "serviceType", "tcp");
    const cJSON *name_j = cJSON_GetObjectItemCaseSensitive(rule, "name");
    if (!name_j || (cJSON_IsString(name_j) && name_j->valuestring[0] == '\0')) {
        const cJSON *id_j = cJSON_GetObjectItemCaseSensitive(rule, "id");
        const char *rid = (id_j && cJSON_IsString(id_j)) ? id_j->valuestring : "rule";
        char auto_name[64];
        snprintf(auto_name, sizeof(auto_name), "规则 %s", rid);
        if (!name_j) cJSON_AddStringToObject(rule, "name", auto_name);
        else cJSON_ReplaceItemInObjectCaseSensitive(rule, "name", cJSON_CreateString(auto_name));
    }
    const cJSON *tp_j = cJSON_GetObjectItemCaseSensitive(rule, "targetPort");
    if ((!tp_j || !cJSON_IsNumber(tp_j)) && strcmp(svc, "http") == 0) {
        cJSON_AddNumberToObject(rule, "targetPort", 80);
    } else if ((!tp_j || !cJSON_IsNumber(tp_j)) && strcmp(svc, "https") == 0) {
        cJSON_AddNumberToObject(rule, "targetPort", 443);
    }
    if (!cJSON_GetObjectItemCaseSensitive(rule, "enabled"))
        cJSON_AddBoolToObject(rule, "enabled", false);
    if (!cJSON_GetObjectItemCaseSensitive(rule, "subdomain"))
        cJSON_AddStringToObject(rule, "subdomain", "");
    normalize_subdomain_in_place(rule);
    normalize_tls_name_in_place(rule);
    if (!cJSON_GetObjectItemCaseSensitive(rule, "maxSessions")) {
        int def = device_max_sessions < 2 ? device_max_sessions : 2;
        cJSON_AddNumberToObject(rule, "maxSessions", def);
    }
    if (!cJSON_GetObjectItemCaseSensitive(rule, "connectTimeoutMs"))
        cJSON_AddNumberToObject(rule, "connectTimeoutMs", 5000);
    if (!cJSON_GetObjectItemCaseSensitive(rule, "idleTimeoutSec"))
        cJSON_AddNumberToObject(rule, "idleTimeoutSec", strcmp(svc, "tcp") == 0 ? 300 : 60);
    if (!cJSON_GetObjectItemCaseSensitive(rule, "bandwidthKbps"))
        cJSON_AddNumberToObject(rule, "bandwidthKbps", 0);
}

bool config_validate_rule(const cJSON *rule, int device_max_sessions,
                          char *code, size_t code_sz, char *field, size_t field_sz,
                          char *msg, size_t msg_sz)
{
    if (code && code_sz) strlcpy(code, "VALIDATION_FAILED", code_sz);
    if (field && field_sz) field[0] = '\0';
    if (msg && msg_sz) msg[0] = '\0';
    static const char *const fields[] = {
        "id", "name", "serviceType", "subdomain", "tlsName", "enabled",
        "targetHost", "targetPort", "maxSessions",
        "connectTimeoutMs", "idleTimeoutSec", "bandwidthKbps",
    };
    char bad[32] = {0};
    if (!only_fields(rule, fields, 12, bad, sizeof(bad))) {
        set_err(field, field_sz, msg, msg_sz, code, code_sz,
                bad[0] ? bad : "rule", "规则包含未知字段", "VALIDATION_FAILED");
        return false;
    }
    const char *id = get_str(rule, "id");
    if (!id || !yb_valid_id(id)) {
        set_err(field, field_sz, msg, msg_sz, code, code_sz,
                "id", "规则 ID 格式无效", "VALIDATION_FAILED");
        return false;
    }
    const char *name = get_str(rule, "name");
    if (!name || !utf8_len_valid(name, 1, 48)) {
        set_err(field, field_sz, msg, msg_sz, code, code_sz,
                "name", "规则名称需为 1～48 字节", "VALIDATION_FAILED");
        return false;
    }
    const char *svc = get_str(rule, "serviceType");
    if (!svc || (strcmp(svc, "tcp") != 0 && strcmp(svc, "http") != 0 &&
                 strcmp(svc, "https") != 0)) {
        set_err(field, field_sz, msg, msg_sz, code, code_sz,
                "serviceType", "服务类型必须为 tcp/http/https", "VALIDATION_FAILED");
        return false;
    }
    bool present = false;
    const char *sub = get_str(rule, "subdomain", &present);
    if (present) {
        if (!sub || !config_validate_subdomain(sub)) {
            set_err(field, field_sz, msg, msg_sz, code, code_sz,
                    "subdomain", "子域名前缀需为 1～63 位小写字母、数字或连字符，且首尾为字母或数字", "DOMAIN_INVALID");
            return false;
        }
    }
    const char *tls_name = get_str(rule, "tlsName", &present);
    if (present) {
        if (!tls_name || !config_validate_tls_name(tls_name) ||
            (strcmp(svc, "https") != 0 && tls_name[0] != '\0')) {
            set_err(field, field_sz, msg, msg_sz, code, code_sz,
                    "tlsName", "证书校验名需为小写域名或 IPv4，且仅用于 HTTPS 回源", "VALIDATION_FAILED");
            return false;
        }
    }
    bool enabled = false;
    if (!get_bool(rule, "enabled", &enabled, NULL)) {
        set_err(field, field_sz, msg, msg_sz, code, code_sz,
                "enabled", "enabled 必须为布尔值", "VALIDATION_FAILED");
        return false;
    }
    const char *target_host = get_str(rule, "targetHost");
    if (!target_host || target_host[0] == '\0' || strlen(target_host) > 253 ||
        !config_validate_host_or_ipv4(target_host)) {
        set_err(field, field_sz, msg, msg_sz, code, code_sz,
                "targetHost", "目标主机需为 IPv4 或 DNS 主机名", "VALIDATION_FAILED");
        return false;
    }
    long long v = 0;
    if (!get_int(rule, "targetPort", 1, 65535, &v)) {
        set_err(field, field_sz, msg, msg_sz, code, code_sz,
                "targetPort", "目标端口需为 1～65535", "VALIDATION_FAILED");
        return false;
    }
    if (!get_int(rule, "maxSessions", 1, device_max_sessions > 0 ? device_max_sessions : 1, &v)) {
        set_err(field, field_sz, msg, msg_sz, code, code_sz,
                "maxSessions", "单规则并发不能超过设备配置与板卡上限", "QUOTA_EXCEEDED");
        return false;
    }
    if (!get_int(rule, "connectTimeoutMs", 500, 8000, &v)) {
        set_err(field, field_sz, msg, msg_sz, code, code_sz,
                "connectTimeoutMs", "连接超时需为 500～8000 ms", "VALIDATION_FAILED");
        return false;
    }
    if (!get_int(rule, "idleTimeoutSec", 30, 86400, &v)) {
        set_err(field, field_sz, msg, msg_sz, code, code_sz,
                "idleTimeoutSec", "空闲超时需为 30～86400 秒", "VALIDATION_FAILED");
        return false;
    }
    if (!get_int(rule, "bandwidthKbps", 0, 100000, &v) || (v != 0 && v < 64)) {
        set_err(field, field_sz, msg, msg_sz, code, code_sz,
                "bandwidthKbps", "限速需为 0 或 64～100000 kbps", "VALIDATION_FAILED");
        return false;
    }
    return true;
}

/* ------------------------------------------------------------------------- */
/* Diagnostic params and tasks                                               */
/* ------------------------------------------------------------------------- */

static bool parse_hhmm(const char *s)
{
    if (!s || strlen(s) != 5 || s[2] != ':') return false;
    if (!isdigit((unsigned char)s[0]) || !isdigit((unsigned char)s[1]) ||
        !isdigit((unsigned char)s[3]) || !isdigit((unsigned char)s[4])) return false;
    int hh = (s[0] - '0') * 10 + (s[1] - '0');
    int mm = (s[3] - '0') * 10 + (s[4] - '0');
    return hh >= 0 && hh <= 23 && mm >= 0 && mm <= 59;
}

static bool validate_http_url(const char *url)
{
    if (!url) return false;
    size_t n = strlen(url);
    if (n < 8 || n > 256) return false;
    const char *p;
    if (strncmp(url, "http://", 7) == 0) p = url + 7;
    else if (strncmp(url, "https://", 8) == 0) p = url + 8;
    else return false;
    for (size_t i = 0; i < n; i++) {
        unsigned char c = (unsigned char)url[i];
        if (c <= 0x20 || c == 0x7F) return false;
    }
    if (strchr(url, '@') || strchr(url, '?') || strchr(url, '#')) return false;
    const char *slash = strchr(p, '/');
    size_t host_len = slash ? (size_t)(slash - p) : strlen(p);
    if (host_len == 0 || host_len > 253) return false;
    char host[260];
    if (host_len >= sizeof(host)) return false;
    memcpy(host, p, host_len);
    host[host_len] = '\0';
    char *colon = strchr(host, ':');
    if (colon) {
        *colon = '\0';
        char *end = NULL;
        long port = strtol(colon + 1, &end, 10);
        if (!end || *end != '\0' || port < 1 || port > 65535) return false;
    }
    if (!config_validate_host_or_ipv4(host)) return false;
    return true;
}

bool config_validate_diag_params(const cJSON *params, bool allow_tunnel,
                                 char *code, size_t csz, char *field, size_t fsz,
                                 char *msg, size_t msz)
{
    if (!params || !cJSON_IsObject(params)) {
        set_err(field, fsz, msg, msz, code, csz, "params", "诊断参数无效", "VALIDATION_FAILED");
        return false;
    }
    const char *type = get_str(params, "type");
    if (!type) {
        set_err(field, fsz, msg, msz, code, csz, "type", "缺少诊断类型", "VALIDATION_FAILED");
        return false;
    }
    if (strcmp(type, "ping") == 0) {
        static const char *const f[] = { "type", "host", "count" };
        char bad[32] = {0};
        if (!only_fields(params, f, 3, bad, sizeof(bad))) {
            set_err(field, fsz, msg, msz, code, csz, bad, "包含未知字段", "VALIDATION_FAILED");
            return false;
        }
        const char *host = get_str(params, "host");
        if (!host || strlen(host) > 253 || !config_validate_host_or_ipv4(host)) {
            set_err(field, fsz, msg, msz, code, csz, "host", "目标主机无效", "VALIDATION_FAILED");
            return false;
        }
        long long c = 0;
        const cJSON *jc = cJSON_GetObjectItemCaseSensitive(params, "count");
        if (jc && !get_int(params, "count", 1, 5, &c)) {
            set_err(field, fsz, msg, msz, code, csz, "count", "次数需为 1～5", "VALIDATION_FAILED");
            return false;
        }
        return true;
    }
    if (strcmp(type, "dns") == 0) {
        static const char *const f[] = { "type", "host" };
        char bad[32] = {0};
        if (!only_fields(params, f, 2, bad, sizeof(bad))) {
            set_err(field, fsz, msg, msz, code, csz, bad, "包含未知字段", "VALIDATION_FAILED");
            return false;
        }
        const char *host = get_str(params, "host");
        if (!host || strlen(host) > 253 || !config_validate_hostname(host)) {
            set_err(field, fsz, msg, msz, code, csz, "host", "域名无效", "VALIDATION_FAILED");
            return false;
        }
        return true;
    }
    if (strcmp(type, "tcp") == 0) {
        static const char *const f[] = { "type", "host", "port", "timeoutMs" };
        char bad[32] = {0};
        if (!only_fields(params, f, 4, bad, sizeof(bad))) {
            set_err(field, fsz, msg, msz, code, csz, bad, "包含未知字段", "VALIDATION_FAILED");
            return false;
        }
        const char *host = get_str(params, "host");
        if (!host || strlen(host) > 253 || !config_validate_host_or_ipv4(host)) {
            set_err(field, fsz, msg, msz, code, csz, "host", "目标主机无效", "VALIDATION_FAILED");
            return false;
        }
        long long v = 0;
        if (!get_int(params, "port", 1, 65535, &v)) {
            set_err(field, fsz, msg, msz, code, csz, "port", "端口需为 1～65535", "VALIDATION_FAILED");
            return false;
        }
        const cJSON *jt = cJSON_GetObjectItemCaseSensitive(params, "timeoutMs");
        if (jt && !get_int(params, "timeoutMs", 500, 8000, &v)) {
            set_err(field, fsz, msg, msz, code, csz, "timeoutMs", "超时需为 500～8000 ms", "VALIDATION_FAILED");
            return false;
        }
        return true;
    }
    if (strcmp(type, "http") == 0) {
        static const char *const f[] = { "type", "url", "expectedStatus" };
        char bad[32] = {0};
        if (!only_fields(params, f, 3, bad, sizeof(bad))) {
            set_err(field, fsz, msg, msz, code, csz, bad, "包含未知字段", "VALIDATION_FAILED");
            return false;
        }
        const char *url = get_str(params, "url");
        if (!url || !validate_http_url(url)) {
            set_err(field, fsz, msg, msz, code, csz, "url", "URL 需为 ≤256 字节的 http/https 地址且不含凭据或查询串", "VALIDATION_FAILED");
            return false;
        }
        const cJSON *ex = cJSON_GetObjectItemCaseSensitive(params, "expectedStatus");
        long long v = 0;
        if (ex && !get_int(params, "expectedStatus", 100, 599, &v)) {
            set_err(field, fsz, msg, msz, code, csz, "expectedStatus", "期望状态码需为 100～599", "VALIDATION_FAILED");
            return false;
        }
        return true;
    }
    if (strcmp(type, "tunnel") == 0) {
        if (!allow_tunnel) {
            set_err(field, fsz, msg, msz, code, csz, "type", "该处不支持 tunnel 诊断", "VALIDATION_FAILED");
            return false;
        }
        static const char *const f[] = { "type" };
        char bad[32] = {0};
        if (!only_fields(params, f, 1, bad, sizeof(bad))) {
            set_err(field, fsz, msg, msz, code, csz, bad, "包含未知字段", "VALIDATION_FAILED");
            return false;
        }
        return true;
    }
    set_err(field, fsz, msg, msz, code, csz, "type", "未知诊断类型", "VALIDATION_FAILED");
    return false;
}

void config_normalize_task(cJSON *task)
{
    if (!task || !cJSON_IsObject(task)) return;
    if (!cJSON_GetObjectItemCaseSensitive(task, "enabled"))
        cJSON_AddBoolToObject(task, "enabled", false);
    if (!cJSON_GetObjectItemCaseSensitive(task, "timeoutSec"))
        cJSON_AddNumberToObject(task, "timeoutSec", 15);
    if (!cJSON_GetObjectItemCaseSensitive(task, "retries"))
        cJSON_AddNumberToObject(task, "retries", 0);
    cJSON *action = cJSON_GetObjectItemCaseSensitive(task, "action");
    if (action && cJSON_IsObject(action)) {
        const char *ak = get_str(action, "kind");
        if (ak && strcmp(ak, "diagnostic") == 0) {
            cJSON *params = cJSON_GetObjectItemCaseSensitive(action, "params");
            if (params && cJSON_IsObject(params)) {
                const char *dt = get_str(params, "type");
                if (dt && strcmp(dt, "ping") == 0 &&
                    !cJSON_GetObjectItemCaseSensitive(params, "count")) {
                    cJSON_AddNumberToObject(params, "count", 4);
                }
                if (dt && strcmp(dt, "tcp") == 0 &&
                    !cJSON_GetObjectItemCaseSensitive(params, "timeoutMs")) {
                    cJSON_AddNumberToObject(params, "timeoutMs", 3000);
                }
            }
        } else if (ak && strcmp(ak, "wifiScan") == 0) {
            if (!cJSON_GetObjectItemCaseSensitive(action, "params") &&
                cJSON_GetObjectItemCaseSensitive(action, "params") == NULL) {
                /* params optional for wifiScan; validator requires object if present */
            }
        }
    }
}

bool config_validate_task(const cJSON *task, char *code, size_t code_sz,
                          char *field, size_t field_sz, char *msg, size_t msg_sz)
{
    if (code && code_sz) strlcpy(code, "VALIDATION_FAILED", code_sz);
    if (field && field_sz) field[0] = '\0';
    if (msg && msg_sz) msg[0] = '\0';
    static const char *const fields[] = { "id", "name", "enabled", "schedule", "action", "timeoutSec", "retries" };
    char bad[32] = {0};
    if (!only_fields(task, fields, 7, bad, sizeof(bad))) {
        set_err(field, field_sz, msg, msg_sz, code, code_sz, bad, "任务包含未知字段", "VALIDATION_FAILED");
        return false;
    }
    const char *id = get_str(task, "id");
    if (!id || !yb_valid_id(id)) {
        set_err(field, field_sz, msg, msg_sz, code, code_sz, "id", "任务 ID 格式无效", "VALIDATION_FAILED");
        return false;
    }
    const char *name = get_str(task, "name");
    if (!name || !utf8_len_valid(name, 1, 48)) {
        set_err(field, field_sz, msg, msg_sz, code, code_sz, "name", "任务名称需为 1～48 字节", "VALIDATION_FAILED");
        return false;
    }
    bool enabled = false;
    if (!get_bool(task, "enabled", &enabled, NULL)) {
        set_err(field, field_sz, msg, msg_sz, code, code_sz, "enabled", "enabled 必须为布尔值", "VALIDATION_FAILED");
        return false;
    }
    (void)enabled;
    long long v = 0;
    if (!get_int(task, "timeoutSec", 5, 30, &v)) {
        set_err(field, field_sz, msg, msg_sz, code, code_sz, "timeoutSec", "timeoutSec 需为 5～30", "VALIDATION_FAILED");
        return false;
    }
    if (!get_int(task, "retries", 0, 2, &v)) {
        set_err(field, field_sz, msg, msg_sz, code, code_sz, "retries", "retries 需为 0～2", "VALIDATION_FAILED");
        return false;
    }

    const cJSON *action = cJSON_GetObjectItemCaseSensitive(task, "action");
    static const char *const action_fields[] = { "kind", "params" };
    if (!only_fields(action, action_fields, 2, bad, sizeof(bad))) {
        set_err(field, field_sz, msg, msg_sz, code, code_sz, "action", "动作包含未知字段", "VALIDATION_FAILED");
        return false;
    }
    const char *ak = get_str(action, "kind");
    const cJSON *params = cJSON_GetObjectItemCaseSensitive(action, "params");
    bool is_scan = ak && strcmp(ak, "wifiScan") == 0;
    if (!ak || (strcmp(ak, "diagnostic") != 0 && !is_scan)) {
        set_err(field, field_sz, msg, msg_sz, code, code_sz, "action.kind", "动作类型必须为 diagnostic 或 wifiScan", "VALIDATION_FAILED");
        return false;
    }
    if (is_scan) {
        if (params) {
            static const char *const scan_fields[] = { "showHidden" };
            if (!only_fields(params, scan_fields, 1, bad, sizeof(bad))) {
                set_err(field, field_sz, msg, msg_sz, code, code_sz, "action.params", "wifiScan 参数无效", "VALIDATION_FAILED");
                return false;
            }
            bool sh = false, p = false;
            if (!get_bool(params, "showHidden", &sh, &p) && p) {
                set_err(field, field_sz, msg, msg_sz, code, code_sz, "action.params.showHidden", "showHidden 必须为布尔值", "VALIDATION_FAILED");
                return false;
            }
        }
    } else {
        if (!config_validate_diag_params(params, false, code, code_sz,
                                         field, field_sz, msg, msg_sz)) {
            return false;
        }
    }

    const cJSON *schedule = cJSON_GetObjectItemCaseSensitive(task, "schedule");
    if (!schedule || !cJSON_IsObject(schedule)) {
        set_err(field, field_sz, msg, msg_sz, code, code_sz, "schedule", "计划无效", "VALIDATION_FAILED");
        return false;
    }
    const char *kind = get_str(schedule, "kind");
    if (!kind) {
        set_err(field, field_sz, msg, msg_sz, code, code_sz, "schedule.kind", "缺少计划类型", "VALIDATION_FAILED");
        return false;
    }
    if (strcmp(kind, "interval") == 0) {
        static const char *const f[] = { "kind", "everySec" };
        if (!only_fields(schedule, f, 2, bad, sizeof(bad))) {
            set_err(field, field_sz, msg, msg_sz, code, code_sz, "schedule", "计划包含未知字段", "VALIDATION_FAILED");
            return false;
        }
        long long every = 0;
        if (!get_int(schedule, "everySec", 60, 86400, &every) || (is_scan && every < 300)) {
            set_err(field, field_sz, msg, msg_sz, code, code_sz, "schedule.everySec",
                    is_scan ? "扫描周期至少 300 秒" : "周期需为 60～86400 秒", "VALIDATION_FAILED");
            return false;
        }
        return true;
    }
    if (strcmp(kind, "daily") == 0) {
        static const char *const f[] = { "kind", "at" };
        if (!only_fields(schedule, f, 2, bad, sizeof(bad))) {
            set_err(field, field_sz, msg, msg_sz, code, code_sz, "schedule", "计划包含未知字段", "VALIDATION_FAILED");
            return false;
        }
        const char *at = get_str(schedule, "at");
        if (!parse_hhmm(at)) {
            set_err(field, field_sz, msg, msg_sz, code, code_sz, "schedule.at", "时间需为 HH:mm", "VALIDATION_FAILED");
            return false;
        }
        return true;
    }
    if (strcmp(kind, "weekly") == 0) {
        static const char *const f[] = { "kind", "days", "at" };
        if (!only_fields(schedule, f, 3, bad, sizeof(bad))) {
            set_err(field, field_sz, msg, msg_sz, code, code_sz, "schedule", "计划包含未知字段", "VALIDATION_FAILED");
            return false;
        }
        const char *at = get_str(schedule, "at");
        if (!parse_hhmm(at)) {
            set_err(field, field_sz, msg, msg_sz, code, code_sz, "schedule.at", "时间需为 HH:mm", "VALIDATION_FAILED");
            return false;
        }
        const cJSON *days = cJSON_GetObjectItemCaseSensitive(schedule, "days");
        if (!days || !cJSON_IsArray(days)) {
            set_err(field, field_sz, msg, msg_sz, code, code_sz, "schedule.days", "days 需为数组", "VALIDATION_FAILED");
            return false;
        }
        bool seen[8] = {0};
        int dn = cJSON_GetArraySize(days);
        if (dn < 1 || dn > 7) {
            set_err(field, field_sz, msg, msg_sz, code, code_sz, "schedule.days", "days 需为 1～7 个不重复数字", "VALIDATION_FAILED");
            return false;
        }
        for (const cJSON *d = days->child; d; d = d->next) {
            if (!cJSON_IsNumber(d)) {
                set_err(field, field_sz, msg, msg_sz, code, code_sz, "schedule.days", "days 元素需为整数", "VALIDATION_FAILED");
                return false;
            }
            double dv = d->valuedouble;
            int di = (int)dv;
            if ((double)di != dv || di < 1 || di > 7 || seen[di]) {
                set_err(field, field_sz, msg, msg_sz, code, code_sz, "schedule.days", "days 需为 1～7 且不重复", "VALIDATION_FAILED");
                return false;
            }
            seen[di] = true;
        }
        return true;
    }
    set_err(field, field_sz, msg, msg_sz, code, code_sz, "schedule.kind", "未知计划类型", "VALIDATION_FAILED");
    return false;
}

/* ------------------------------------------------------------------------- */
/* Whole snapshot                                                            */
/* ------------------------------------------------------------------------- */

bool config_validate_snapshot(const cJSON *root, char *code, size_t code_sz,
                              char *field, size_t field_sz, char *msg, size_t msg_sz)
{
    if (code && code_sz) strlcpy(code, "VALIDATION_FAILED", code_sz);
    if (field && field_sz) field[0] = '\0';
    if (msg && msg_sz) msg[0] = '\0';
    if (!root || !cJSON_IsObject(root)) return false;

    const cJSON *settings = cJSON_GetObjectItemCaseSensitive(root, "settings");
    if (!config_validate_settings(settings, field, field_sz, msg, msg_sz)) return false;

    const cJSON *menu = cJSON_GetObjectItemCaseSensitive(root, "menu");
    if (!config_validate_menu(menu, field, field_sz, msg, msg_sz)) return false;

    const cJSON *wifi = cJSON_GetObjectItemCaseSensitive(root, "wifi");
    static const char *const wifi_fields[] = { "profileId", "networkPrefix" };
    char bad[32] = {0};
    if (!only_fields(wifi, wifi_fields, 2, bad, sizeof(bad))) {
        set_err(field, field_sz, msg, msg_sz, code, code_sz, "wifi", "Wi-Fi 配置无效", "VALIDATION_FAILED");
        return false;
    }
    const char *pid = get_str(wifi, "profileId");
    const char *prefix = get_str(wifi, "networkPrefix");
    if (!pid || strlen(pid) > 32 || !prefix) {
        set_err(field, field_sz, msg, msg_sz, code, code_sz, "wifi", "Wi-Fi 网络档案无效", "VALIDATION_FAILED");
        return false;
    }
    if (prefix[0] && !yb_valid_cidr_v4(prefix)) {
        set_err(field, field_sz, msg, msg_sz, code, code_sz, "wifi.networkPrefix", "网络前缀无效", "VALIDATION_FAILED");
        return false;
    }

    const cJSON *tunnel = cJSON_GetObjectItemCaseSensitive(root, "tunnel");
    if (!config_validate_tunnel_server(tunnel, code, code_sz, field, field_sz, msg, msg_sz)) {
        return false;
    }
    long long tunnel_port = 0;
    get_int(tunnel, "port", 1, 65535, &tunnel_port);
    long long tunnel_max_sessions = 1;
    get_int(tunnel, "maxSessions", 1, YB_BOARD_MAX_SESSIONS, &tunnel_max_sessions);

    const cJSON *rules = cJSON_GetObjectItemCaseSensitive(root, "rules");
    if (!rules || !cJSON_IsArray(rules)) {
        set_err(field, field_sz, msg, msg_sz, code, code_sz, "rules", "规则列表无效", "VALIDATION_FAILED");
        return false;
    }
    if (cJSON_GetArraySize(rules) > YB_BOARD_MAX_RULES) {
        set_err(field, field_sz, msg, msg_sz, code, code_sz, "rules", "规则数量超过板卡上限", "RULE_LIMIT");
        return false;
    }
    int enabled_count = 0;
    const cJSON *r = rules->child;
    int ri = 0;
    for (; r; r = r->next, ri++) {
        if (!config_validate_rule(r, (int)tunnel_max_sessions, code, code_sz,
                                  field, field_sz, msg, msg_sz)) {
            return false;
        }
        const char *rid = get_str(r, "id");
        for (const cJSON *prev = rules->child; prev != r; prev = prev->next) {
            const char *pid2 = get_str(prev, "id");
            if (rid && pid2 && strcmp(rid, pid2) == 0) {
                set_err(field, field_sz, msg, msg_sz, code, code_sz, "id", "规则 ID 重复", "VALIDATION_FAILED");
                return false;
            }
        }
        bool enabled = false;
        get_bool(r, "enabled", &enabled, NULL);
        if (enabled) {
            enabled_count++;
            const char *rd = get_str(r, "subdomain");
            if (rd && rd[0]) {
                for (const cJSON *prev = rules->child; prev != r; prev = prev->next) {
                    bool pe = false;
                    get_bool(prev, "enabled", &pe, NULL);
                    const char *pd = get_str(prev, "subdomain");
                    if (pe && pd && strcmp(rd, pd) == 0) {
                        set_err(field, field_sz, msg, msg_sz, code, code_sz,
                                "subdomain", "启用的规则子域名重复", "DOMAIN_IN_USE");
                        return false;
                    }
                }
            }
        }
    }
    (void)tunnel_port;
    if (enabled_count > YB_BOARD_MAX_ENABLED_RULES) {
        set_err(field, field_sz, msg, msg_sz, code, code_sz,
                "rules", "启用的规则数超过板卡上限", "RULE_LIMIT");
        return false;
    }

    const cJSON *tasks = cJSON_GetObjectItemCaseSensitive(root, "tasks");
    if (!tasks || !cJSON_IsArray(tasks)) {
        set_err(field, field_sz, msg, msg_sz, code, code_sz, "tasks", "任务列表无效", "VALIDATION_FAILED");
        return false;
    }
    if (cJSON_GetArraySize(tasks) > YB_BOARD_MAX_TASKS) {
        set_err(field, field_sz, msg, msg_sz, code, code_sz, "tasks", "定时任务数量超过板卡上限", "TASK_LIMIT");
        return false;
    }
    for (const cJSON *t = tasks->child; t; t = t->next) {
        if (!config_validate_task(t, code, code_sz, field, field_sz, msg, msg_sz)) return false;
        const char *tid = get_str(t, "id");
        for (const cJSON *prev = tasks->child; prev != t; prev = prev->next) {
            const char *pid2 = get_str(prev, "id");
            if (tid && pid2 && strcmp(tid, pid2) == 0) {
                set_err(field, field_sz, msg, msg_sz, code, code_sz, "id", "任务 ID 重复", "VALIDATION_FAILED");
                return false;
            }
        }
    }
    return true;
}
