#include "wifi_mgr.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "freertos/queue.h"
#include "freertos/semphr.h"
#include "esp_attr.h"
#include "esp_heap_caps.h"
#include "esp_log.h"
#include "esp_timer.h"
#include "esp_wifi.h"
#include "esp_event.h"
#include "esp_netif.h"
#include "esp_mac.h"
#include "esp_random.h"
#include "lwip/inet.h"
#include "lwip/ip4_addr.h"
#include "dhcpserver/dhcpserver.h"

#include "board_config.h"
#include "config_store.h"
#include "system_manager.h"
#include "jobs.h"
#include "yb_protocol.h"

static const char *TAG = "wifi_mgr";

#define AP_WINDOW_MS       (15 * 60 * 1000)
#define AP_CLOSE_DELAY_MS  60000
#define AUTO_AP_AFTER_MS   120000
#define ASSOC_TIMEOUT_MS   15000
#define DHCP_TIMEOUT_MS    15000
#define SCAN_TIMEOUT_MS    8000
#define SCAN_MIN_INTERVAL_MS 30000

typedef enum {
    WIFI_STA_UNCONFIGURED = 0,
    WIFI_STA_CONNECTING,
    WIFI_STA_WAITING_IP,
    WIFI_STA_ONLINE,
    WIFI_STA_BACKOFF,
} sta_state_t;

typedef enum {
    EV_STA_START = 1,
    EV_STA_CONNECTED,
    EV_STA_DISCONNECTED,
    EV_GOT_IP,
    EV_AP_STACONNECTED,
    EV_AP_STADISCONNECTED,
    EV_SCAN_DONE,
    EV_CMD_OPEN_AP,
    EV_CMD_CLOSE_AP,
    EV_CMD_RECONNECT,
    EV_CMD_FORGET,
    EV_CMD_CANDIDATE,
    EV_CMD_CANCEL_CANDIDATE,
    EV_CMD_SCAN_START,
    EV_CMD_SCAN_STOP,
} wifi_evt_type_t;

typedef struct {
    int type;
    int reason;
    int channel;
    uint8_t mac[6];
    esp_ip4_addr_t ip, mask, gw, dns;
    bool recovery;
} wifi_evt_t;

typedef struct {
    char ssid[33];
    char bssid[18];
    int channel;
    int rssi;
    char auth[16];
    bool hidden;
    bool current;
} scan_item_t;

#define SCAN_MAX_KEEP YB_BOARD_SCAN_MAX_KEEP
#define MAX_AP_STA 2

typedef struct {
    bool used;
    char ip[16];
    uint32_t window_gen;
    char token[33];
} prov_client_t;

#define MAX_PROV_CLIENTS 4

typedef struct {
    bool show_hidden;
    int64_t scanned_mono_ms;
    time_t scanned_wall;
    int total_found;
    bool truncated;
    int count;
    scan_item_t items[SCAN_MAX_KEEP];
    bool valid;
} scan_cache_t;

/* candidate state */
typedef struct {
    bool busy;        /* from submit until job finalizes */
    bool active;      /* wifi task is executing candidate */
    bool provision;
    uint32_t expected_rev;
    yb_job_t *job;
    char ssid[33], security[8], password[65];
    bool hidden;
    int phase; /* 0 connecting, 1 waiting_ip, 2 saving */
    int64_t deadline_ms;
    bool cancel_sent;
    bool finished;
    bool ok;
    char code[32];
    char result_json[640];
    SemaphoreHandle_t done_sem;
} cand_ctx_t;

/* scan job state */
typedef struct {
    bool busy;
    bool active_driver;
    bool show_hidden;
    uint64_t owner_tag;
    yb_job_t *job;
    char job_id[16];
    int64_t deadline_ms;
    bool ok;
    char err_code[32];
    SemaphoreHandle_t done_sem;
    int64_t last_start_ms;
    bool ever_scanned;
} scan_ctx_t;

static QueueHandle_t s_evq;
static SemaphoreHandle_t s_lock;
static TaskHandle_t s_task;
static esp_event_handler_instance_t s_wifi_ev_inst;
static esp_event_handler_instance_t s_ip_ev_inst;

static esp_netif_t *s_sta_netif;
static esp_netif_t *s_ap_netif;

static sta_state_t s_sta_state = WIFI_STA_UNCONFIGURED;
static wifi_ap_state_t s_ap_state = WIFI_AP_OFF;
static bool s_ap_closing;
static bool s_ap_close_pending;
static int64_t s_ap_expires_ms;
static int64_t s_ap_closes_at_ms;
static uint32_t s_ap_window_gen;
static char s_ap_ip[16] = "192.168.4.1";
static char s_ap_ssid[33];
static char s_ap_pass[17];

static bool s_has_saved;
static char s_saved_ssid[33], s_saved_security[8], s_saved_password[65];
static bool s_saved_hidden;
static bool s_migrating;
static char s_mig_ssid[33], s_mig_password[65];

static char s_sta_ssid[33];
static char s_security[8];
static char s_bssid[18];
static int s_channel;
static int s_rssi;
static char s_ip[16], s_netmask[16], s_gateway[16], s_dns[16];
static char s_profile_id[33];
static char s_prefix[20];

static int s_last_reason;
static char s_last_error[24];
static int s_backoff_idx;
static int64_t s_retry_at_ms;
static bool s_in_backoff;
static bool s_ignore_next_disconnect;
static bool s_manual_disconnect;
static bool s_was_online_for_event;
static int64_t s_online_since_ms;
static int64_t s_connect_started_ms;
static int64_t s_assoc_deadline_ms;
static int64_t s_dhcp_deadline_ms;
static int64_t s_boot_ms;
static int64_t s_outage_start_ms;
static bool s_auto_ap_opened;
static bool s_net_event_up;

/* last candidate result */
static bool s_last_cand_present;
static bool s_last_cand_ok;
static char s_last_cand_code[32];
static char s_last_cand_ssid[33];
static time_t s_last_cand_wall;

static wifi_net_event_cb_t s_net_cb;
static void *s_net_cb_arg;
static wifi_count_provider_t s_active_sessions_fn;
static void *s_active_sessions_arg;
static char s_cert_fingerprint[80];

static uint8_t s_ap_sta_macs[MAX_AP_STA][6];
static int s_ap_sta_count;

static prov_client_t s_prov_clients[MAX_PROV_CLIENTS] EXT_RAM_BSS_ATTR;

static scan_cache_t s_scan_cache EXT_RAM_BSS_ATTR;

static cand_ctx_t s_cand EXT_RAM_BSS_ATTR;
static scan_ctx_t s_scan EXT_RAM_BSS_ATTR;

/* ------------------------------------------------------------------------- */
/* helpers                                                                   */
/* ------------------------------------------------------------------------- */

static int64_t mono_ms(void) { return esp_timer_get_time() / 1000; }

static const char *sta_state_name(sta_state_t st)
{
    switch (st) {
    case WIFI_STA_UNCONFIGURED: return "unconfigured";
    case WIFI_STA_CONNECTING:   return "connecting";
    case WIFI_STA_WAITING_IP:   return "waiting_ip";
    case WIFI_STA_ONLINE:       return "online";
    case WIFI_STA_BACKOFF:      return "backoff";
    default:                    return "unconfigured";
    }
}

static const char *ap_state_name(wifi_ap_state_t st)
{
    switch (st) {
    case WIFI_AP_PROVISIONING: return "provisioning";
    case WIFI_AP_RECOVERY:     return "recovery";
    default:                   return "off";
    }
}

static const char *auth_mode_name(wifi_auth_mode_t m)
{
    switch (m) {
    case WIFI_AUTH_OPEN:            return "open";
    case WIFI_AUTH_WEP:             return "wep";
    case WIFI_AUTH_WPA_PSK:         return "wpa_psk";
    case WIFI_AUTH_WPA2_PSK:        return "wpa2_psk";
    case WIFI_AUTH_WPA_WPA2_PSK:    return "wpa_wpa2_psk";
    case WIFI_AUTH_WPA2_ENTERPRISE: return "wpa2_enterprise";
    case WIFI_AUTH_WPA3_PSK:        return "wpa3_psk";
    case WIFI_AUTH_WPA2_WPA3_PSK:   return "wpa2_wpa3_psk";
    case WIFI_AUTH_WAPI_PSK:        return "wapi_psk";
    default:                        return "unknown";
    }
}

static void notify_net(bool up)
{
    s_net_event_up = up;
    wifi_net_event_cb_t cb = s_net_cb;
    void *arg = s_net_cb_arg;
    if (cb) cb(up, arg);
}

static void format_mac(const uint8_t mac[6], char out[18])
{
    snprintf(out, 18, "%02x:%02x:%02x:%02x:%02x:%02x",
             mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
}

static bool parse_ipv4_u32(const char *s, uint32_t *out)
{
    unsigned a, b, c, d;
    if (!s || sscanf(s, "%u.%u.%u.%u", &a, &b, &c, &d) != 4) return false;
    if (a > 255 || b > 255 || c > 255 || d > 255) return false;
    *out = (a << 24) | (b << 16) | (c << 8) | d;
    return true;
}

static void u32_to_ip(uint32_t v, char out[16])
{
    snprintf(out, 16, "%u.%u.%u.%u", (unsigned)((v >> 24) & 0xFF), (unsigned)((v >> 16) & 0xFF),
             (unsigned)((v >> 8) & 0xFF), (unsigned)(v & 0xFF));
}

static void compute_prefix(const char *ip_str, const char *mask_str, char out[20])
{
    uint32_t ip = 0, mask = 0;
    if (!parse_ipv4_u32(ip_str, &ip) || !parse_ipv4_u32(mask_str, &mask)) {
        out[0] = '\0';
        return;
    }
    int prefix = 0;
    uint32_t m = mask;
    while (m & 0x80000000u) {
        prefix++;
        m <<= 1;
    }
    uint32_t net = ip & mask;
    char net_str[16];
    u32_to_ip(net, net_str);
    char tmp[32];
    snprintf(tmp, sizeof(tmp), "%.15s/%u", net_str, (unsigned)prefix);
    strlcpy(out, tmp, 20);
}

static void json_escape(const char *in, char *out, size_t out_sz)
{
    if (!out || out_sz == 0) return;
    size_t n = 0;
    if (in) {
        for (const unsigned char *p = (const unsigned char *)in; *p && n + 7 < out_sz; p++) {
            if (*p == '"' || *p == '\\') {
                out[n++] = '\\';
                out[n++] = (char)*p;
            } else if (*p < 0x20) {
                n += (size_t)snprintf(out + n, out_sz - n, "\\u%04x", *p);
            } else {
                out[n++] = (char)*p;
            }
        }
    }
    out[n] = '\0';
}

static void generate_hex_id(char *out, size_t bytes)
{
    uint8_t buf[16];
    if (bytes > sizeof(buf)) bytes = sizeof(buf);
    esp_fill_random(buf, bytes);
    static const char hex[] = "0123456789abcdef";
    for (size_t i = 0; i < bytes; i++) {
        out[i * 2] = hex[buf[i] >> 4];
        out[i * 2 + 1] = hex[buf[i] & 0x0F];
    }
    out[bytes * 2] = '\0';
}

static void post_evt(const wifi_evt_t *ev)
{
    if (!s_evq) return;
    if (xQueueSend(s_evq, ev, 0) != pdTRUE) {
        ESP_LOGW(TAG, "event queue full, dropping type %d", ev->type);
    }
}

/* ------------------------------------------------------------------------- */
/* STA configuration helpers                                                 */
/* ------------------------------------------------------------------------- */

static esp_err_t set_sta_config(const char *ssid, const char *security, const char *password,
                                bool hidden)
{
    wifi_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    size_t slen = strlen(ssid);
    if (slen > 32) slen = 32;
    memcpy(cfg.sta.ssid, ssid, slen);
    size_t plen = password ? strlen(password) : 0;
    if (plen > 64) plen = 64;
    if (plen) memcpy(cfg.sta.password, password, plen);
    cfg.sta.scan_method = WIFI_ALL_CHANNEL_SCAN;
    cfg.sta.sort_method = WIFI_CONNECT_AP_BY_SIGNAL;
    cfg.sta.pmf_cfg.capable = true;
    cfg.sta.pmf_cfg.required = false;
    if (strcmp(security, "open") == 0) {
        cfg.sta.threshold.authmode = WIFI_AUTH_OPEN;
    } else if (strcmp(security, "wpa3") == 0) {
        cfg.sta.threshold.authmode = WIFI_AUTH_WPA3_PSK;
        cfg.sta.pmf_cfg.required = true;
    } else {
        cfg.sta.threshold.authmode = WIFI_AUTH_WPA2_PSK;
    }
    (void)hidden;
    return esp_wifi_set_config(WIFI_IF_STA, &cfg);
}

static void update_rssi(void)
{
    wifi_ap_record_t ap;
    if (esp_wifi_sta_get_ap_info(&ap) == ESP_OK) {
        s_rssi = ap.rssi;
        if (ap.primary > 0) s_channel = ap.primary;
    }
}

static const char *classify_reason(int reason)
{
    switch (reason) {
    case WIFI_REASON_NO_AP_FOUND:
    case WIFI_REASON_NO_AP_FOUND_W_COMPATIBLE_SECURITY:
    case WIFI_REASON_NO_AP_FOUND_IN_AUTHMODE_THRESHOLD:
    case WIFI_REASON_NO_AP_FOUND_IN_RSSI_THRESHOLD:
        return "NO_AP";
    case WIFI_REASON_AUTH_FAIL:
    case WIFI_REASON_4WAY_HANDSHAKE_TIMEOUT:
    case WIFI_REASON_HANDSHAKE_TIMEOUT:
    case WIFI_REASON_MIC_FAILURE:
    case WIFI_REASON_ASSOC_FAIL:
    case WIFI_REASON_AUTH_EXPIRE:
    case WIFI_REASON_AKMP_INVALID:
    case WIFI_REASON_IE_INVALID:
    case WIFI_REASON_CIPHER_SUITE_REJECTED:
        return "AUTH_FAIL";
    default:
        return "DISCONNECTED";
    }
}

/* ------------------------------------------------------------------------- */
/* AP / provisioning                                                         */
/* ------------------------------------------------------------------------- */

static void ap_apply_ip(const char *ip_str)
{
    uint32_t ip_u = 0;
    if (!parse_ipv4_u32(ip_str, &ip_u)) return;
    esp_netif_dhcps_stop(s_ap_netif);
    esp_netif_ip_info_t info;
    memset(&info, 0, sizeof(info));
    info.ip.addr = htonl(ip_u);
    info.gw.addr = htonl(ip_u);
    info.netmask.addr = htonl(0xFFFFFF00u);
    esp_err_t err = esp_netif_set_ip_info(s_ap_netif, &info);
    if (err != ESP_OK) {
        ESP_LOGW(TAG, "set ap ip info failed: %s", esp_err_to_name(err));
    }
    dhcps_lease_t lease;
    memset(&lease, 0, sizeof(lease));
    lease.enable = true;
    lease.start_ip.addr = htonl((ip_u & 0xFFFFFF00u) | 10u);
    lease.end_ip.addr = htonl((ip_u & 0xFFFFFF00u) | 100u);
    esp_netif_dhcps_option(s_ap_netif, ESP_NETIF_OP_SET, ESP_NETIF_REQUESTED_IP_ADDRESS,
                           &lease, sizeof(lease));
    err = esp_netif_dhcps_start(s_ap_netif);
    if (err != ESP_OK) {
        ESP_LOGD(TAG, "dhcps start: %s", esp_err_to_name(err));
    }
    strlcpy(s_ap_ip, ip_str, sizeof(s_ap_ip));
}

static void choose_ap_ip_for_sta(const char *sta_ip, char out[16])
{
    static const char *const candidates[] = { "192.168.4.1", "192.168.50.1", "172.20.4.1" };
    uint32_t sta_u = 0;
    bool have_sta = sta_ip && parse_ipv4_u32(sta_ip, &sta_u);
    uint32_t sta_net24 = have_sta ? (sta_u & 0xFFFFFF00u) : 0;
    for (size_t i = 0; i < sizeof(candidates) / sizeof(candidates[0]); i++) {
        uint32_t c = 0;
        parse_ipv4_u32(candidates[i], &c);
        if (!have_sta || (c & 0xFFFFFF00u) != sta_net24) {
            strlcpy(out, candidates[i], 16);
            return;
        }
    }
    strlcpy(out, candidates[0], 16);
}

static void print_provision_hint(void)
{
    /* Serial-console-only provisioning hint; never goes to logs/web/storage. */
    printf("PROVISIONING AP: SSID=%s PASS=%s URL=https://%s/ CERT-SHA256=%s\n",
           s_ap_ssid, s_ap_pass, s_ap_ip,
           s_cert_fingerprint[0] ? s_cert_fingerprint : "unknown");
    fflush(stdout);
}

static void generate_ap_password(void)
{
    static const char chars[] = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789";
    uint8_t rnd[16];
    esp_fill_random(rnd, sizeof(rnd));
    for (int i = 0; i < 16; i++) {
        s_ap_pass[i] = chars[rnd[i] % (sizeof(chars) - 1)];
    }
    s_ap_pass[16] = '\0';
}

static void ap_open_window(bool recovery)
{
    uint8_t mac[6] = {0};
    esp_read_mac(mac, ESP_MAC_WIFI_SOFTAP);
    snprintf(s_ap_ssid, sizeof(s_ap_ssid), "YeeBox-%02X%02X%02X",
             mac[3], mac[4], mac[5]);
    generate_ap_password();

    char chosen_ip[16];
    choose_ap_ip_for_sta(s_sta_state == WIFI_STA_ONLINE ? s_ip : NULL, chosen_ip);

    wifi_config_t ap_cfg;
    memset(&ap_cfg, 0, sizeof(ap_cfg));
    strlcpy((char *)ap_cfg.ap.ssid, s_ap_ssid, sizeof(ap_cfg.ap.ssid));
    ap_cfg.ap.ssid_len = (uint8_t)strlen(s_ap_ssid);
    strlcpy((char *)ap_cfg.ap.password, s_ap_pass, sizeof(ap_cfg.ap.password));
    ap_cfg.ap.channel = 1;
    ap_cfg.ap.authmode = WIFI_AUTH_WPA2_PSK;
    ap_cfg.ap.max_connection = 2;
    ap_cfg.ap.pmf_cfg.required = false;

    ap_apply_ip(chosen_ip);
    esp_wifi_set_mode(WIFI_MODE_APSTA);
    esp_wifi_set_config(WIFI_IF_AP, &ap_cfg);
    s_ap_state = recovery ? WIFI_AP_RECOVERY : WIFI_AP_PROVISIONING;
    s_ap_closing = false;
    s_ap_close_pending = false;
    s_ap_expires_ms = mono_ms() + AP_WINDOW_MS;
    s_ap_window_gen++;
    memset(s_prov_clients, 0, sizeof(s_prov_clients));
    s_ap_sta_count = 0;
    /* force fresh AP password hint and certificate info only to serial */
    print_provision_hint();
    ESP_LOGI(TAG, "SoftAP window opened: state=%s ip=%s expires=15min",
             ap_state_name(s_ap_state), s_ap_ip);
    syslog_add(ESP_LOG_INFO, "wifi", "ap_window_open", "OK", "", "", -1,
               recovery ? "recovery" : "provisioning");
}

static void ap_close_window(void)
{
    if (s_ap_state == WIFI_AP_OFF) return;
    s_ap_state = WIFI_AP_OFF;
    s_ap_closing = false;
    s_ap_close_pending = false;
    s_ap_expires_ms = 0;
    s_ap_closes_at_ms = 0;
    s_ap_window_gen++;
    memset(s_prov_clients, 0, sizeof(s_prov_clients));
    esp_wifi_set_mode(WIFI_MODE_STA);
    memset(s_ap_pass, 0, sizeof(s_ap_pass));
    ESP_LOGI(TAG, "SoftAP window closed");
    syslog_add(ESP_LOG_INFO, "wifi", "ap_window_close", "OK", "", "", -1, NULL);
}

/* ------------------------------------------------------------------------- */
/* Candidate completion                                                      */
/* ------------------------------------------------------------------------- */

static bool commit_wifi_snapshot(const char *profile_id, const char *prefix,
                                 uint32_t expected_rev, char *err_code, size_t code_sz)
{
    cJSON *snap = config_store_get_snapshot();
    if (!snap) {
        if (err_code && code_sz) strlcpy(err_code, "CONFIG_INVALID", code_sz);
        return false;
    }
    const cJSON *rev = cJSON_GetObjectItemCaseSensitive(snap, "revision");
    uint32_t cur = (rev && cJSON_IsNumber(rev)) ? (uint32_t)rev->valuedouble : 0;
    if (expected_rev != 0 && cur != expected_rev) {
        cJSON_Delete(snap);
        if (err_code && code_sz) strlcpy(err_code, "VERSION_CONFLICT", code_sz);
        return false;
    }
    cJSON *wifi = cJSON_GetObjectItemCaseSensitive(snap, "wifi");
    if (!wifi || !cJSON_IsObject(wifi)) {
        cJSON_Delete(snap);
        return false;
    }
    cJSON_ReplaceItemInObjectCaseSensitive(wifi, "profileId", cJSON_CreateString(profile_id));
    cJSON_ReplaceItemInObjectCaseSensitive(wifi, "networkPrefix", cJSON_CreateString(prefix));
    uint32_t new_rev = 0;
    char ec[32] = {0}, ef[32] = {0}, em[96] = {0};
    esp_err_t err = config_store_commit(snap, cur, "wifi", &new_rev,
                                        ec, sizeof(ec), ef, sizeof(ef), em, sizeof(em));
    cJSON_Delete(snap);
    if (err != ESP_OK) {
        if (err_code && code_sz) strlcpy(err_code, ec[0] ? ec : "CONFIG_FULL", code_sz);
        return false;
    }
    return true;
}

static void candidate_finish(bool ok, const char *code, const char *ip, const char *prefix,
                             const char *profile_id, const char *result_json, bool need_disconnect)
{
    cand_ctx_t *c = &s_cand;
    if (c->active) {
        c->active = false;
        if (!ok && need_disconnect) {
            /* abort candidate and restore previous saved network / AP subnet */
            s_ignore_next_disconnect = true;
            esp_wifi_disconnect();
        }
    }
    c->finished = true;
    c->ok = ok;
    strlcpy(c->code, code ? code : (ok ? "OK" : "ERROR"), sizeof(c->code));
    if (result_json) strlcpy(c->result_json, result_json, sizeof(c->result_json));
    s_last_cand_present = true;
    s_last_cand_ok = ok;
    strlcpy(s_last_cand_code, c->code, sizeof(s_last_cand_code));
    strlcpy(s_last_cand_ssid, c->ssid, sizeof(s_last_cand_ssid));
    s_last_cand_wall = system_time_now();
    memset(c->password, 0, sizeof(c->password));
    if (!ok) {
        s_has_saved = s_saved_ssid[0] != '\0';
        s_sta_state = s_has_saved ? WIFI_STA_BACKOFF : WIFI_STA_UNCONFIGURED;
        if (c->job) job_set_phase(c->job, "failed");
        if (s_has_saved) {
            set_sta_config(s_saved_ssid, s_saved_security, s_saved_password, s_saved_hidden);
            esp_wifi_connect();
            s_sta_state = WIFI_STA_CONNECTING;
            s_assoc_deadline_ms = mono_ms() + ASSOC_TIMEOUT_MS;
            s_connect_started_ms = mono_ms();
            strlcpy(s_sta_ssid, s_saved_ssid, sizeof(s_sta_ssid));
        } else {
            memset(s_ip, 0, sizeof(s_ip));
        }
        if (s_ap_close_pending) {
            s_ap_close_pending = false;
            ap_close_window();
        }
    }
    if (c->job) job_set_phase(c->job, ok ? "done" : "failed");
    if (c->done_sem) xSemaphoreGive(c->done_sem);
    (void)ip; (void)prefix; (void)profile_id;
}

static void candidate_on_got_ip(const wifi_evt_t *ev)
{
    cand_ctx_t *c = &s_cand;
    if (!c->active) return;
    if (c->phase == 2) return;
    c->phase = 2;
    if (c->job) job_set_phase(c->job, "saving");

    char ip_str[16], mask_str[16], gw_str[16], dns_str[16];
    u32_to_ip(ntohl(ev->ip.addr), ip_str);
    u32_to_ip(ntohl(ev->mask.addr), mask_str);
    u32_to_ip(ntohl(ev->gw.addr), gw_str);
    u32_to_ip(ntohl(ev->dns.addr), dns_str);
    char new_prefix[20];
    compute_prefix(ip_str, mask_str, new_prefix);

    char fail_code[32] = "CONFIG_INVALID";
    char old_ap_ip[16];
    strlcpy(old_ap_ip, s_ap_ip, sizeof(old_ap_ip));
    bool ap_changed = false;

    /* version conflict check before changing credentials or AP */
    if (config_store_revision() != c->expected_rev) {
        strlcpy(fail_code, "VERSION_CONFLICT", sizeof(fail_code));
        goto fail;
    }

    /* avoid overlapping AP subnet */
    if (s_ap_state != WIFI_AP_OFF) {
        uint32_t cand_u = 0, ap_u = 0;
        parse_ipv4_u32(ip_str, &cand_u);
        parse_ipv4_u32(s_ap_ip, &ap_u);
        if ((cand_u & 0xFFFFFF00u) == (ap_u & 0xFFFFFF00u)) {
            static const char *const cands[] = { "192.168.4.1", "192.168.50.1", "172.20.4.1" };
            bool found = false;
            for (size_t i = 0; i < 3; i++) {
                uint32_t u = 0;
                parse_ipv4_u32(cands[i], &u);
                if ((u & 0xFFFFFF00u) != (cand_u & 0xFFFFFF00u)) {
                    ap_apply_ip(cands[i]);
                    ap_changed = true;
                    found = true;
                    break;
                }
            }
            if (!found) {
                strlcpy(fail_code, "SUBNET_CONFLICT", sizeof(fail_code));
                goto fail;
            }
        }
    }

    /* save credentials then snapshot (balanced restore on failure) */
    char old_sec[8], old_pass[65], old_ssid[33];
    bool old_hidden = s_saved_hidden;
    bool had_old = s_has_saved;
    strlcpy(old_ssid, s_saved_ssid, sizeof(old_ssid));
    strlcpy(old_sec, s_saved_security, sizeof(old_sec));
    strlcpy(old_pass, s_saved_password, sizeof(old_pass));
    if (config_store_wifi_set(c->ssid, c->security, c->password, c->hidden) != ESP_OK) {
        strlcpy(fail_code, "CONFIG_FULL", sizeof(fail_code));
        goto fail;
    }
    char new_profile[33];
    generate_hex_id(new_profile, 16);
    char ec[32] = {0};
    if (!commit_wifi_snapshot(new_profile, new_prefix, c->expected_rev, ec, sizeof(ec))) {
        strlcpy(fail_code, ec[0] ? ec : "CONFIG_FULL", sizeof(fail_code));
        /* restore old credential record */
        if (had_old) config_store_wifi_set(old_ssid, old_sec, old_pass, old_hidden);
        else config_store_wifi_set("", "open", "", false);
        goto fail;
    }

    /* success */
    strlcpy(s_saved_ssid, c->ssid, sizeof(s_saved_ssid));
    strlcpy(s_saved_security, c->security, sizeof(s_saved_security));
    strlcpy(s_saved_password, c->password, sizeof(s_saved_password));
    s_saved_hidden = c->hidden;
    s_has_saved = true;
    s_migrating = false;
    strlcpy(s_profile_id, new_profile, sizeof(s_profile_id));
    strlcpy(s_prefix, new_prefix, sizeof(s_prefix));
    strlcpy(s_sta_ssid, c->ssid, sizeof(s_sta_ssid));
    strlcpy(s_security, c->security, sizeof(s_security));
    strlcpy(s_ip, ip_str, sizeof(s_ip));
    strlcpy(s_netmask, mask_str, sizeof(s_netmask));
    strlcpy(s_gateway, gw_str, sizeof(s_gateway));
    strlcpy(s_dns, dns_str, sizeof(s_dns));
    update_rssi();

    s_sta_state = WIFI_STA_ONLINE;
    s_in_backoff = false;
    s_backoff_idx = 0;
    s_online_since_ms = mono_ms();
    s_auto_ap_opened = false;
    s_last_reason = 0;
    s_last_error[0] = '\0';
    s_was_online_for_event = true;
    s_outage_start_ms = 0;

    if (s_ap_state != WIFI_AP_OFF) {
        s_ap_closing = true;
        s_ap_closes_at_ms = mono_ms() + AP_CLOSE_DELAY_MS;
    }

    char hostname[64];
    uint8_t mac[6] = {0};
    esp_read_mac(mac, ESP_MAC_WIFI_STA);
    snprintf(hostname, sizeof(hostname), "yeebox-%02x%02x%02x.local", mac[3], mac[4], mac[5]);
    char esc_ssid[192];
    json_escape(c->ssid, esc_ssid, sizeof(esc_ssid));
    char result[1024];
    snprintf(result, sizeof(result),
             "{\"ok\":true,\"phase\":\"done\",\"code\":\"OK\",\"ip\":\"%.15s\","
             "\"managementUrl\":\"https://%.63s/\",\"apClosesInSec\":60,\"ssid\":\"%.191s\"}",
             ip_str, hostname, esc_ssid);
    candidate_finish(true, "OK", ip_str, new_prefix, new_profile, result, false);
    notify_net(true);
    syslog_add(ESP_LOG_INFO, "wifi", "candidate_connected", "OK", "", "", -1, c->ssid);
    return;

fail:
    if (ap_changed) ap_apply_ip(old_ap_ip);
    char fail_esc[192];
    json_escape(c->ssid, fail_esc, sizeof(fail_esc));
    char fail_result[512];
    snprintf(fail_result, sizeof(fail_result),
             "{\"ok\":false,\"phase\":\"failed\",\"code\":\"%.31s\",\"ssid\":\"%.191s\"}",
             fail_code, fail_esc);
    /* disconnect candidate; restore saved network in candidate_finish */
    candidate_finish(false, fail_code, NULL, NULL, NULL, fail_result, true);
}

/* ------------------------------------------------------------------------- */
/* Normal connection flow                                                    */
/* ------------------------------------------------------------------------- */

static void start_saved_connection(void)
{
    if (s_migrating) {
        const char *mig_sec = s_mig_password[0] ? "wpa2" : "open";
        strlcpy(s_sta_ssid, s_mig_ssid, sizeof(s_sta_ssid));
        s_ignore_next_disconnect = false;
        esp_wifi_disconnect();
        s_ignore_next_disconnect = true;
        set_sta_config(s_mig_ssid, mig_sec, s_mig_password, false);
        s_sta_state = WIFI_STA_CONNECTING;
        s_connect_started_ms = mono_ms();
        s_assoc_deadline_ms = s_connect_started_ms + ASSOC_TIMEOUT_MS;
        s_dhcp_deadline_ms = 0;
        esp_wifi_connect();
        return;
    }
    if (!s_has_saved || s_saved_ssid[0] == '\0') {
        s_sta_state = WIFI_STA_UNCONFIGURED;
        return;
    }
    strlcpy(s_sta_ssid, s_saved_ssid, sizeof(s_sta_ssid));
    s_ignore_next_disconnect = (s_sta_state == WIFI_STA_ONLINE || s_sta_state == WIFI_STA_CONNECTING ||
                                s_sta_state == WIFI_STA_WAITING_IP);
    if (s_ignore_next_disconnect) esp_wifi_disconnect();
    set_sta_config(s_saved_ssid, s_saved_security, s_saved_password, s_saved_hidden);
    s_sta_state = WIFI_STA_CONNECTING;
    s_in_backoff = false;
    s_connect_started_ms = mono_ms();
    s_assoc_deadline_ms = s_connect_started_ms + ASSOC_TIMEOUT_MS;
    s_dhcp_deadline_ms = 0;
    esp_wifi_connect();
    ESP_LOGI(TAG, "connecting to saved network \"%s\"", s_saved_ssid);
}

static void sta_handle_failure(const char *category, int reason, bool notify)
{
    if (notify && s_was_online_for_event) {
        s_was_online_for_event = false;
        notify_net(false);
    }
    strlcpy(s_last_error, category, sizeof(s_last_error));
    s_last_reason = reason;
    memset(s_ip, 0, sizeof(s_ip));
    memset(s_netmask, 0, sizeof(s_netmask));
    memset(s_gateway, 0, sizeof(s_gateway));
    memset(s_dns, 0, sizeof(s_dns));
    s_rssi = 0;
    s_channel = 0;
    s_bssid[0] = '\0';
    if (s_outage_start_ms == 0) s_outage_start_ms = mono_ms();
    if (!s_has_saved && !s_migrating) {
        s_sta_state = WIFI_STA_UNCONFIGURED;
        return;
    }
    static const uint32_t base_ms[] = { 1000, 2000, 4000, 8000, 16000, 32000, 60000 };
    uint32_t base = base_ms[s_backoff_idx < 7 ? s_backoff_idx : 6];
    if (s_backoff_idx < 6) s_backoff_idx++;
    uint32_t r = esp_random() % 41;
    uint32_t delay = base * (80 + r) / 100;
    if (delay < 500) delay = 500;
    s_retry_at_ms = mono_ms() + delay;
    s_in_backoff = true;
    s_sta_state = WIFI_STA_BACKOFF;
    ESP_LOGW(TAG, "STA failed: %s (reason %d), retry in %lu ms", category, reason,
             (unsigned long)delay);
    syslog_add(ESP_LOG_WARN, "wifi", "sta_disconnected", category, "", "", -1, s_saved_ssid);
}

static void normal_on_got_ip(const wifi_evt_t *ev)
{
    char ip_str[16], mask_str[16], gw_str[16], dns_str[16];
    u32_to_ip(ntohl(ev->ip.addr), ip_str);
    u32_to_ip(ntohl(ev->mask.addr), mask_str);
    u32_to_ip(ntohl(ev->gw.addr), gw_str);
    u32_to_ip(ntohl(ev->dns.addr), dns_str);
    if (s_sta_state == WIFI_STA_ONLINE && strcmp(s_ip, ip_str) == 0) {
        /* duplicate GOT_IP for the same address does not disrupt connections */
        return;
    }
    char prefix[20];
    compute_prefix(ip_str, mask_str, prefix);
    bool online_before = s_was_online_for_event;

    strlcpy(s_ip, ip_str, sizeof(s_ip));
    strlcpy(s_netmask, mask_str, sizeof(s_netmask));
    strlcpy(s_gateway, gw_str, sizeof(s_gateway));
    strlcpy(s_dns, dns_str, sizeof(s_dns));
    update_rssi();
    s_sta_state = WIFI_STA_ONLINE;
    s_in_backoff = false;
    s_backoff_idx = 0;
    s_online_since_ms = mono_ms();
    s_auto_ap_opened = false;
    s_outage_start_ms = 0;
    s_last_reason = 0;
    s_last_error[0] = '\0';
    s_was_online_for_event = true;

    if (s_migrating) {
        /* first boot migration from legacy panel/wifi credentials */
        char new_profile[33];
        generate_hex_id(new_profile, 16);
        char ec[32] = {0};
        const char *mig_sec = s_mig_password[0] ? "wpa2" : "open";
        if (config_store_wifi_set(s_mig_ssid, mig_sec, s_mig_password, false) == ESP_OK) {
            commit_wifi_snapshot(new_profile, prefix, 0, ec, sizeof(ec));
            strlcpy(s_profile_id, new_profile, sizeof(s_profile_id));
            strlcpy(s_prefix, prefix, sizeof(s_prefix));
        }
        strlcpy(s_saved_ssid, s_mig_ssid, sizeof(s_saved_ssid));
        strlcpy(s_saved_security, mig_sec, sizeof(s_saved_security));
        strlcpy(s_saved_password, s_mig_password, sizeof(s_saved_password));
        s_saved_hidden = false;
        s_has_saved = true;
        s_migrating = false;
        memset(s_mig_password, 0, sizeof(s_mig_password));
        config_store_legacy_wifi_clear();
        ESP_LOGI(TAG, "legacy Wi-Fi credentials migrated");
    } else if (s_profile_id[0] == '\0' || strcmp(s_prefix, prefix) != 0) {
        char new_profile[33];
        if (s_profile_id[0] == '\0') generate_hex_id(new_profile, 16);
        else strlcpy(new_profile, s_profile_id, sizeof(new_profile));
        char ec[32] = {0};
        if (commit_wifi_snapshot(new_profile, prefix, 0, ec, sizeof(ec))) {
            strlcpy(s_profile_id, new_profile, sizeof(s_profile_id));
            strlcpy(s_prefix, prefix, sizeof(s_prefix));
        } else {
            ESP_LOGW(TAG, "failed to persist wifi network prefix: %s", ec);
            strlcpy(s_prefix, prefix, sizeof(s_prefix));
        }
    }
    if (online_before && s_sta_state == WIFI_STA_ONLINE) {
        /* IP changed while online: downstream sees new network generation */
    }
    if (s_ap_state != WIFI_AP_OFF && !s_ap_closing) {
        s_ap_closing = true;
        s_ap_closes_at_ms = mono_ms() + AP_CLOSE_DELAY_MS;
    }
    ESP_LOGI(TAG, "STA online: ip=%s gateway=%s dns=%s rssi=%d", s_ip, s_gateway, s_dns, s_rssi);
    syslog_add(ESP_LOG_INFO, "wifi", "sta_online", "OK", "", "", -1, s_saved_ssid);
    notify_net(true);
}

/* ------------------------------------------------------------------------- */
/* Scan processing                                                           */
/* ------------------------------------------------------------------------- */

static void scan_job_complete(bool ok, const char *err_code)
{
    xSemaphoreTake(s_lock, portMAX_DELAY);
    s_scan.active_driver = false;
    if (s_scan.busy) {
        s_scan.ok = ok;
        if (err_code) strlcpy(s_scan.err_code, err_code, sizeof(s_scan.err_code));
        xSemaphoreGive(s_scan.done_sem);
    }
    xSemaphoreGive(s_lock);
}

static cJSON *scan_cache_to_json_locked(void)
{
    cJSON *o = cJSON_CreateObject();
    if (!o) return NULL;
    time_t wall = s_scan_cache.scanned_wall;
    int64_t mono = s_scan_cache.scanned_mono_ms;
    if (s_scan_cache.valid) {
        char iso[24] = {0};
        system_time_format_iso(wall, iso, sizeof(iso));
        if (!(iso[0] ? cJSON_AddStringToObject(o, "scannedAt", iso)
                     : cJSON_AddNullToObject(o, "scannedAt"))) goto fail;
        int64_t age_ms = mono_ms() - mono;
        if (age_ms < 0) age_ms = 0;
        if (!cJSON_AddNumberToObject(o, "ageSec", (double)(age_ms / 1000)) ||
            !cJSON_AddBoolToObject(o, "stale", age_ms > 120000)) goto fail;
    } else {
        if (!cJSON_AddNullToObject(o, "scannedAt") ||
            !cJSON_AddNullToObject(o, "ageSec") ||
            !cJSON_AddBoolToObject(o, "stale", true)) goto fail;
    }
    if (!cJSON_AddNumberToObject(o, "totalFound", s_scan_cache.valid ? s_scan_cache.total_found : 0) ||
        !cJSON_AddBoolToObject(o, "truncated", s_scan_cache.valid && s_scan_cache.truncated)) goto fail;
    cJSON *items = cJSON_AddArrayToObject(o, "items");
    if (!items) goto fail;
    for (int i = 0; i < (s_scan_cache.valid ? s_scan_cache.count : 0); i++) {
        scan_item_t *it = &s_scan_cache.items[i];
        cJSON *io = cJSON_CreateObject();
        if (!io) goto fail;
        cJSON_AddItemToArray(items, io);
        if (!cJSON_AddStringToObject(io, "ssid", it->ssid) ||
            !cJSON_AddStringToObject(io, "bssid", it->bssid) ||
            !cJSON_AddNumberToObject(io, "channel", it->channel) ||
            !cJSON_AddNumberToObject(io, "rssiDbm", it->rssi) ||
            !cJSON_AddStringToObject(io, "authMode", it->auth) ||
            !cJSON_AddBoolToObject(io, "hidden", it->hidden) ||
            !cJSON_AddBoolToObject(io, "current", it->current)) goto fail;
    }
    cJSON *channels = cJSON_AddArrayToObject(o, "channels");
    if (!channels) goto fail;
    for (int ch = 1; ch <= 13; ch++) {
        int ap_count = 0, strong = 0, max_rssi = -127;
        bool current = false;
        if (s_scan_cache.valid) {
            for (int i = 0; i < s_scan_cache.count; i++) {
                scan_item_t *it = &s_scan_cache.items[i];
                if (it->channel != ch) continue;
                ap_count++;
                if (it->rssi >= -67) strong++;
                if (it->rssi > max_rssi) max_rssi = it->rssi;
                if (it->current) current = true;
            }
        }
        if (ap_count <= 0) continue;
        cJSON *co = cJSON_CreateObject();
        if (!co) goto fail;
        cJSON_AddItemToArray(channels, co);
        if (!cJSON_AddNumberToObject(co, "channel", ch) ||
            !cJSON_AddNumberToObject(co, "apCount", ap_count) ||
            !cJSON_AddNumberToObject(co, "strongCount", strong) ||
            !cJSON_AddNumberToObject(co, "maxRssiDbm", max_rssi) ||
            !cJSON_AddBoolToObject(co, "current", current)) goto fail;
    }
    return o;
fail:
    cJSON_Delete(o);
    return NULL;
}

static int scan_item_cmp(const void *a, const void *b)
{
    const scan_item_t *ia = a, *ib = b;
    return ib->rssi - ia->rssi;
}

static void scan_process_results(void)
{
    uint16_t total = 0;
    if (esp_wifi_scan_get_ap_num(&total) != ESP_OK) {
        esp_wifi_clear_ap_list();
        scan_job_complete(false, "SCAN_FAILED");
        return;
    }
    uint16_t fetch = total > 64 ? 64 : total;
    scan_item_t *tmp = NULL;
    if (fetch) {
#if CONFIG_SPIRAM
        tmp = heap_caps_malloc_prefer(fetch * sizeof(*tmp), 2, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT,
                                       MALLOC_CAP_DEFAULT);
#else
        tmp = malloc(fetch * sizeof(*tmp));
#endif
    }
    if (fetch && !tmp) {
        esp_wifi_clear_ap_list();
        scan_job_complete(false, "LOW_RESOURCE");
        return;
    }
    /* Release each driver record as it is consumed instead of allocating
     * a second array of up to 64 full wifi_ap_record_t objects. */
    int tmp_n = 0;
    for (int i = 0; i < fetch; i++) {
        wifi_ap_record_t rec;
        if (esp_wifi_scan_get_ap_record(&rec) != ESP_OK) {
            esp_wifi_clear_ap_list();
            free(tmp);
            scan_job_complete(false, "SCAN_FAILED");
            return;
        }
        char ssid[33];
        memcpy(ssid, rec.ssid, 32);
        ssid[32] = '\0';
        bool hidden = (ssid[0] == '\0');
        if (hidden && !s_scan.show_hidden) continue;
        char bssid[18];
        format_mac(rec.bssid, bssid);
        /* dedupe by BSSID keep stronger */
        int found = -1;
        for (int k = 0; k < tmp_n; k++) {
            if (strcmp(tmp[k].bssid, bssid) == 0) {
                found = k;
                break;
            }
        }
        scan_item_t it;
        memset(&it, 0, sizeof(it));
        strlcpy(it.ssid, ssid, sizeof(it.ssid));
        strlcpy(it.bssid, bssid, sizeof(it.bssid));
        it.channel = rec.primary;
        it.rssi = rec.rssi;
        strlcpy(it.auth, auth_mode_name(rec.authmode), sizeof(it.auth));
        it.hidden = hidden;
        it.current = (s_sta_state == WIFI_STA_ONLINE && s_bssid[0] &&
                      strcmp(s_bssid, bssid) == 0);
        if (found >= 0) {
            if (it.rssi > tmp[found].rssi) tmp[found] = it;
        } else {
            tmp[tmp_n++] = it;
        }
    }
    esp_wifi_clear_ap_list();
    if (tmp_n > 1) qsort(tmp, tmp_n, sizeof(scan_item_t), scan_item_cmp);
    xSemaphoreTake(s_lock, portMAX_DELAY);
    s_scan_cache.valid = true;
    s_scan_cache.show_hidden = s_scan.show_hidden;
    s_scan_cache.scanned_mono_ms = mono_ms();
    s_scan_cache.scanned_wall = system_time_now();
    s_scan_cache.total_found = total;
    s_scan_cache.truncated = total > fetch || tmp_n > SCAN_MAX_KEEP;
    s_scan_cache.count = tmp_n > SCAN_MAX_KEEP ? SCAN_MAX_KEEP : tmp_n;
    for (int i = 0; i < s_scan_cache.count; i++) s_scan_cache.items[i] = tmp[i];
    xSemaphoreGive(s_lock);
    free(tmp);
    ESP_LOGI(TAG, "scan complete: total=%u kept=%d truncated=%d", (unsigned)total,
             s_scan_cache.count, s_scan_cache.truncated);
    scan_job_complete(true, NULL);
}

/* ------------------------------------------------------------------------- */
/* Wi-Fi event handler and task                                              */
/* ------------------------------------------------------------------------- */

static void wifi_event_handler(void *arg, esp_event_base_t base, int32_t id, void *data)
{
    (void)arg;
    wifi_evt_t ev;
    memset(&ev, 0, sizeof(ev));
    if (base == WIFI_EVENT) {
        switch (id) {
        case WIFI_EVENT_STA_START:
            ev.type = EV_STA_START;
            post_evt(&ev);
            break;
        case WIFI_EVENT_STA_CONNECTED: {
            wifi_event_sta_connected_t *e = (wifi_event_sta_connected_t *)data;
            ev.type = EV_STA_CONNECTED;
            ev.channel = e->channel;
            memcpy(ev.mac, e->bssid, 6);
            post_evt(&ev);
            break;
        }
        case WIFI_EVENT_STA_DISCONNECTED: {
            wifi_event_sta_disconnected_t *e = (wifi_event_sta_disconnected_t *)data;
            ev.type = EV_STA_DISCONNECTED;
            ev.reason = e->reason;
            post_evt(&ev);
            break;
        }
        case WIFI_EVENT_AP_STACONNECTED: {
            wifi_event_ap_staconnected_t *e = (wifi_event_ap_staconnected_t *)data;
            ev.type = EV_AP_STACONNECTED;
            memcpy(ev.mac, e->mac, 6);
            post_evt(&ev);
            break;
        }
        case WIFI_EVENT_AP_STADISCONNECTED: {
            wifi_event_ap_stadisconnected_t *e = (wifi_event_ap_stadisconnected_t *)data;
            ev.type = EV_AP_STADISCONNECTED;
            memcpy(ev.mac, e->mac, 6);
            post_evt(&ev);
            break;
        }
        case WIFI_EVENT_SCAN_DONE:
            ev.type = EV_SCAN_DONE;
            post_evt(&ev);
            break;
        default:
            break;
        }
    } else if (base == IP_EVENT && id == IP_EVENT_STA_GOT_IP) {
        ip_event_got_ip_t *e = (ip_event_got_ip_t *)data;
        ev.type = EV_GOT_IP;
        ev.ip = e->ip_info.ip;
        ev.mask = e->ip_info.netmask;
        ev.gw = e->ip_info.gw;
        esp_netif_dns_info_t dns;
        if (esp_netif_get_dns_info(s_sta_netif, ESP_NETIF_DNS_MAIN, &dns) == ESP_OK) {
            ev.dns = dns.ip.u_addr.ip4;
        }
        post_evt(&ev);
    }
}

static void candidate_job_fn(yb_job_t *job)
{
    job_set_phase(job, "queued");
    wifi_evt_t ev;
    memset(&ev, 0, sizeof(ev));
    ev.type = EV_CMD_CANDIDATE;
    post_evt(&ev);
    int64_t start = mono_ms();
    while (!s_cand.finished) {
        if (job_cancelled(job) && !s_cand.cancel_sent) {
            s_cand.cancel_sent = true;
            wifi_evt_t cev;
            memset(&cev, 0, sizeof(cev));
            cev.type = EV_CMD_CANCEL_CANDIDATE;
            post_evt(&cev);
        }
        if (xSemaphoreTake(s_cand.done_sem, pdMS_TO_TICKS(100)) == pdTRUE) break;
        if (mono_ms() - start > 45000) {
            s_cand.finished = true;
            s_cand.ok = false;
            strlcpy(s_cand.code, "TIMEOUT", sizeof(s_cand.code));
            strlcpy(s_cand.result_json,
                    "{\"ok\":false,\"phase\":\"failed\",\"code\":\"TIMEOUT\"}",
                    sizeof(s_cand.result_json));
            break;
        }
    }
    char result[640];
    bool ok = s_cand.ok;
    xSemaphoreTake(s_lock, portMAX_DELAY);
    strlcpy(result, s_cand.result_json[0] ? s_cand.result_json :
            (ok ? "{\"ok\":true,\"code\":\"OK\"}" : "{\"ok\":false,\"code\":\"ERROR\"}"),
            sizeof(result));
    memset(s_cand.password, 0, sizeof(s_cand.password));
    s_cand.busy = false;
    s_cand.finished = false;
    s_cand.ok = false;
    s_cand.result_json[0] = '\0';
    xSemaphoreGive(s_lock);
    job_set_result_json(job, result);
}

static void scan_job_fn(yb_job_t *job)
{
    job_set_phase(job, "scanning");
    wifi_evt_t ev;
    memset(&ev, 0, sizeof(ev));
    ev.type = EV_CMD_SCAN_START;
    post_evt(&ev);
    int64_t start = mono_ms();
    bool cancel_sent = false;
    bool completed = false;
    for (;;) {
        if (job_cancelled(job) && !cancel_sent) {
            cancel_sent = true;
            wifi_evt_t cev;
            memset(&cev, 0, sizeof(cev));
            cev.type = EV_CMD_SCAN_STOP;
            post_evt(&cev);
        }
        if (xSemaphoreTake(s_scan.done_sem, pdMS_TO_TICKS(100)) == pdTRUE) {
            completed = true;
            break;
        }
        if (mono_ms() - start > 12000) break;
    }
    xSemaphoreTake(s_lock, portMAX_DELAY);
    bool ok = completed && s_scan.ok;
    char err[32];
    strlcpy(err, completed ? s_scan.err_code : "SCAN_TIMEOUT", sizeof(err));
    /* Snapshot before releasing the scan slot. Only the jobs worker needs
     * a serialized result, and it can keep the exact-sized string. */
    cJSON *res = ok ? scan_cache_to_json_locked() : NULL;
    s_scan.busy = false;
    s_scan.job = NULL;
    xSemaphoreGive(s_lock);
    job_set_phase(job, res ? "done" : "failed");
    if (res) {
        job_set_result(job, res);
    } else {
        job_set_error(job, ok ? "LOW_RESOURCE" : (err[0] ? err : "SCAN_FAILED"), "Wi-Fi 扫描失败", false);
    }
}

static int active_sessions_now(void)
{
    if (!s_active_sessions_fn) return 0;
    return s_active_sessions_fn(s_active_sessions_arg);
}

static __attribute__((noinline)) void candidate_fail_with_code(const char *code, bool stop_sta)
{
    char esc[192];
    json_escape(s_cand.ssid, esc, sizeof(esc));
    char result[512];
    snprintf(result, sizeof(result),
             "{\"ok\":false,\"phase\":\"failed\",\"code\":\"%.31s\",\"ssid\":\"%.191s\"}",
             code, esc);
    candidate_finish(false, code, NULL, NULL, NULL, result, stop_sta);
}

static void wifi_task(void *arg)
{
    (void)arg;
    bool boot_done = false;
    int64_t last_rssi_ms = 0;
    /* load saved credentials and legacy pending migration */
    if (config_store_wifi_get(s_saved_ssid, sizeof(s_saved_ssid), s_saved_security,
                              sizeof(s_saved_security), s_saved_password,
                              sizeof(s_saved_password), &s_saved_hidden) == ESP_OK) {
        s_has_saved = true;
        /* look up profile id & prefix from snapshot */
        cJSON *snap = config_store_get_snapshot();
        if (snap) {
            cJSON *wifi = cJSON_GetObjectItemCaseSensitive(snap, "wifi");
            const cJSON *pid = wifi ? cJSON_GetObjectItemCaseSensitive(wifi, "profileId") : NULL;
            const cJSON *pre = wifi ? cJSON_GetObjectItemCaseSensitive(wifi, "networkPrefix") : NULL;
            if (pid && cJSON_IsString(pid)) strlcpy(s_profile_id, pid->valuestring, sizeof(s_profile_id));
            if (pre && cJSON_IsString(pre)) strlcpy(s_prefix, pre->valuestring, sizeof(s_prefix));
            cJSON_Delete(snap);
        }
    } else if (!config_store_migration_done()) {
        char legacy_ssid[33], legacy_pass[65];
        if (config_store_legacy_wifi_read(legacy_ssid, sizeof(legacy_ssid), legacy_pass,
                                          sizeof(legacy_pass), NULL) &&
            legacy_ssid[0]) {
            s_migrating = true;
            strlcpy(s_mig_ssid, legacy_ssid, sizeof(s_mig_ssid));
            strlcpy(s_mig_password, legacy_pass, sizeof(s_mig_password));
            memset(legacy_pass, 0, sizeof(legacy_pass));
            ESP_LOGI(TAG, "found legacy Wi-Fi credentials awaiting migration");
        }
    }
    s_boot_ms = mono_ms();
    s_outage_start_ms = s_boot_ms;

    for (;;) {
        wifi_evt_t ev;
        if (xQueueReceive(s_evq, &ev, pdMS_TO_TICKS(100)) == pdTRUE) {
            if (ev.type == EV_STA_START && !boot_done) {
                boot_done = true;
                if (s_has_saved || s_migrating) {
                    start_saved_connection();
                } else {
                    s_sta_state = WIFI_STA_UNCONFIGURED;
                    ap_open_window(false);
                }
            } else if (ev.type == EV_STA_CONNECTED) {
                format_mac(ev.mac, s_bssid);
                s_channel = ev.channel;
                if (s_cand.active) {
                    s_cand.phase = 1;
                    s_cand.deadline_ms = mono_ms() + DHCP_TIMEOUT_MS;
                    if (s_cand.job) job_set_phase(s_cand.job, "waiting_ip");
                } else if (s_sta_state == WIFI_STA_CONNECTING) {
                    s_sta_state = WIFI_STA_WAITING_IP;
                    s_dhcp_deadline_ms = mono_ms() + DHCP_TIMEOUT_MS;
                }
            } else if (ev.type == EV_GOT_IP) {
                if (s_cand.active) {
                    candidate_on_got_ip(&ev);
                } else {
                    normal_on_got_ip(&ev);
                }
            } else if (ev.type == EV_STA_DISCONNECTED) {
                if (s_ignore_next_disconnect) {
                    s_ignore_next_disconnect = false;
                } else if (s_manual_disconnect) {
                    /* forget flow */
                } else if (s_cand.active) {
                    candidate_fail_with_code(classify_reason(ev.reason), false);
                } else if (s_has_saved || s_migrating) {
                    sta_handle_failure(classify_reason(ev.reason), ev.reason, true);
                }
            } else if (ev.type == EV_AP_STACONNECTED) {
                xSemaphoreTake(s_lock, portMAX_DELAY);
                if (s_ap_sta_count < MAX_AP_STA) {
                    memcpy(s_ap_sta_macs[s_ap_sta_count++], ev.mac, 6);
                }
                xSemaphoreGive(s_lock);
            } else if (ev.type == EV_AP_STADISCONNECTED) {
                xSemaphoreTake(s_lock, portMAX_DELAY);
                for (int i = 0; i < s_ap_sta_count; i++) {
                    if (memcmp(s_ap_sta_macs[i], ev.mac, 6) == 0) {
                        for (int k = i; k + 1 < s_ap_sta_count; k++) {
                            memcpy(s_ap_sta_macs[k], s_ap_sta_macs[k + 1], 6);
                        }
                        s_ap_sta_count--;
                        break;
                    }
                }
                xSemaphoreGive(s_lock);
            } else if (ev.type == EV_SCAN_DONE) {
                if (s_scan.active_driver) {
                    scan_process_results();
                    s_scan.active_driver = false;
                }
            } else if (ev.type == EV_CMD_OPEN_AP) {
                if (s_ap_state == WIFI_AP_OFF || ev.recovery) {
                    ap_open_window(ev.recovery);
                } else {
                    /* refresh window */
                    s_ap_expires_ms = mono_ms() + AP_WINDOW_MS;
                    s_ap_closing = false;
                    s_ap_closes_at_ms = 0;
                    generate_ap_password();
                    wifi_config_t ap_cfg;
                    memset(&ap_cfg, 0, sizeof(ap_cfg));
                    strlcpy((char *)ap_cfg.ap.ssid, s_ap_ssid, sizeof(ap_cfg.ap.ssid));
                    ap_cfg.ap.ssid_len = (uint8_t)strlen(s_ap_ssid);
                    strlcpy((char *)ap_cfg.ap.password, s_ap_pass, sizeof(ap_cfg.ap.password));
                    ap_cfg.ap.channel = 1;
                    ap_cfg.ap.authmode = WIFI_AUTH_WPA2_PSK;
                    ap_cfg.ap.max_connection = 2;
                    esp_wifi_set_config(WIFI_IF_AP, &ap_cfg);
                    print_provision_hint();
                }
            } else if (ev.type == EV_CMD_CLOSE_AP) {
                if (!s_cand.active) ap_close_window();
            } else if (ev.type == EV_CMD_RECONNECT) {
                if (!s_cand.active) {
                    if (s_has_saved || s_migrating) {
                        s_backoff_idx = 0;
                        s_retry_at_ms = 0;
                        s_in_backoff = false;
                        start_saved_connection();
                    }
                }
            } else if (ev.type == EV_CMD_FORGET) {
                s_manual_disconnect = true;
                esp_wifi_disconnect();
                s_manual_disconnect = false;
                s_has_saved = false;
                s_migrating = false;
                s_saved_ssid[0] = '\0';
                s_saved_security[0] = '\0';
                memset(s_saved_password, 0, sizeof(s_saved_password));
                memset(s_mig_password, 0, sizeof(s_mig_password));
                memset(s_ip, 0, sizeof(s_ip));
                memset(s_netmask, 0, sizeof(s_netmask));
                memset(s_gateway, 0, sizeof(s_gateway));
                memset(s_dns, 0, sizeof(s_dns));
                s_profile_id[0] = '\0';
                s_prefix[0] = '\0';
                s_sta_state = WIFI_STA_UNCONFIGURED;
                s_in_backoff = false;
                s_last_error[0] = '\0';
                s_last_reason = 0;
                if (s_was_online_for_event) {
                    s_was_online_for_event = false;
                    notify_net(false);
                }
                config_store_legacy_wifi_clear();
                if (s_ap_state == WIFI_AP_OFF) ap_open_window(true);
                else {
                    s_ap_state = WIFI_AP_RECOVERY;
                    s_ap_expires_ms = mono_ms() + AP_WINDOW_MS;
                    s_ap_closing = false;
                    s_ap_closes_at_ms = 0;
                }
            } else if (ev.type == EV_CMD_CANDIDATE) {
                if (s_cand.active) continue;
                s_cand.active = true;
                s_cand.finished = false;
                s_cand.phase = 0;
                s_cand.deadline_ms = mono_ms() + ASSOC_TIMEOUT_MS;
                s_cand.cancel_sent = false;
                if (s_cand.job) job_set_phase(s_cand.job, "connecting");
                if (s_was_online_for_event) {
                    s_was_online_for_event = false;
                    notify_net(false);
                }
                strlcpy(s_sta_ssid, s_cand.ssid, sizeof(s_sta_ssid));
                strlcpy(s_security, s_cand.security, sizeof(s_security));
                memset(s_ip, 0, sizeof(s_ip));
                memset(s_netmask, 0, sizeof(s_netmask));
                memset(s_gateway, 0, sizeof(s_gateway));
                memset(s_dns, 0, sizeof(s_dns));
                if (s_sta_state == WIFI_STA_ONLINE || s_sta_state == WIFI_STA_CONNECTING ||
                    s_sta_state == WIFI_STA_WAITING_IP) {
                    s_ignore_next_disconnect = true;
                    esp_wifi_disconnect();
                }
                set_sta_config(s_cand.ssid, s_cand.security, s_cand.password, s_cand.hidden);
                s_sta_state = WIFI_STA_CONNECTING;
                esp_wifi_connect();
            } else if (ev.type == EV_CMD_CANCEL_CANDIDATE) {
                if (s_cand.active) {
                    candidate_fail_with_code("CANCELED", true);
                }
            } else if (ev.type == EV_CMD_SCAN_START) {
                if (!s_scan.busy || s_scan.active_driver) continue;
                bool busy = s_cand.active || s_sta_state == WIFI_STA_CONNECTING ||
                            s_sta_state == WIFI_STA_WAITING_IP || active_sessions_now() > 0;
                if (busy) {
                    scan_job_complete(false, "BUSY");
                    continue;
                }
                wifi_scan_config_t scfg;
                memset(&scfg, 0, sizeof(scfg));
                scfg.show_hidden = s_scan.show_hidden;
                scfg.scan_type = WIFI_SCAN_TYPE_ACTIVE;
                scfg.scan_time.active.min = 20;
                scfg.scan_time.active.max = 100;
                esp_err_t err = esp_wifi_scan_start(&scfg, false);
                if (err != ESP_OK) {
                    scan_job_complete(false, "SCAN_FAILED");
                } else {
                    s_scan.active_driver = true;
                    s_scan.deadline_ms = mono_ms() + SCAN_TIMEOUT_MS;
                }
            } else if (ev.type == EV_CMD_SCAN_STOP) {
                if (s_scan.active_driver) {
                    esp_wifi_scan_stop();
                    esp_wifi_clear_ap_list();
                    s_scan.active_driver = false;
                    scan_job_complete(false, "CANCELED");
                }
            }
        }

        /* periodic timers */
        int64_t now = mono_ms() ? mono_ms() : (esp_timer_get_time() / 1000);
        now = mono_ms();
        if (boot_done) {
            /* candidate timeout */
            if (s_cand.active && now >= s_cand.deadline_ms) {
                const char *code = s_cand.phase == 0 ? "NO_AP" : "DHCP_TIMEOUT";
                candidate_fail_with_code(code, true);
            }
            /* normal connect/dhcp timeouts */
            if (!s_cand.active && !s_ignore_next_disconnect) {
                if (s_sta_state == WIFI_STA_CONNECTING && s_assoc_deadline_ms > 0 &&
                    now >= s_assoc_deadline_ms) {
                    s_ignore_next_disconnect = true;
                    esp_wifi_disconnect();
                    sta_handle_failure("NO_AP", 200, true);
                } else if (s_sta_state == WIFI_STA_WAITING_IP && s_dhcp_deadline_ms > 0 &&
                           now >= s_dhcp_deadline_ms) {
                    s_ignore_next_disconnect = true;
                    esp_wifi_disconnect();
                    sta_handle_failure("DHCP_TIMEOUT", 0, true);
                }
            }
            /* backoff retry */
            if (s_sta_state == WIFI_STA_BACKOFF && s_in_backoff && !s_cand.active &&
                now >= s_retry_at_ms && (s_has_saved || s_migrating)) {
                start_saved_connection();
            }
            /* backoff reset after 60s online */
            if (s_sta_state == WIFI_STA_ONLINE && now - s_online_since_ms >= 60000) {
                s_backoff_idx = 0;
            }
            if (s_sta_state == WIFI_STA_ONLINE && now - last_rssi_ms >= 5000) {
                last_rssi_ms = now;
                update_rssi();
            }
            /* AP window expiry */
            if (s_ap_state != WIFI_AP_OFF && !s_ap_closing && s_ap_expires_ms > 0 &&
                now >= s_ap_expires_ms) {
                if (s_cand.active) {
                    s_ap_close_pending = true;
                } else {
                    ap_close_window();
                }
            }
            if (s_ap_closing && s_ap_closes_at_ms > 0 && now >= s_ap_closes_at_ms) {
                if (!s_cand.active) ap_close_window();
            }
            /* auto-open window after 120s without IP (once per outage) */
            if ((s_has_saved || s_migrating) && s_sta_state != WIFI_STA_ONLINE &&
                !s_auto_ap_opened && s_ap_state == WIFI_AP_OFF && s_outage_start_ms > 0 &&
                now - s_outage_start_ms >= AUTO_AP_AFTER_MS) {
                s_auto_ap_opened = true;
                ap_open_window(true);
            }
            /* scan timeout / abort when tunnel session appears */
            if (s_scan.active_driver) {
                if (now >= s_scan.deadline_ms) {
                    esp_wifi_scan_stop();
                    esp_wifi_clear_ap_list();
                    s_scan.active_driver = false;
                    scan_job_complete(false, "SCAN_TIMEOUT");
                } else if (active_sessions_now() > 0) {
                    esp_wifi_scan_stop();
                    esp_wifi_clear_ap_list();
                    s_scan.active_driver = false;
                    scan_job_complete(false, "SCAN_ABORTED");
                }
            }
        }
    }
}

/* ------------------------------------------------------------------------- */
/* Public API                                                                */
/* ------------------------------------------------------------------------- */

esp_err_t wifi_mgr_init(void)
{
    if (s_task && s_lock && s_evq) return ESP_OK;
    s_lock = xSemaphoreCreateMutex();
    s_evq = xQueueCreate(16, sizeof(wifi_evt_t));
    s_cand.done_sem = xSemaphoreCreateBinary();
    s_scan.done_sem = xSemaphoreCreateBinary();
    if (!s_lock || !s_evq || !s_cand.done_sem || !s_scan.done_sem) goto fail_create;
    /* Load the persisted network profile synchronously so the tunnel state
     * machine never mistakes a boot-time "not loaded yet" for a new network. */
    cJSON *snap = config_store_get_snapshot();
    if (snap) {
        cJSON *wifi = cJSON_GetObjectItemCaseSensitive(snap, "wifi");
        const cJSON *pid = wifi ? cJSON_GetObjectItemCaseSensitive(wifi, "profileId") : NULL;
        const cJSON *pre = wifi ? cJSON_GetObjectItemCaseSensitive(wifi, "networkPrefix") : NULL;
        if (pid && cJSON_IsString(pid)) strlcpy(s_profile_id, pid->valuestring, sizeof(s_profile_id));
        if (pre && cJSON_IsString(pre)) strlcpy(s_prefix, pre->valuestring, sizeof(s_prefix));
        cJSON_Delete(snap);
    }

    esp_netif_create_default_wifi_sta();
    s_sta_netif = esp_netif_get_handle_from_ifkey("WIFI_STA_DEF");
    s_ap_netif = esp_netif_create_default_wifi_ap();
    if (!s_sta_netif || !s_ap_netif) goto fail_wifi;

    wifi_init_config_t init_cfg = WIFI_INIT_CONFIG_DEFAULT();
    esp_err_t err = esp_wifi_init(&init_cfg);
    if (err != ESP_OK) { ESP_LOGE(TAG, "esp_wifi_init: %s", esp_err_to_name(err)); goto fail_netif; }
    err = esp_wifi_set_storage(WIFI_STORAGE_RAM);
    if (err != ESP_OK) goto fail_deinit;
    err = esp_event_handler_instance_register(WIFI_EVENT, ESP_EVENT_ANY_ID,
                                              wifi_event_handler, NULL, &s_wifi_ev_inst);
    if (err != ESP_OK) { s_wifi_ev_inst = NULL; goto fail_deinit; }
    err = esp_event_handler_instance_register(IP_EVENT, IP_EVENT_STA_GOT_IP,
                                              wifi_event_handler, NULL, &s_ip_ev_inst);
    if (err != ESP_OK) { s_ip_ev_inst = NULL; goto fail_unreg; }
    esp_wifi_set_ps(WIFI_PS_NONE);
    err = esp_wifi_set_mode(WIFI_MODE_STA);
    if (err != ESP_OK) goto fail_unreg;
    err = esp_wifi_start();
    if (err != ESP_OK) goto fail_unreg;
    if (xTaskCreate(wifi_task, "wifi_mgr", 5120, NULL, 6, &s_task) != pdPASS) {
        s_task = NULL;
        goto fail_unreg;
    }
    return ESP_OK;

fail_unreg:
    if (s_wifi_ev_inst) {
        esp_event_handler_instance_unregister(WIFI_EVENT, ESP_EVENT_ANY_ID, s_wifi_ev_inst);
        s_wifi_ev_inst = NULL;
    }
    if (s_ip_ev_inst) {
        esp_event_handler_instance_unregister(IP_EVENT, IP_EVENT_STA_GOT_IP, s_ip_ev_inst);
        s_ip_ev_inst = NULL;
    }
    esp_wifi_stop();
fail_deinit:
    esp_wifi_deinit();
fail_netif:
    if (s_sta_netif) { esp_netif_destroy(s_sta_netif); s_sta_netif = NULL; }
    if (s_ap_netif) { esp_netif_destroy(s_ap_netif); s_ap_netif = NULL; }
fail_wifi:
fail_create:
    if (s_evq) { vQueueDelete(s_evq); s_evq = NULL; }
    if (s_cand.done_sem) { vSemaphoreDelete(s_cand.done_sem); s_cand.done_sem = NULL; }
    if (s_scan.done_sem) { vSemaphoreDelete(s_scan.done_sem); s_scan.done_sem = NULL; }
    if (s_lock) { vSemaphoreDelete(s_lock); s_lock = NULL; }
    ESP_LOGE(TAG, "wifi manager init failed");
    syslog_add(ESP_LOG_ERROR, "wifi", "init_failed", "LOW_RESOURCE", "", "", -1, NULL);
    return ESP_ERR_NO_MEM;
}

bool wifi_mgr_is_ready(void)
{
    return s_task != NULL && s_lock != NULL && s_evq != NULL;
}

void wifi_mgr_set_net_event_cb(wifi_net_event_cb_t cb, void *arg)
{
    s_net_cb = cb;
    s_net_cb_arg = arg;
}

void wifi_mgr_set_active_session_provider(wifi_count_provider_t fn, void *arg)
{
    s_active_sessions_fn = fn;
    s_active_sessions_arg = arg;
}

void wifi_mgr_set_cert_fingerprint(const char *fp)
{
    if (fp) strlcpy(s_cert_fingerprint, fp, sizeof(s_cert_fingerprint));
}

bool wifi_mgr_get_wifi_info(char *profile_id, size_t pid_sz,
                            char *prefix, size_t prefix_sz, char *sta_ip, size_t ip_sz)
{
    if (!s_lock) return false;
    xSemaphoreTake(s_lock, portMAX_DELAY);
    if (profile_id && pid_sz) strlcpy(profile_id, s_profile_id, pid_sz);
    if (prefix && prefix_sz) strlcpy(prefix, s_prefix, prefix_sz);
    if (sta_ip && ip_sz) strlcpy(sta_ip, s_ip, ip_sz);
    bool online = (s_sta_state == WIFI_STA_ONLINE);
    xSemaphoreGive(s_lock);
    return online;
}

bool wifi_mgr_is_sta_online(void)
{
    if (!s_lock) return false;
    xSemaphoreTake(s_lock, portMAX_DELAY);
    bool online = (s_sta_state == WIFI_STA_ONLINE);
    xSemaphoreGive(s_lock);
    return online;
}

bool wifi_mgr_get_sta_info(char *sta_ip, size_t ip_sz, char *prefix, size_t prefix_sz)
{
    if (!s_lock) return false;
    xSemaphoreTake(s_lock, portMAX_DELAY);
    bool online = (s_sta_state == WIFI_STA_ONLINE);
    if (sta_ip && ip_sz) strlcpy(sta_ip, online ? s_ip : "", ip_sz);
    if (prefix && prefix_sz) strlcpy(prefix, online ? s_prefix : "", prefix_sz);
    xSemaphoreGive(s_lock);
    return online;
}

cJSON *wifi_mgr_status_json(void)
{
    cJSON *o = cJSON_CreateObject();
    if (!o) return NULL;
    if (!s_lock) {
        cJSON_AddStringToObject(o, "staState", "unconfigured");
        cJSON_AddStringToObject(o, "apState", "off");
        cJSON_AddNullToObject(o, "ssid");
        cJSON_AddNullToObject(o, "savedSsid");
        cJSON_AddNullToObject(o, "ip");
        cJSON_AddNullToObject(o, "apIp");
        cJSON_AddNullToObject(o, "apSsid");
        cJSON_AddNullToObject(o, "apExpiresInSec");
        cJSON_AddNullToObject(o, "apClosesInSec");
        cJSON_AddNullToObject(o, "lastError");
        cJSON_AddBoolToObject(o, "hasSavedCredentials", false);
        cJSON_AddNullToObject(o, "lastConnectResult");
        cJSON_AddBoolToObject(o, "apClosesSoon", false);
        return o;
    }
    xSemaphoreTake(s_lock, portMAX_DELAY);
    sta_state_t st = s_sta_state;
    wifi_ap_state_t ap = s_ap_state;
    bool closing = s_ap_closing;
    int64_t now = mono_ms();
    cJSON_AddStringToObject(o, "staState", sta_state_name(st));
    cJSON_AddStringToObject(o, "apState", ap_state_name(ap));
    if (st == WIFI_STA_UNCONFIGURED) cJSON_AddNullToObject(o, "ssid");
    else cJSON_AddStringToObject(o, "ssid", s_sta_ssid);
    if (s_has_saved) {
        cJSON_AddStringToObject(o, "savedSsid", s_saved_ssid);
        cJSON_AddStringToObject(o, "savedSecurity", s_saved_security);
    } else {
        cJSON_AddNullToObject(o, "savedSsid");
        cJSON_AddNullToObject(o, "savedSecurity");
    }
    if (s_bssid[0]) cJSON_AddStringToObject(o, "bssid", s_bssid);
    else cJSON_AddNullToObject(o, "bssid");
    if (s_channel > 0) cJSON_AddNumberToObject(o, "channel", s_channel);
    else cJSON_AddNullToObject(o, "channel");
    if (st == WIFI_STA_ONLINE) cJSON_AddNumberToObject(o, "rssiDbm", s_rssi);
    else cJSON_AddNullToObject(o, "rssiDbm");
    if (s_ip[0]) cJSON_AddStringToObject(o, "ip", s_ip);
    else cJSON_AddNullToObject(o, "ip");
    if (s_netmask[0]) cJSON_AddStringToObject(o, "netmask", s_netmask);
    else cJSON_AddNullToObject(o, "netmask");
    if (s_gateway[0]) cJSON_AddStringToObject(o, "gateway", s_gateway);
    else cJSON_AddNullToObject(o, "gateway");
    if (s_dns[0]) cJSON_AddStringToObject(o, "dns", s_dns);
    else cJSON_AddNullToObject(o, "dns");
    if (st == WIFI_STA_BACKOFF && s_retry_at_ms > now) {
        cJSON_AddNumberToObject(o, "retryInSec", (double)((s_retry_at_ms - now + 999) / 1000));
    } else {
        cJSON_AddNullToObject(o, "retryInSec");
    }
    if (s_last_reason != 0) cJSON_AddNumberToObject(o, "lastReason", s_last_reason);
    else cJSON_AddNullToObject(o, "lastReason");
    if (s_last_error[0]) cJSON_AddStringToObject(o, "lastError", s_last_error);
    else cJSON_AddNullToObject(o, "lastError");
    cJSON_AddBoolToObject(o, "hasSavedCredentials", s_has_saved);
    if (s_last_cand_present) {
        cJSON *lr = cJSON_CreateObject();
        cJSON_AddBoolToObject(lr, "ok", s_last_cand_ok);
        cJSON_AddStringToObject(lr, "code", s_last_cand_code);
        cJSON_AddStringToObject(lr, "ssid", s_last_cand_ssid);
        char iso[24] = {0};
        system_time_format_iso(s_last_cand_wall, iso, sizeof(iso));
        if (iso[0]) cJSON_AddStringToObject(lr, "at", iso);
        else cJSON_AddNullToObject(lr, "at");
        cJSON_AddItemToObject(o, "lastConnectResult", lr);
    } else {
        cJSON_AddNullToObject(o, "lastConnectResult");
    }
    if (ap != WIFI_AP_OFF) {
        cJSON_AddStringToObject(o, "apIp", s_ap_ip);
        cJSON_AddStringToObject(o, "apSsid", s_ap_ssid);
        if (closing) {
            cJSON_AddNumberToObject(o, "apExpiresInSec", 0);
            int64_t rem = s_ap_closes_at_ms - now;
            cJSON_AddNumberToObject(o, "apClosesInSec", rem > 0 ? (double)((rem + 999) / 1000) : 0);
        } else {
            int64_t rem = s_ap_expires_ms - now;
            cJSON_AddNumberToObject(o, "apExpiresInSec", rem > 0 ? (double)((rem + 999) / 1000) : 0);
            cJSON_AddNullToObject(o, "apClosesInSec");
        }
    } else {
        cJSON_AddNullToObject(o, "apIp");
        cJSON_AddNullToObject(o, "apSsid");
        cJSON_AddNullToObject(o, "apExpiresInSec");
        cJSON_AddNullToObject(o, "apClosesInSec");
    }
    cJSON_AddBoolToObject(o, "apClosesSoon", closing);
    xSemaphoreGive(s_lock);
    return o;
}

void wifi_mgr_reconnect_now(void)
{
    wifi_evt_t ev;
    memset(&ev, 0, sizeof(ev));
    ev.type = EV_CMD_RECONNECT;
    post_evt(&ev);
}

void wifi_mgr_open_ap_window(bool recovery)
{
    wifi_evt_t ev;
    memset(&ev, 0, sizeof(ev));
    ev.type = EV_CMD_OPEN_AP;
    ev.recovery = recovery;
    post_evt(&ev);
}

bool wifi_mgr_ap_set_enabled(bool enabled)
{
    if (!s_lock) return false;
    xSemaphoreTake(s_lock, portMAX_DELAY);
    bool sta_online = (s_sta_state == WIFI_STA_ONLINE);
    bool ap_active = (s_ap_state != WIFI_AP_OFF);
    xSemaphoreGive(s_lock);
    if (enabled) {
        if (!ap_active) wifi_mgr_open_ap_window(false);
        return true;
    }
    if (!sta_online) return false; /* only AP management channel remains */
    if (ap_active) {
        wifi_evt_t ev;
        memset(&ev, 0, sizeof(ev));
        ev.type = EV_CMD_CLOSE_AP;
        post_evt(&ev);
    }
    return true;
}

bool wifi_mgr_ap_writes_allowed(void)
{
    if (!s_lock) return false;
    // s_ap_state and expiry are updated by wifi_task under s_lock
    xSemaphoreTake(s_lock, portMAX_DELAY);
    bool ok = (s_ap_state != WIFI_AP_OFF) && !s_ap_closing && (s_cand.active == false) &&
              (mono_ms() < s_ap_expires_ms);
    /* even while a candidate is active, connect conflicts are handled by
     * candidate busy; allow writes check to focus on window state */
    ok = (s_ap_state != WIFI_AP_OFF) && !s_ap_closing && (mono_ms() < s_ap_expires_ms);
    xSemaphoreGive(s_lock);
    return ok;
}

void wifi_mgr_forget(bool open_recovery)
{
    (void)open_recovery;
    wifi_evt_t ev;
    memset(&ev, 0, sizeof(ev));
    ev.type = EV_CMD_FORGET;
    post_evt(&ev);
}

bool wifi_mgr_ap_client_allowed(const char *local_ip, const char *peer_ip)
{
    if (!local_ip || !peer_ip || !s_lock) return false;
    xSemaphoreTake(s_lock, portMAX_DELAY);
    bool active = s_ap_state != WIFI_AP_OFF;
    char ap_ip[16];
    strlcpy(ap_ip, s_ap_ip, sizeof(ap_ip));
    uint8_t macs[MAX_AP_STA][6];
    int mac_n = s_ap_sta_count;
    for (int i = 0; i < mac_n; i++) memcpy(macs[i], s_ap_sta_macs[i], 6);
    xSemaphoreGive(s_lock);
    if (!active || strcmp(local_ip, ap_ip) != 0) return false;
    uint32_t ap_u = 0, peer_u = 0;
    if (!parse_ipv4_u32(ap_ip, &ap_u) || !parse_ipv4_u32(peer_ip, &peer_u)) return false;
    if ((ap_u & 0xFFFFFF00u) != (peer_u & 0xFFFFFF00u)) return false;
    if (mac_n <= 0) return false;
    esp_netif_pair_mac_ip_t pairs[MAX_AP_STA];
    memset(pairs, 0, sizeof(pairs));
    for (int i = 0; i < mac_n; i++) memcpy(pairs[i].mac, macs[i], 6);
    if (esp_netif_dhcps_get_clients_by_mac(s_ap_netif, mac_n, pairs) != ESP_OK) {
        return false;
    }
    char ibuf[16];
    for (int i = 0; i < mac_n; i++) {
        esp_ip4addr_ntoa(&pairs[i].ip, ibuf, sizeof(ibuf));
        if (strcmp(ibuf, peer_ip) == 0) return true;
    }
    return false;
}

static char *ap_ip_string(const char *local_ip)
{
    return (char *)local_ip;
}

bool wifi_mgr_provision_peer_info(const char *local_ip, const char *peer_ip,
                                  char token_out[33], int *expires_in_sec,
                                  char *phase, size_t phase_sz)
{
    if (!wifi_mgr_ap_client_allowed(local_ip, peer_ip)) return false;
    xSemaphoreTake(s_lock, portMAX_DELAY);
    if (s_ap_state == WIFI_AP_OFF) {
        xSemaphoreGive(s_lock);
        return false;
    }
    prov_client_t *slot = NULL;
    for (int i = 0; i < MAX_PROV_CLIENTS; i++) {
        if (s_prov_clients[i].used && s_prov_clients[i].window_gen == s_ap_window_gen &&
            strcmp(s_prov_clients[i].ip, peer_ip) == 0) {
            slot = &s_prov_clients[i];
            break;
        }
    }
    if (!slot) {
        for (int i = 0; i < MAX_PROV_CLIENTS; i++) {
            if (!s_prov_clients[i].used) {
                slot = &s_prov_clients[i];
                break;
            }
        }
        if (!slot) slot = &s_prov_clients[0];
        memset(slot, 0, sizeof(*slot));
        slot->used = true;
        strlcpy(slot->ip, peer_ip, sizeof(slot->ip));
        slot->window_gen = s_ap_window_gen;
        generate_hex_id(slot->token, 16);
    }
    strlcpy(token_out, slot->token, 33);
    int64_t now = mono_ms();
    if (s_ap_closing) {
        if (phase && phase_sz) strlcpy(phase, "closing", phase_sz);
        int64_t rem = s_ap_closes_at_ms - now;
        if (expires_in_sec) *expires_in_sec = rem > 0 ? (int)((rem + 999) / 1000) : 0;
    } else {
        if (phase && phase_sz) {
            strlcpy(phase, s_cand.active ? "candidate" : "provisioning", phase_sz);
        }
        int64_t rem = s_ap_expires_ms - now;
        if (expires_in_sec) *expires_in_sec = rem > 0 ? (int)((rem + 999) / 1000) : 0;
    }
    xSemaphoreGive(s_lock);
    (void)ap_ip_string;
    return true;
}

bool wifi_mgr_provision_validate(const char *local_ip, const char *peer_ip,
                                 const char *token, bool require_writable)
{
    if (!token || strlen(token) != 32) return false;
    if (!wifi_mgr_ap_client_allowed(local_ip, peer_ip)) return false;
    xSemaphoreTake(s_lock, portMAX_DELAY);
    bool ok = false;
    if (s_ap_state != WIFI_AP_OFF && (!require_writable || (!s_ap_closing && mono_ms() < s_ap_expires_ms))) {
        for (int i = 0; i < MAX_PROV_CLIENTS; i++) {
            prov_client_t *c = &s_prov_clients[i];
            if (c->used && c->window_gen == s_ap_window_gen &&
                strcmp(c->ip, peer_ip) == 0 && strcmp(c->token, token) == 0) {
                ok = true;
                break;
            }
        }
    }
    xSemaphoreGive(s_lock);
    return ok;
}

yb_job_t *wifi_mgr_candidate_submit(const char *ssid, const char *security,
                                    const char *password, bool hidden,
                                    bool provision, uint32_t expected_rev,
                                    uint64_t owner_tag, yb_job_done_cb_t cb, void *arg,
                                    char *err_code, size_t code_sz, int *http_status)
{
    if (err_code && code_sz) err_code[0] = '\0';
    if (http_status) *http_status = 200;
    if (!s_lock || !ssid || !security) return NULL;
    xSemaphoreTake(s_lock, portMAX_DELAY);
    if (s_cand.busy) {
        xSemaphoreGive(s_lock);
        if (err_code && code_sz) strlcpy(err_code, "CANDIDATE_ACTIVE", code_sz);
        if (http_status) *http_status = 409;
        return NULL;
    }
    s_cand.busy = true;
    s_cand.finished = false;
    s_cand.ok = false;
    s_cand.provision = provision;
    s_cand.expected_rev = expected_rev;
    strlcpy(s_cand.ssid, ssid, sizeof(s_cand.ssid));
    strlcpy(s_cand.security, security, sizeof(s_cand.security));
    strlcpy(s_cand.password, password ? password : "", sizeof(s_cand.password));
    s_cand.hidden = hidden;
    s_cand.cancel_sent = false;
    s_cand.result_json[0] = '\0';
    xSemaphoreTake(s_cand.done_sem, 0);
    xSemaphoreGive(s_lock);
    yb_job_t *job = jobs_submit("wifiConnect", candidate_job_fn, "{}", owner_tag, cb, arg);
    if (!job) {
        xSemaphoreTake(s_lock, portMAX_DELAY);
        s_cand.busy = false;
        memset(s_cand.password, 0, sizeof(s_cand.password));
        xSemaphoreGive(s_lock);
        if (err_code && code_sz) strlcpy(err_code, "BUSY", code_sz);
        if (http_status) *http_status = 503;
        return NULL;
    }
    xSemaphoreTake(s_lock, portMAX_DELAY);
    s_cand.job = job;
    xSemaphoreGive(s_lock);
    return job;
}

yb_job_t *wifi_mgr_scan_submit(const cJSON *params, uint64_t owner_tag,
                               yb_job_done_cb_t cb, void *arg,
                               char *err_code, size_t code_sz,
                               int *http_status, int *retry_after_sec)
{
    if (err_code && code_sz) err_code[0] = '\0';
    if (http_status) *http_status = 200;
    if (retry_after_sec) *retry_after_sec = 0;
    bool show_hidden = false;
    if (params) {
        const cJSON *sh = cJSON_GetObjectItemCaseSensitive(params, "showHidden");
        if (sh && cJSON_IsBool(sh)) show_hidden = cJSON_IsTrue(sh);
    }
    if (!s_lock) return NULL;
    xSemaphoreTake(s_lock, portMAX_DELAY);
    if (s_scan.busy) {
        /* A queued cancellation never enters scan_job_fn. Check the saved
         * ID before reusing a pointer whose job slot may have been pruned. */
        yb_job_state_t state;
        if (!jobs_query(s_scan.job_id, &state, NULL, 0, NULL, 0, NULL) ||
            state == YB_JOB_CANCELED) {
            s_scan.busy = false;
            s_scan.job = NULL;
        }
    }
    if (s_scan.busy) {
        /* A second scheduled run needs its own completion callback. Return
         * BUSY so the scheduler releases its context instead of orphaning it. */
        bool same = !cb && s_scan.show_hidden == show_hidden && s_scan.owner_tag == owner_tag;
        yb_job_t *job = same ? s_scan.job : NULL;
        xSemaphoreGive(s_lock);
        if (job) return job;
        if (err_code && code_sz) strlcpy(err_code, "BUSY", code_sz);
        if (http_status) *http_status = 409;
        return NULL;
    }
    int64_t now = mono_ms();
    if (s_scan.ever_scanned && now - s_scan.last_start_ms < SCAN_MIN_INTERVAL_MS) {
        int rem = (int)((SCAN_MIN_INTERVAL_MS - (now - s_scan.last_start_ms) + 999) / 1000);
        xSemaphoreGive(s_lock);
        if (err_code && code_sz) strlcpy(err_code, "RATE_LIMITED", code_sz);
        if (http_status) *http_status = 429;
        if (retry_after_sec) *retry_after_sec = rem < 1 ? 1 : rem;
        return NULL;
    }
    if (s_cand.active || s_cand.busy || s_sta_state == WIFI_STA_CONNECTING ||
        s_sta_state == WIFI_STA_WAITING_IP || active_sessions_now() > 0) {
        xSemaphoreGive(s_lock);
        if (err_code && code_sz) strlcpy(err_code, "BUSY", code_sz);
        if (http_status) *http_status = 409;
        return NULL;
    }
    if (!system_can_start_tool()) {
        xSemaphoreGive(s_lock);
        if (err_code && code_sz) strlcpy(err_code, "LOW_RESOURCE", code_sz);
        if (http_status) *http_status = 503;
        if (retry_after_sec) *retry_after_sec = 5;
        return NULL;
    }
    s_scan.busy = true;
    s_scan.show_hidden = show_hidden;
    s_scan.owner_tag = owner_tag;
    s_scan.ok = false;
    s_scan.err_code[0] = '\0';
    xSemaphoreTake(s_scan.done_sem, 0);
    yb_job_t *job = jobs_submit("wifiScan", scan_job_fn, NULL, owner_tag, cb, arg);
    if (!job) {
        s_scan.busy = false;
        xSemaphoreGive(s_lock);
        if (err_code && code_sz) strlcpy(err_code, "BUSY", code_sz);
        if (http_status) *http_status = 503;
        return NULL;
    }
    s_scan.last_start_ms = now;
    s_scan.ever_scanned = true;
    s_scan.job = job;
    strlcpy(s_scan.job_id, job_id(job), sizeof(s_scan.job_id));
    xSemaphoreGive(s_lock);
    return job;
}

cJSON *wifi_mgr_scan_cache_json(void)
{
    if (!s_lock) return NULL;
    xSemaphoreTake(s_lock, portMAX_DELAY);
    cJSON *o = scan_cache_to_json_locked();
    xSemaphoreGive(s_lock);
    return o;
}
