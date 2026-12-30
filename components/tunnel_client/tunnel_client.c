#include "tunnel_client.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <unistd.h>

#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "freertos/queue.h"
#include "freertos/semphr.h"
#include "esp_attr.h"
#include "esp_heap_caps.h"
#include "esp_log.h"
#include "esp_timer.h"
#include "esp_random.h"
#include "esp_app_desc.h"
#include "esp_crt_bundle.h"
#include "esp_tls.h"
#include "esp_tls_errors.h"
#include "lwip/sockets.h"
#include "lwip/netdb.h"
#include "netinet/tcp.h"

#include "board_config.h"
#include "yb_protocol.h"
#include "rule_ack.h"
#include "config_store.h"
#include "system_manager.h"
#include "tcp_relay.h"

static const char *TAG = "tunnel";

#define LIVE_SESSIONS_MAX   YB_BOARD_MAX_SESSIONS
#define CTRL_EVT_Q_LEN      16
#define MAX_PING_OUTSTANDING 3
#define PING_INTERVAL_MS    30000
#define HEARTBEAT_SUSPECT_MS 60000
#define HEARTBEAT_DEAD_MS   90000
#define OPEN_TO_READY_LIMIT_MS 16000
#define BIND_TO_READY_MS    2000

/* ------------------------------------------------------------------------- */
/* Types                                                                     */
/* ------------------------------------------------------------------------- */

typedef enum {
    TS_DISABLED = 0,
    TS_WAIT_REVIEW,
    TS_WAIT_NETWORK,
    TS_WAIT_TIME,
    TS_DIALING,
    TS_AUTHENTICATING,
    TS_SYNCING,
    TS_ONLINE,
} tunnel_state_t;

typedef enum {
    RS_DISABLED = 0,
    RS_PENDING,
    RS_SYNCING,
    RS_ACTIVE,
    RS_REJECTED,
    RS_OFFLINE,
    RS_PAUSED,
} rule_sync_t;

typedef struct {
    bool used;
    char id[33];
    uint32_t fp_hash;
    bool enabled;

    /* forwarding fields included in snapshot and hash */
    int max_sessions;
    int idle_timeout_sec;
    int bandwidth_kbps;
    char target_host[254];
    uint16_t target_port;
    char tls_name[254];
    char subdomain[64];

    /* display fields */
    char name[49];
    char service_type[8];
    int connect_timeout_ms;

    /* sync state */
    uint32_t gen;
    bool gen_assigned;
    bool needs_new_gen;
    rule_sync_t sync_state;
    bool has_published_host;
    char published_host[254];
    char last_code[32];

    /* target probe state: 0 unknown, 1 reachable, 2 unreachable */
    int target_state;
    time_t target_checked_wall;

    /* statistics */
    uint64_t connections;
    uint64_t failures;
    uint64_t bytes_up;
    uint64_t bytes_down;
    double rate_up_bps;
    double rate_down_bps;
    uint64_t rate_prev_up;
    uint64_t rate_prev_down;
    time_t last_error_time;
    char last_error[32];
} rule_rt_t;

typedef struct {
    bool used;
    char session_id[33];
    char rule_id[33];
    uint32_t gen;
    char ticket[44];
    char control_id[33];
    char peer_ip[16];
    uint16_t peer_port;

    volatile bool cancelled;
    char cancel_code[32];
    int phase; /* 0 pending/dialing, 1 binding, 2 active */
    uint32_t instance; /* monotonic slot generation; stale callbacks are ignored */
    tcp_relay_t *relay;
    int64_t created_ms;

    char target_host[254];
    uint16_t target_port;
    int connect_timeout_ms;
    char server_ip[16];
    uint16_t server_port;
    char tls_name[254];
    char wifi_prefix[20];
    char extra_cidrs[4][20];
    int extra_count;
    char sta_ip[16];
    uint16_t bound_rule_sessions_cap;
} session_t;

typedef struct {
    uint8_t type; /* 1 OPEN_ERROR, 2 CANCEL */
    char control_id[33];
    char session_id[33];
    char code[32];
} ctrl_ev_t;

typedef struct {
    bool enabled;
    char host[254];
    uint16_t port;
    char tls_name[254];
    char device_id[33];
    int max_sessions;
    char extra[4][20];
    int extra_count;
    char token[44];
    bool token_set;
    char bound_profile[33];
    char bound_prefix[20];
    char wifi_profile[33];
    char wifi_prefix[20];
    char sta_ip[16];
    bool bind_review_required;
    uint32_t server_fp;
} cfg_cache_t;

typedef struct {
    char control_id[33];
    int heartbeat_sec;
    int dead_sec;
    yb_limits_t limits;
    bool valid;
} effective_limits_t;

typedef struct {
    bool valid;
    char control_id[33];
    yb_stats_t stats;
    int64_t recv_ms;
} node_sample_t;

/* ------------------------------------------------------------------------- */
/* Globals                                                                   */
/* ------------------------------------------------------------------------- */

static SemaphoreHandle_t s_lock;
static TaskHandle_t s_task;
static int64_t s_last_rate_ms;
static TaskHandle_t s_hs_tasks[YB_BOARD_MAX_DATA_HANDSHAKES];
static QueueHandle_t s_conn_q;
static QueueHandle_t s_ctrl_evq;
static tunnel_wifi_info_fn s_wifi_provider;
static void *s_wifi_arg;
static bool s_client_ready;
static char s_init_error[32];
static volatile bool s_init_busy;
static portMUX_TYPE s_init_mux = portMUX_INITIALIZER_UNLOCKED;

static cfg_cache_t s_cfg EXT_RAM_BSS_ATTR;
static bool s_cfg_loaded;
static bool s_autobind_pending;
static bool s_bind_failed;
static rule_rt_t s_rules[YB_BOARD_MAX_RULES] EXT_RAM_BSS_ATTR;
static session_t s_sessions[LIVE_SESSIONS_MAX] EXT_RAM_BSS_ATTR;
static uint32_t s_session_seq;
static uint32_t s_closed_relay_min = UINT32_MAX;
static volatile bool s_attempt_active;

static volatile bool s_net_up;
static volatile uint32_t s_net_gen;
static volatile bool s_time_ready_flag;
static volatile bool s_config_dirty = true;
static volatile bool s_rules_dirty = true;
static volatile bool s_manual_reconnect;
static volatile bool s_suspended;
static volatile bool s_ping_now;
static volatile bool s_auto_retry = true;
static volatile bool s_stop_requested;

static tunnel_state_t s_state = TS_DISABLED;
static char s_last_code[32];
static int64_t s_last_connected_wall; /* wall epoch seconds */
static int64_t s_heartbeat_rtt_ms = -1;
static int64_t s_retry_at_ms;
static int s_backoff_idx;
static int s_busy_retries;
static int64_t s_busy_start_ms;
static bool s_have_last_code_tls_verify;
static uint32_t s_net_gen_at_disconnect = 0xFFFFFFFFu;

static uint32_t s_desired_rev;
static uint32_t s_acked_rev;
static effective_limits_t s_limits;
static node_sample_t s_node_sample;

static char s_control_id[33];
static char s_node_ip[16];
static bool s_connected;
static int64_t s_online_started_ms;
static int64_t s_conn_net_gen;

static volatile uint32_t s_req_seq;

/* stats rate sampler (sum of per-rule rates; robust across rule deletion) */
static double s_rate_up_bps, s_rate_down_bps;

/* DNS static worker slots */
#define DNS_SLOTS 2
#define DNS_MAX_ADDRS 4
typedef struct {
    bool busy;
    char host[260];
    char addrs[DNS_MAX_ADDRS][16];
    int count;
    int rc;
    SemaphoreHandle_t done;
} dns_slot_t;
static dns_slot_t s_dns_slots[DNS_SLOTS] EXT_RAM_BSS_ATTR;

/* ------------------------------------------------------------------------- */
/* Small helpers                                                             */
/* ------------------------------------------------------------------------- */

/* Control messages are CPU-only buffers. Preserve internal DRAM for
 * network tasks and DMA, using ordinary malloc policy on classic ESP32. */
static void *ctrl_calloc(size_t count, size_t size)
{
#if CONFIG_SPIRAM
    return heap_caps_calloc_prefer(count, size, 2, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT,
                                   MALLOC_CAP_DEFAULT);
#else
    return calloc(count, size);
#endif
}

static void lock(void) { xSemaphoreTakeRecursive(s_lock, portMAX_DELAY); }
static void unlock(void) { xSemaphoreGiveRecursive(s_lock); }
static int64_t now_ms(void) { return esp_timer_get_time() / 1000; }

static uint32_t fnv_init(void) { return 2166136261u; }
static uint32_t fnv_bytes(uint32_t h, const void *data, size_t len)
{
    const uint8_t *p = data;
    for (size_t i = 0; i < len; i++) {
        h ^= p[i];
        h *= 16777619u;
    }
    return h;
}
static uint32_t fnv_str(uint32_t h, const char *s)
{
    h = fnv_bytes(h, s, strlen(s));
    uint8_t zero = 0x1F;
    return fnv_bytes(h, &zero, 1);
}
static uint32_t fnv_u32(uint32_t h, uint32_t v) { return fnv_bytes(h, &v, sizeof(v)); }

static const char *state_name(tunnel_state_t st)
{
    switch (st) {
    case TS_DISABLED:       return "disabled";
    case TS_WAIT_REVIEW:    return "wait_review";
    case TS_WAIT_NETWORK:   return "wait_network";
    case TS_WAIT_TIME:      return "wait_time";
    case TS_DIALING:        return "dialing";
    case TS_AUTHENTICATING: return "authenticating";
    case TS_SYNCING:        return "syncing";
    case TS_ONLINE:         return "online";
    default:                return "disabled";
    }
}

static const char *sync_state_name(rule_sync_t s)
{
    switch (s) {
    case RS_DISABLED: return "disabled";
    case RS_PENDING:  return "pending";
    case RS_SYNCING:  return "syncing";
    case RS_ACTIVE:   return "active";
    case RS_REJECTED: return "rejected";
    case RS_OFFLINE:  return "offline";
    case RS_PAUSED:   return "paused";
    default:          return "disabled";
    }
}

static uint32_t next_req_id(void)
{
    uint32_t id = ++s_req_seq;
    if (id == 0) id = ++s_req_seq;
    return id;
}

static bool ip_to_u32(const char *s, uint32_t *out)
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

static bool cidr_parse(const char *cidr, uint32_t *net, int *prefix)
{
    if (!cidr || !yb_valid_cidr_v4(cidr)) return false;
    char ip[16];
    const char *slash = strchr(cidr, '/');
    if (!slash || (size_t)(slash - cidr) >= sizeof(ip)) return false;
    memcpy(ip, cidr, (size_t)(slash - cidr));
    ip[slash - cidr] = '\0';
    if (!ip_to_u32(ip, net)) return false;
    *prefix = atoi(slash + 1);
    return true;
}

static bool ip_in_cidr_u32(uint32_t ip, const char *cidr, bool exclude_net_bcast)
{
    uint32_t net = 0;
    int prefix = 0;
    if (!cidr_parse(cidr, &net, &prefix)) return false;
    uint32_t mask = prefix == 0 ? 0u : (0xFFFFFFFFu << (32 - prefix));
    if ((ip & mask) != net) return false;
    if (exclude_net_bcast && prefix <= 30) {
        uint32_t bcast = net | ~mask;
        if (ip == net || ip == bcast) return false;
    }
    return true;
}

static bool target_ip_allowed(const char *ip, const session_t *s)
{
    uint32_t addr = 0;
    if (!ip_to_u32(ip, &addr)) return false;
    /* Explicit self-management exposure: HTTPS back-to-origin to this
     * device's own management server on port 443 may use loopback or the
     * device's current STA address. Other ports remain blocked. */
    if (s->target_port == 443 || s->target_port == YB_MGMT_LOCAL_HTTP_PORT) {
        if (addr == 0x7F000001u) return true;
        if (s->sta_ip[0]) {
            uint32_t self = 0;
            if (ip_to_u32(s->sta_ip, &self) && addr == self) return true;
        }
    }
    /* banned ranges / special addresses */
    if ((addr >> 24) == 0 || (addr >> 24) == 127 ||
        (addr >> 16) == 0xA9FEu || (addr >> 24) >= 224) {
        return false;
    }
    if ((addr & 0xFFFFFF00u) == 0xC0A80400u ||   /* 192.168.4.0/24 AP */
        (addr & 0xFFFFFF00u) == 0xC0A83200u ||   /* 192.168.50.0/24 fallback AP */
        (addr & 0xFFFFFF00u) == 0xAC140400u) {   /* 172.20.4.0/24 fallback AP */
        return false;
    }
    if (s->sta_ip[0]) {
        uint32_t self = 0;
        if (ip_to_u32(s->sta_ip, &self) && addr == self) return false;
    }
    if (s->server_ip[0]) {
        uint32_t node = 0;
        if (ip_to_u32(s->server_ip, &node) && addr == node) return false;
    }
    /* Only private IPv4 targets are eligible. */
    if (!config_ipv4_private(ip)) return false;
    /* Same subnet as the current STA (using the actual prefix mask). */
    if (s->wifi_prefix[0] && ip_in_cidr_u32(addr, s->wifi_prefix, true)) {
        return true;
    }
    /* Cross-subnet private targets require explicit extraTargetCidrs. */
    for (int i = 0; i < s->extra_count; i++) {
        if (ip_in_cidr_u32(addr, s->extra_cidrs[i], true)) {
            return true;
        }
    }
    return false;
}

/* ------------------------------------------------------------------------- */
/* DNS resolution (bounded background slots, late results dropped)          */
/* ------------------------------------------------------------------------- */

static void dns_worker_task(void *arg)
{
    dns_slot_t *slot = (dns_slot_t *)arg;
    struct addrinfo hints;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    struct addrinfo *res = NULL;
    int rc = getaddrinfo(slot->host, NULL, &hints, &res);
    if (rc == 0 && res) {
        int n = 0;
        for (struct addrinfo *ai = res; ai && n < DNS_MAX_ADDRS; ai = ai->ai_next) {
            if (ai->ai_family != AF_INET) continue;
            struct sockaddr_in *sin = (struct sockaddr_in *)ai->ai_addr;
            char ip[16];
            uint32_t v = ntohl(sin->sin_addr.s_addr);
            snprintf(ip, sizeof(ip), "%u.%u.%u.%u", (unsigned)((v >> 24) & 0xFF),
                     (unsigned)((v >> 16) & 0xFF), (unsigned)((v >> 8) & 0xFF),
                     (unsigned)(v & 0xFF));
            bool dup = false;
            for (int k = 0; k < n; k++) {
                if (strcmp(slot->addrs[k], ip) == 0) dup = true;
            }
            if (!dup) strlcpy(slot->addrs[n++], ip, sizeof(slot->addrs[0]));
        }
        slot->count = n;
        slot->rc = n > 0 ? 0 : -2;
        freeaddrinfo(res);
    } else {
        slot->count = 0;
        slot->rc = -1;
    }
    xSemaphoreGive(slot->done);
    lock();
    slot->busy = false;
    unlock();
    vTaskDelete(NULL);
}

/* Resolve host to up to 4 IPv4 addresses. Returns true if at least one. */
static bool resolve_ipv4(const char *host, int timeout_ms, char addrs[][16], int max_addrs, int *count_out)
{
    if (count_out) *count_out = 0;
    if (!host || !host[0]) return false;
    if (yb_valid_ipv4(host)) {
        if (max_addrs > 0) strlcpy(addrs[0], host, 16);
        if (count_out) *count_out = 1;
        return true;
    }
    int slot_idx = -1;
    lock();
    for (int i = 0; i < DNS_SLOTS; i++) {
        if (!s_dns_slots[i].busy) {
            s_dns_slots[i].busy = true;
            slot_idx = i;
            break;
        }
    }
    unlock();
    if (slot_idx < 0) return false;
    dns_slot_t *slot = &s_dns_slots[slot_idx];
    xSemaphoreTake(slot->done, 0);
    strlcpy(slot->host, host, sizeof(slot->host));
    slot->count = 0;
    slot->rc = -1;
    if (xTaskCreate(dns_worker_task, "dns", 3072, slot, 3, NULL) != pdPASS) {
        lock();
        slot->busy = false;
        unlock();
        return false;
    }
    if (xSemaphoreTake(slot->done, pdMS_TO_TICKS(timeout_ms)) != pdTRUE) {
        return false; /* worker will finish and clear busy; late result ignored */
    }
    int n = 0;
    int maxn = max_addrs < slot->count ? max_addrs : slot->count;
    for (int i = 0; i < maxn; i++) {
        strlcpy(addrs[i], slot->addrs[i], 16);
        n++;
    }
    if (count_out) *count_out = n;
    return n > 0;
}

/* ------------------------------------------------------------------------- */
/* TLS helpers                                                               */
/* ------------------------------------------------------------------------- */

#ifdef CONFIG_ESP_TLS_CLIENT_SESSION_TICKETS
/* One cached TLS session ticket for the configured tunnel node. The refcount
 * keeps an older session alive while a handshake still uses it after another
 * task (control reconnect or parallel data connection) stores a newer one. */
typedef struct {
    esp_tls_client_session_t *session;
    char ip[16];
    uint16_t port;
    char name[254];
    int refs;
    bool cached;
} tls_sess_node_t;

static tls_sess_node_t *s_tls_sess_cache;

static tls_sess_node_t *tls_session_acquire(const char *ip, uint16_t port, const char *name)
{
    if (!s_lock || !ip || !name) return NULL;
    tls_sess_node_t *node = NULL;
    lock();
    tls_sess_node_t *cur = s_tls_sess_cache;
    if (cur && cur->cached && cur->session && cur->port == port &&
        strcmp(cur->ip, ip) == 0 && strcmp(cur->name, name) == 0) {
        cur->refs++;
        node = cur;
    }
    unlock();
    return node;
}

static void tls_session_release(tls_sess_node_t *node)
{
    if (!node) return;
    esp_tls_client_session_t *drop = NULL;
    bool free_node = false;
    lock();
    if (node->refs > 0) node->refs--;
    if (!node->cached && node->refs == 0) {
        free_node = true;
        drop = node->session;
        node->session = NULL;
    }
    unlock();
    if (free_node) {
        if (drop) esp_tls_free_client_session(drop);
        free(node);
    }
}

static void tls_session_store(const char *ip, uint16_t port, const char *name,
                              esp_tls_client_session_t *session)
{
    if (!session || !ip || !name) {
        if (session) esp_tls_free_client_session(session);
        return;
    }
    tls_sess_node_t *node = ctrl_calloc(1, sizeof(*node));
    if (!node) {
        esp_tls_free_client_session(session);
        return;
    }
    strlcpy(node->ip, ip, sizeof(node->ip));
    node->port = port;
    strlcpy(node->name, name, sizeof(node->name));
    node->session = session;
    node->refs = 1; /* cache owner */
    node->cached = true;

    tls_sess_node_t *old = NULL;
    esp_tls_client_session_t *drop = NULL;
    bool free_old = false;
    lock();
    old = s_tls_sess_cache;
    s_tls_sess_cache = node;
    if (old) {
        old->cached = false;
        if (old->refs > 0) old->refs--;
        if (old->refs == 0) {
            free_old = true;
            drop = old->session;
            old->session = NULL;
        }
    }
    unlock();
    if (free_old) {
        if (drop) esp_tls_free_client_session(drop);
        free(old);
    }
}
#endif

/* esp_tls_get_and_clear_error_type() reports the mbedTLS error as -ret (a
 * positive magnitude), while some callers may pass the negative code. */
static bool mbedtls_error_is_verify(int err)
{
    int mag = err < 0 ? -err : err;
    /* X509 module errors (certificate verify/parse/signature) and
     * MBEDTLS_ERR_SSL_BAD_CERTIFICATE.  Fatal alerts from the server are
     * handshake rejections, not local certificate verification failures. */
    return (mag >= 0x2700 && mag < 0x3000) || mag == 0x7A00;
}

/* Drive esp_tls_conn_new_async() with a monotonic deadline. Unlike
 * esp_tls_conn_new_sync(), this sleeps on the socket between handshake steps
 * and only applies cfg->client_session on the first call: ESP-IDF's
 * esp_mbedtls_handshake() re-applies the cached session on every call, which
 * fails after the first call already marked the handshake for resumption. */
static int tls_conn_new_deadline(const char *ip, uint16_t port, esp_tls_cfg_t *cfg,
                                 esp_tls_t *tls, int timeout_ms)
{
    int64_t deadline = now_ms() + (timeout_ms > 0 ? timeout_ms : 1);
    bool first = true;
    for (;;) {
        int64_t now = now_ms();
        if (now >= deadline) return -1;
        int remain = (int)(deadline - now);
        cfg->timeout_ms = remain;
        int ret = esp_tls_conn_new_async(ip, (int)strlen(ip), port, cfg, tls);
        if (ret == 1) return 1;
        if (ret < 0) return -1;
#ifdef CONFIG_ESP_TLS_CLIENT_SESSION_TICKETS
        if (first && cfg->client_session != NULL) {
            /* mbedtls_ssl_set_session() already ran; never re-apply it. */
            cfg->client_session = NULL;
        }
#endif
        first = false;
        int fd = -1;
        if (esp_tls_get_conn_sockfd(tls, &fd) == ESP_OK && fd >= 0) {
            now = now_ms();
            if (now >= deadline) return -1;
            int64_t wait = deadline - now;
            if (wait > 50) wait = 50;
            fd_set rf;
            FD_ZERO(&rf);
            FD_SET(fd, &rf);
            struct timeval tv = {
                .tv_sec = (int)(wait / 1000),
                .tv_usec = (int)((wait % 1000) * 1000),
            };
            select(fd + 1, &rf, NULL, NULL, &tv);
        } else {
            vTaskDelay(pdMS_TO_TICKS(10));
        }
    }
}

/* Connect TLS to a numeric IPv4 address, verifying certificate for tls_name
 * (SNI and hostname check both use common_name). timeout_ms also bounds TCP.
 * use_session_cache enables TLS session ticket resumption for the fixed
 * tunnel node; probes leave the cache untouched.
 * Returns tls handle on success; on failure fills code (TLS_VERIFY_FAILED or
 * IO_ERROR / DATA_TLS_TIMEOUT depending on caller context). */
static esp_tls_t *tls_connect_numeric(const char *ip, uint16_t port, const char *tls_name,
                                      int timeout_ms, bool is_data, bool use_session_cache,
                                      char code[32])
{
    esp_tls_t *tls = esp_tls_init();
    if (!tls) {
        strlcpy(code, YB_CODE_LOW_RESOURCE, 32);
        return NULL;
    }
    esp_tls_cfg_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.common_name = tls_name;
    cfg.crt_bundle_attach = esp_crt_bundle_attach;
    cfg.non_block = true;
    cfg.timeout_ms = timeout_ms;
    cfg.addr_family = ESP_TLS_AF_INET;
#ifdef CONFIG_ESP_TLS_CLIENT_SESSION_TICKETS
    tls_sess_node_t *sess_node = use_session_cache
                                      ? tls_session_acquire(ip, port, tls_name ? tls_name : "")
                                      : NULL;
    if (sess_node) cfg.client_session = sess_node->session;
#else
    (void)use_session_cache;
#endif
    int64_t t0 = now_ms();
    int ret = tls_conn_new_deadline(ip, port, &cfg, tls, timeout_ms);
    int64_t elapsed = now_ms() - t0;
    if (ret == 1) {
#ifdef CONFIG_ESP_TLS_CLIENT_SESSION_TICKETS
        if (use_session_cache) {
            esp_tls_client_session_t *saved = esp_tls_get_client_session(tls);
            if (saved) tls_session_store(ip, port, tls_name ? tls_name : "", saved);
        }
        if (sess_node) tls_session_release(sess_node);
#endif
        return tls;
    }
    int cert_flags = 0, mb_err = 0;
    esp_tls_error_handle_t eh = NULL;
    if (esp_tls_get_error_handle(tls, &eh) == ESP_OK && eh) {
        esp_tls_get_and_clear_error_type(eh, ESP_TLS_ERR_TYPE_MBEDTLS_CERT_FLAGS, &cert_flags);
        esp_tls_get_and_clear_error_type(eh, ESP_TLS_ERR_TYPE_MBEDTLS, &mb_err);
    }
    bool verify_fail = (cert_flags != 0) || mbedtls_error_is_verify(mb_err);
    if (verify_fail) {
        strlcpy(code, YB_CODE_TLS_VERIFY_FAILED, 32);
    } else if (is_data) {
        strlcpy(code, YB_CODE_DATA_TLS_TIMEOUT, 32);
    } else {
        strlcpy(code, YB_CODE_IO_ERROR, 32);
    }
    (void)elapsed;
#ifdef CONFIG_ESP_TLS_CLIENT_SESSION_TICKETS
    if (sess_node) tls_session_release(sess_node);
#endif
    esp_tls_conn_destroy(tls);
    return NULL;
}

static int tls_fd(esp_tls_t *tls)
{
    int fd = -1;
    if (esp_tls_get_conn_sockfd(tls, &fd) != ESP_OK) return -1;
    return fd;
}

/* Blocking-with-deadline exact IO for short handshake frames. Return true on success. */
static bool tls_write_all_deadline(esp_tls_t *tls, const uint8_t *buf, size_t len, int64_t deadline_ms)
{
    size_t off = 0;
    int fd = tls_fd(tls);
    while (off < len) {
        ssize_t n = esp_tls_conn_write(tls, buf + off, len - off);
        if (n > 0) {
            off += (size_t)n;
            continue;
        }
        int64_t now = now_ms();
        if (now >= deadline_ms) return false;
        int wait_ms = (int)(deadline_ms - now);
        if (wait_ms > 100) wait_ms = 100;
        fd_set rf, wf;
        FD_ZERO(&rf);
        FD_ZERO(&wf);
        if (n == ESP_TLS_ERR_SSL_WANT_READ) FD_SET(fd, &rf);
        else if (n == ESP_TLS_ERR_SSL_WANT_WRITE) FD_SET(fd, &wf);
        else return false;
        struct timeval tv = { .tv_sec = wait_ms / 1000, .tv_usec = (wait_ms % 1000) * 1000 };
        int rc = select(fd + 1, &rf, &wf, NULL, &tv);
        if (rc < 0 && errno != EINTR) return false;
    }
    return true;
}

static int tls_read_exact_deadline(esp_tls_t *tls, uint8_t *buf, size_t len,
                                   int64_t deadline_ms, const volatile bool *cancel)
{
    size_t off = 0;
    int fd = tls_fd(tls);
    while (off < len) {
        if (cancel && *cancel) return -2;
        ssize_t n = esp_tls_conn_read(tls, buf + off, len - off);
        if (n > 0) {
            off += (size_t)n;
            continue;
        }
        int64_t now = now_ms();
        if (now >= deadline_ms) return -1;
        int wait_ms = (int)(deadline_ms - now);
        if (wait_ms > 50) wait_ms = 50;
        fd_set rf, wf;
        FD_ZERO(&rf);
        FD_ZERO(&wf);
        if (n == ESP_TLS_ERR_SSL_WANT_READ) FD_SET(fd, &rf);
        else if (n == ESP_TLS_ERR_SSL_WANT_WRITE) FD_SET(fd, &wf);
        else if (n == 0) return -3; /* EOF */
        else return -1;
        struct timeval tv = { .tv_sec = wait_ms / 1000, .tv_usec = (wait_ms % 1000) * 1000 };
        int rc = select(fd + 1, &rf, &wf, NULL, &tv);
        if (rc < 0 && errno != EINTR) return -1;
    }
    return 0;
}

/* ------------------------------------------------------------------------- */
/* Configuration reload and rule runtime                                     */
/* ------------------------------------------------------------------------- */

static uint32_t rule_fingerprint(const cJSON *rule, session_t *unused)
{
    (void)unused;
    uint32_t h = fnv_init();
    const cJSON *v = cJSON_GetObjectItemCaseSensitive(rule, "serviceType");
    h = fnv_str(h, (v && cJSON_IsString(v)) ? v->valuestring : "tcp");
    v = cJSON_GetObjectItemCaseSensitive(rule, "subdomain");
    h = fnv_str(h, (v && cJSON_IsString(v)) ? v->valuestring : "");
    v = cJSON_GetObjectItemCaseSensitive(rule, "maxSessions");
    h = fnv_u32(h, v ? (uint32_t)v->valuedouble : 0);
    v = cJSON_GetObjectItemCaseSensitive(rule, "idleTimeoutSec");
    h = fnv_u32(h, v ? (uint32_t)v->valuedouble : 0);
    v = cJSON_GetObjectItemCaseSensitive(rule, "bandwidthKbps");
    h = fnv_u32(h, v ? (uint32_t)v->valuedouble : 0);
    const char *th = "";
    v = cJSON_GetObjectItemCaseSensitive(rule, "targetHost");
    if (v && cJSON_IsString(v)) th = v->valuestring;
    h = fnv_str(h, th);
    v = cJSON_GetObjectItemCaseSensitive(rule, "targetPort");
    h = fnv_u32(h, v ? (uint32_t)v->valuedouble : 0);
    v = cJSON_GetObjectItemCaseSensitive(rule, "tlsName");
    h = fnv_str(h, (v && cJSON_IsString(v)) ? v->valuestring : "");
    return h;
}

static uint32_t compute_server_fp(const cfg_cache_t *c)
{
    uint32_t h = fnv_init();
    h = fnv_u32(h, c->enabled ? 1 : 0);
    h = fnv_str(h, c->host);
    h = fnv_u32(h, c->port);
    h = fnv_str(h, c->tls_name);
    h = fnv_str(h, c->device_id);
    h = fnv_u32(h, (uint32_t)c->max_sessions);
    for (int i = 0; i < c->extra_count; i++) h = fnv_str(h, c->extra[i]);
    h = fnv_u32(h, c->token_set ? 1 : 0);
    h = fnv_str(h, c->token);
    return h;
}

static void cancel_sessions_for_rule_locked(const char *rule_id, const char *code, bool notify_server)
{
    for (int i = 0; i < LIVE_SESSIONS_MAX; i++) {
        session_t *s = &s_sessions[i];
        if (!s->used || strcmp(s->rule_id, rule_id) != 0) continue;
        if (!s->cancelled) {
            s->cancelled = true;
            strlcpy(s->cancel_code, code, sizeof(s->cancel_code));
        }
        if (s->relay) {
            tcp_relay_cancel(s->relay, code);
        }
        if (notify_server && s->control_id[0]) {
            ctrl_ev_t ev = {0};
            ev.type = 2; /* CANCEL */
            strlcpy(ev.control_id, s->control_id, sizeof(ev.control_id));
            strlcpy(ev.session_id, s->session_id, sizeof(ev.session_id));
            strlcpy(ev.code, code, sizeof(ev.code));
            if (s_ctrl_evq) xQueueSend(s_ctrl_evq, &ev, 0);
        }
    }
}

static void cancel_all_sessions_locked(const char *code)
{
    for (int i = 0; i < LIVE_SESSIONS_MAX; i++) {
        session_t *s = &s_sessions[i];
        if (!s->used) continue;
        if (!s->cancelled) {
            s->cancelled = true;
            strlcpy(s->cancel_code, code, sizeof(s->cancel_code));
        }
        if (s->relay) tcp_relay_cancel(s->relay, code);
    }
}

static rule_rt_t *find_rule_locked(const char *id)
{
    for (int i = 0; i < YB_BOARD_MAX_RULES; i++) {
        if (s_rules[i].used && strcmp(s_rules[i].id, id) == 0) return &s_rules[i];
    }
    return NULL;
}

/* Cumulative closed sessions plus live relay payload counters.  Caller holds
 * s_lock; the relay callback acquires the same lock to atomically move its
 * final counters into the rule before clearing the session entry. */
static void rule_total_bytes_locked(const rule_rt_t *rt, uint64_t *up, uint64_t *down)
{
    uint64_t cu = rt->bytes_up, cd = rt->bytes_down;
    for (int k = 0; k < LIVE_SESSIONS_MAX; k++) {
        session_t *s = &s_sessions[k];
        if (!s->used || s->phase != 2 || !s->relay) continue;
        if (strcmp(s->rule_id, rt->id) != 0) continue;
        uint64_t su = 0, sd = 0;
        tcp_relay_snapshot(s->relay, &su, &sd);
        cu += su;
        cd += sd;
    }
    if (up) *up = cu;
    if (down) *down = cd;
}

static bool compute_review_required(const cfg_cache_t *c)
{
    if (!c->enabled) return false;
    if (c->bind_review_required) return true;
    /* Existing/restored config without a binding must be reviewed by an
     * administrator; only a first-enable transition may auto-bind. */
    if (c->bound_profile[0] == '\0' || c->bound_prefix[0] == '\0') return true;
    if (c->wifi_profile[0] == '\0' || c->wifi_prefix[0] == '\0') return true;
    return strcmp(c->bound_profile, c->wifi_profile) != 0 ||
           strcmp(c->bound_prefix, c->wifi_prefix) != 0;
}

/* Caller holds s_lock.  A pending first-enable auto-bind keeps the mapping in
 * its pre-review waiting state until the bind is committed or fails. */
static bool effective_review_required_locked(const cfg_cache_t *c)
{
    if (!c->enabled) return false;
    if (s_autobind_pending && !s_bind_failed && !c->bind_review_required &&
        (c->bound_profile[0] == '\0' || c->bound_prefix[0] == '\0')) {
        return false;
    }
    return compute_review_required(c);
}

/* Reload snapshot + creds + wifi info into runtime. Returns true if server
 * identity/policy changed and an active connection must be dropped. */
static bool reload_config(bool *rules_changed, bool *enabled_now, bool *review_now)
{
    if (rules_changed) *rules_changed = false;
    if (enabled_now) *enabled_now = false;
    if (review_now) *review_now = false;

    cJSON *snap = NULL;
    char token[44] = {0};
    bool token_set = false;
    if (config_store_get_tunnel_state(&snap, token, &token_set) != ESP_OK || !snap) {
        if (snap) cJSON_Delete(snap);
        return false;
    }
    char wifi_profile[33] = {0}, wifi_prefix[20] = {0}, sta_ip[16] = {0};
    bool wifi_online = false;
    if (s_wifi_provider) {
        wifi_online = s_wifi_provider(wifi_profile, sizeof(wifi_profile), wifi_prefix,
                                      sizeof(wifi_prefix), sta_ip, sizeof(sta_ip), s_wifi_arg);
    }

    cfg_cache_t next;
    memset(&next, 0, sizeof(next));
    const cJSON *tun = cJSON_GetObjectItemCaseSensitive(snap, "tunnel");
    /* Server endpoint is fixed and shared by control, probe, reconnect and data
     * connections; snapshot host/port/TLS fields are legacy and ignored. */
    strlcpy(next.host, YB_TUNNEL_SERVER_HOST, sizeof(next.host));
    next.port = YB_TUNNEL_SERVER_PORT;
    strlcpy(next.tls_name, YB_TUNNEL_SERVER_TLS_NAME, sizeof(next.tls_name));
    char identity_id[17] = {0};
    if (config_store_tunnel_id(identity_id) == ESP_OK) {
        strlcpy(next.device_id, identity_id, sizeof(next.device_id));
    }
    if (tun && cJSON_IsObject(tun)) {
        const cJSON *v;
        v = cJSON_GetObjectItemCaseSensitive(tun, "enabled");
        next.enabled = cJSON_IsTrue(v);
        v = cJSON_GetObjectItemCaseSensitive(tun, "maxSessions");
        next.max_sessions = (v && cJSON_IsNumber(v)) ? (int)v->valuedouble : YB_BOARD_MAX_SESSIONS;
        v = cJSON_GetObjectItemCaseSensitive(tun, "extraTargetCidrs");
        if (v && cJSON_IsArray(v)) {
            for (const cJSON *it = v->child; it && next.extra_count < 4; it = it->next) {
                if (cJSON_IsString(it)) strlcpy(next.extra[next.extra_count++], it->valuestring, 20);
            }
        }
        v = cJSON_GetObjectItemCaseSensitive(tun, "boundProfileId");
        if (v && cJSON_IsString(v)) strlcpy(next.bound_profile, v->valuestring, sizeof(next.bound_profile));
        v = cJSON_GetObjectItemCaseSensitive(tun, "boundPrefix");
        if (v && cJSON_IsString(v)) strlcpy(next.bound_prefix, v->valuestring, sizeof(next.bound_prefix));
        v = cJSON_GetObjectItemCaseSensitive(tun, "bindReviewRequired");
        next.bind_review_required = cJSON_IsTrue(v);
    }
    strlcpy(next.token, token, sizeof(next.token));
    next.token_set = token_set;
    strlcpy(next.wifi_profile, wifi_profile, sizeof(next.wifi_profile));
    strlcpy(next.wifi_prefix, wifi_prefix, sizeof(next.wifi_prefix));
    strlcpy(next.sta_ip, sta_ip, sizeof(next.sta_ip));
    next.server_fp = compute_server_fp(&next);

    lock();
    /* If a network-up notification was missed while the tunnel task was down
     * (e.g. init retry after low memory), resync from the Wi-Fi provider. */
    if (wifi_online && !s_net_up) {
        s_net_up = true;
        s_net_gen++;
        s_retry_at_ms = 0;
    }
    bool server_changed = (next.server_fp != s_cfg.server_fp);
    bool was_loaded = s_cfg_loaded;
    bool was_enabled = s_cfg.enabled;
    bool next_unbound = (next.bound_profile[0] == '\0' || next.bound_prefix[0] == '\0');
    if (!was_loaded && next.enabled && next_unbound && !next.bind_review_required) {
        /* Boot-time existing config without a binding: never auto-bind later,
         * even if an administrator toggles the global switch off and on. */
        s_bind_failed = true;
    }
    bool first_enable = was_loaded && !was_enabled && next.enabled && next_unbound &&
                        !next.bind_review_required && !s_bind_failed;
    s_cfg = next;
    s_cfg_loaded = true;
    if (!next_unbound) s_bind_failed = false;
    if (!next.enabled || !next_unbound || next.bind_review_required) {
        s_autobind_pending = false;
    }
    if (first_enable) s_autobind_pending = true;
    bool enabled_now_v = s_cfg.enabled;
    bool review_now_v = effective_review_required_locked(&s_cfg);
    bool any_changed = false;

    const cJSON *rules = cJSON_GetObjectItemCaseSensitive(snap, "rules");
    bool seen[YB_BOARD_MAX_RULES] = {0};
    int enabled_count = 0;
    for (const cJSON *r = rules ? rules->child : NULL; r; r = r->next) {
        const cJSON *jid = cJSON_GetObjectItemCaseSensitive(r, "id");
        if (!jid || !cJSON_IsString(jid)) continue;
        const char *id = jid->valuestring;
        rule_rt_t *rt = find_rule_locked(id);
        bool is_new = (rt == NULL);
        if (!rt) {
            for (int i = 0; i < YB_BOARD_MAX_RULES; i++) {
                if (!s_rules[i].used && !seen[i]) {
                    rt = &s_rules[i];
                    memset(rt, 0, sizeof(*rt));
                    rt->used = true;
                    seen[i] = true;
                    break;
                }
            }
            if (!rt) continue;
        } else {
            seen[(int)(rt - s_rules)] = true;
        }
        strlcpy(rt->id, id, sizeof(rt->id));
        uint32_t fp = rule_fingerprint(r, NULL);
        bool was_enabled = rt->enabled;
        const cJSON *v;
        bool en = false;
        v = cJSON_GetObjectItemCaseSensitive(r, "enabled");
        en = cJSON_IsTrue(v);
        bool fp_changed = is_new ? true : (fp != rt->fp_hash);
        rt->fp_hash = fp;
        rt->enabled = en;
        if (en) enabled_count++;

        v = cJSON_GetObjectItemCaseSensitive(r, "name");
        if (v && cJSON_IsString(v)) strlcpy(rt->name, v->valuestring, sizeof(rt->name));
        v = cJSON_GetObjectItemCaseSensitive(r, "serviceType");
        strlcpy(rt->service_type, (v && cJSON_IsString(v)) ? v->valuestring : "tcp",
                sizeof(rt->service_type));
        v = cJSON_GetObjectItemCaseSensitive(r, "subdomain");
        strlcpy(rt->subdomain, (v && cJSON_IsString(v)) ? v->valuestring : "",
                sizeof(rt->subdomain));
        v = cJSON_GetObjectItemCaseSensitive(r, "tlsName");
        strlcpy(rt->tls_name, (v && cJSON_IsString(v)) ? v->valuestring : "",
                sizeof(rt->tls_name));
        v = cJSON_GetObjectItemCaseSensitive(r, "targetHost");
        if (v && cJSON_IsString(v)) strlcpy(rt->target_host, v->valuestring, sizeof(rt->target_host));
        v = cJSON_GetObjectItemCaseSensitive(r, "targetPort");
        rt->target_port = (v && cJSON_IsNumber(v)) ? (uint16_t)v->valuedouble : 0;
        v = cJSON_GetObjectItemCaseSensitive(r, "maxSessions");
        rt->max_sessions = (v && cJSON_IsNumber(v)) ? (int)v->valuedouble : 1;
        v = cJSON_GetObjectItemCaseSensitive(r, "connectTimeoutMs");
        rt->connect_timeout_ms = (v && cJSON_IsNumber(v)) ? (int)v->valuedouble : 5000;
        v = cJSON_GetObjectItemCaseSensitive(r, "idleTimeoutSec");
        rt->idle_timeout_sec = (v && cJSON_IsNumber(v)) ? (int)v->valuedouble : 60;
        v = cJSON_GetObjectItemCaseSensitive(r, "bandwidthKbps");
        rt->bandwidth_kbps = (v && cJSON_IsNumber(v)) ? (int)v->valuedouble : 0;

        bool forwarding_changed = is_new ? false : (fp_changed ||
            (was_enabled != en && (was_enabled || en)));
        if (is_new) {
            rt->sync_state = en ? RS_PENDING : RS_DISABLED;
            rt->needs_new_gen = en;
            rt->target_state = 0;
            if (en) any_changed = true;
        } else if (forwarding_changed) {
            cancel_sessions_for_rule_locked(id, was_enabled && en ? YB_CODE_STALE_RULE : "CANCELED", s_connected);
            rt->gen_assigned = false;
            rt->needs_new_gen = en;
            rt->gen = 0;
            rt->has_published_host = false;
            rt->published_host[0] = '\0';
            rt->last_code[0] = '\0';
            rt->sync_state = en ? RS_PENDING : RS_DISABLED;
            rt->target_state = 0;
            rt->target_checked_wall = 0;
            any_changed = true;
        } else if (fp_changed && was_enabled == en) {
            /* only display fields changed */
        }
        if (fp_changed && !is_new && !(was_enabled != en)) {
            /* target may have changed: clear probe result if hash changed */
            rt->target_state = 0;
            rt->target_checked_wall = 0;
            if (en) {
                cancel_sessions_for_rule_locked(id, YB_CODE_STALE_RULE, s_connected);
                rt->gen_assigned = false;
                rt->needs_new_gen = true;
                rt->gen = 0;
                rt->has_published_host = false;
                rt->published_host[0] = '\0';
                rt->last_code[0] = '\0';
                rt->sync_state = RS_PENDING;
                any_changed = true;
            }
        }
    }
    for (int i = 0; i < YB_BOARD_MAX_RULES; i++) {
        if (s_rules[i].used && !seen[i]) {
            cancel_sessions_for_rule_locked(s_rules[i].id, "CANCELED", s_connected);
            memset(&s_rules[i], 0, sizeof(s_rules[i]));
            any_changed = true;
        }
    }
    if (enabled_count > YB_BOARD_MAX_ENABLED_RULES) {
        ESP_LOGW(TAG, "enabled rules %d exceed board limit %d", enabled_count, YB_BOARD_MAX_ENABLED_RULES);
    }
    unlock();

    if (enabled_now) *enabled_now = enabled_now_v;
    if (review_now) *review_now = review_now_v;
    if (rules_changed) *rules_changed = any_changed;
    if (any_changed) s_rules_dirty = true;
    cJSON_Delete(snap);
    return server_changed;
}

/* Auto-bind first enable to current wifi profile + prefix. */
enum {
    AUTOBIND_NONE = 0,
    AUTOBIND_OK = 1,
    AUTOBIND_FAILED = -1,
};

static int try_autobind(void)
{
    char wifi_profile[33] = {0}, wifi_prefix[20] = {0}, sta_ip[16] = {0};
    if (s_wifi_provider) {
        s_wifi_provider(wifi_profile, sizeof(wifi_profile), wifi_prefix, sizeof(wifi_prefix),
                        sta_ip, sizeof(sta_ip), s_wifi_arg);
    }
    if (!wifi_profile[0] || !wifi_prefix[0]) return AUTOBIND_FAILED;
    cJSON *snap = config_store_get_snapshot();
    if (!snap) return AUTOBIND_FAILED;
    const cJSON *rev = cJSON_GetObjectItemCaseSensitive(snap, "revision");
    uint32_t expected = (rev && cJSON_IsNumber(rev)) ? (uint32_t)rev->valuedouble : 0;
    const cJSON *tun = cJSON_GetObjectItemCaseSensitive(snap, "tunnel");
    const cJSON *en = cJSON_GetObjectItemCaseSensitive(tun, "enabled");
    const cJSON *bp = cJSON_GetObjectItemCaseSensitive(tun, "boundProfileId");
    const cJSON *bpre = cJSON_GetObjectItemCaseSensitive(tun, "boundPrefix");
    const cJSON *br = cJSON_GetObjectItemCaseSensitive(tun, "bindReviewRequired");
    if (!cJSON_IsTrue(en) || cJSON_IsTrue(br)) {
        cJSON_Delete(snap);
        return AUTOBIND_NONE;
    }
    if ((bp && cJSON_IsString(bp) && bp->valuestring[0]) ||
        (bpre && cJSON_IsString(bpre) && bpre->valuestring[0])) {
        cJSON_Delete(snap);
        return AUTOBIND_NONE;
    }
    cJSON_ReplaceItemInObjectCaseSensitive((cJSON *)tun, "boundProfileId",
                                           cJSON_CreateString(wifi_profile));
    cJSON_ReplaceItemInObjectCaseSensitive((cJSON *)tun, "boundPrefix",
                                           cJSON_CreateString(wifi_prefix));
    cJSON_ReplaceItemInObjectCaseSensitive((cJSON *)tun, "bindReviewRequired",
                                           cJSON_CreateBool(false));
    uint32_t new_rev = 0;
    char err_code[32] = {0}, err_field[32] = {0}, err_msg[96] = {0};
    esp_err_t err = config_store_commit(snap, expected, "tunnel_bind", &new_rev,
                                         err_code, sizeof(err_code), err_field, sizeof(err_field),
                                         err_msg, sizeof(err_msg));
    cJSON_Delete(snap);
    if (err == ESP_OK) {
        ESP_LOGI(TAG, "bound tunnel config to profile=%s prefix=%s (rev %u)",
                 wifi_profile, wifi_prefix, (unsigned)new_rev);
        return AUTOBIND_OK;
    }
    ESP_LOGW(TAG, "auto-bind failed: %s", esp_err_to_name(err));
    return AUTOBIND_FAILED;
}

/* ------------------------------------------------------------------------- */
/* Session workers and relay callback                                        */
/* ------------------------------------------------------------------------- */

static bool session_is_cancelled(const char *session_id, uint32_t instance, char code_out[32])
{
    bool cancelled = false;
    lock();
    for (int i = 0; i < LIVE_SESSIONS_MAX; i++) {
        if (s_sessions[i].used && s_sessions[i].instance == instance &&
            strcmp(s_sessions[i].session_id, session_id) == 0) {
            cancelled = s_sessions[i].cancelled;
            if (code_out) strlcpy(code_out, s_sessions[i].cancel_code, 32);
            break;
        }
    }
    unlock();
    return cancelled;
}

static void enqueue_ctrl_event(uint8_t type, const char *control_id, const char *session_id,
                               const char *code)
{
    if (!s_ctrl_evq) return;
    ctrl_ev_t ev = {0};
    ev.type = type;
    strlcpy(ev.control_id, control_id ? control_id : "", sizeof(ev.control_id));
    strlcpy(ev.session_id, session_id ? session_id : "", sizeof(ev.session_id));
    strlcpy(ev.code, code ? code : YB_CODE_IO_ERROR, sizeof(ev.code));
    if (xQueueSend(s_ctrl_evq, &ev, 0) != pdTRUE) {
        ESP_LOGW(TAG, "control event queue full; dropping type=%u", type);
    }
}

static void session_fail(const char *session_id, uint32_t instance, const char *code,
                         bool send_open_error)
{
    char control_id[33] = {0};
    char sid[33] = {0};
    bool was_used = false;
    bool cancelled = false;
    lock();
    for (int i = 0; i < LIVE_SESSIONS_MAX; i++) {
        session_t *s = &s_sessions[i];
        if (!s->used || s->instance != instance || strcmp(s->session_id, session_id) != 0) {
            continue;
        }
        was_used = true;
        cancelled = s->cancelled;
        strlcpy(control_id, s->control_id, sizeof(control_id));
        strlcpy(sid, s->session_id, sizeof(sid));
        rule_rt_t *rt = find_rule_locked(s->rule_id);
        if (!cancelled) {
            if (rt) {
                rt->failures++;
                strlcpy(rt->last_error, code, sizeof(rt->last_error));
                rt->last_error_time = system_time_now();
            }
        }
        /* Remove from the session table before any late controller callback
         * or queued control event can reference this generation. */
        memset(s, 0, sizeof(*s));
        break;
    }
    unlock();
    if (was_used && !cancelled && send_open_error && control_id[0] && sid[0]) {
        enqueue_ctrl_event(1, control_id, sid, code);
    }
}

static void relay_closed_cb(const char *session_id, const char *code,
                            uint64_t bytes_up, uint64_t bytes_down, void *arg)
{
    uint32_t instance = (uint32_t)(uintptr_t)arg;
    /* Called on the relay task before it deletes itself. */
    uint32_t remaining = uxTaskGetStackHighWaterMark(NULL);
    lock();
    if (remaining < s_closed_relay_min) s_closed_relay_min = remaining;
    for (int i = 0; i < LIVE_SESSIONS_MAX; i++) {
        session_t *s = &s_sessions[i];
        if (!s->used || s->instance != instance || strcmp(s->session_id, session_id) != 0) {
            continue;
        }
        rule_rt_t *rt = find_rule_locked(s->rule_id);
        if (rt) {
            rt->bytes_up += bytes_up;
            rt->bytes_down += bytes_down;
            if (strcmp(code, YB_CODE_OK) != 0) {
                rt->failures++;
                strlcpy(rt->last_error, code, sizeof(rt->last_error));
                rt->last_error_time = system_time_now();
            }
        }
        /* Owner removes the session and relay pointer before the relay task
         * frees its socket/TLS/buffers; cancel paths hold the same lock. */
        memset(s, 0, sizeof(*s));
        break;
    }
    unlock();
}

static bool connect_tcp_target(const char *ip, uint16_t port, int timeout_ms, char code[32], int *fd_out);
static bool connect_tcp_target(const char *ip, uint16_t port, int timeout_ms, char code[32], int *fd_out)
{
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) {
        strlcpy(code, YB_CODE_LOW_RESOURCE, 32);
        return false;
    }
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags >= 0) fcntl(fd, F_SETFL, flags | O_NONBLOCK);
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_port = htons(port);
    sa.sin_addr.s_addr = inet_addr(ip);
    int rc = connect(fd, (struct sockaddr *)&sa, sizeof(sa));
    if (rc < 0 && errno != EINPROGRESS) {
        close(fd);
        strlcpy(code, errno == ECONNREFUSED ? YB_CODE_TARGET_REFUSED : YB_CODE_TARGET_REFUSED, 32);
        return false;
    }
    if (rc < 0) {
        int64_t deadline = now_ms() + timeout_ms;
        for (;;) {
            int64_t now = now_ms();
            if (now >= deadline) {
                close(fd);
                strlcpy(code, YB_CODE_TARGET_TIMEOUT, 32);
                return false;
            }
            int wait = (int)(deadline - now);
            if (wait > 50) wait = 50;
            fd_set wf;
            FD_ZERO(&wf);
            FD_SET(fd, &wf);
            struct timeval tv = { .tv_sec = 0, .tv_usec = wait * 1000 };
            int sel = select(fd + 1, NULL, &wf, NULL, &tv);
            if (sel < 0 && errno != EINTR) {
                close(fd);
                strlcpy(code, YB_CODE_TARGET_REFUSED, 32);
                return false;
            }
            if (sel > 0) {
                int so_err = 0;
                socklen_t slen = sizeof(so_err);
                getsockopt(fd, SOL_SOCKET, SO_ERROR, &so_err, &slen);
                if (so_err == 0) break;
                close(fd);
                if (so_err == ETIMEDOUT) strlcpy(code, YB_CODE_TARGET_TIMEOUT, 32);
                else strlcpy(code, YB_CODE_TARGET_REFUSED, 32);
                return false;
            }
        }
    }
    int one = 1;
    setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
#ifdef TCP_KEEPIDLE
    int idle = 60, intvl = 15, cnt = 3;
    setsockopt(fd, SOL_SOCKET, SO_KEEPALIVE, &one, sizeof(one));
    setsockopt(fd, IPPROTO_TCP, TCP_KEEPIDLE, &idle, sizeof(idle));
    setsockopt(fd, IPPROTO_TCP, TCP_KEEPINTVL, &intvl, sizeof(intvl));
    setsockopt(fd, IPPROTO_TCP, TCP_KEEPCNT, &cnt, sizeof(cnt));
#endif
    *fd_out = fd;
    return true;
}

static void handshake_worker_task(void *arg)
{
    (void)arg;
    for (;;) {
        int idx = -1;
        if (xQueueReceive(s_conn_q, &idx, portMAX_DELAY) != pdTRUE) continue;
        if (idx < 0 || idx >= LIVE_SESSIONS_MAX) continue;

        /* snapshot session fields under lock; keep large struct off stack */
        session_t *sp = ctrl_calloc(1, sizeof(*sp));
        uint8_t *frame = NULL;
        lock();
        if (!s_sessions[idx].used) {
            unlock();
            free(sp);
            continue;
        }
        if (s_sessions[idx].cancelled) {
            char sid0[33];
            uint32_t inst0 = s_sessions[idx].instance;
            strlcpy(sid0, s_sessions[idx].session_id, sizeof(sid0));
            unlock();
            free(sp);
            session_fail(sid0, inst0, "CANCELED", false);
            continue;
        }
        if (!sp) {
            char sid0[33];
            uint32_t inst0 = s_sessions[idx].instance;
            strlcpy(sid0, s_sessions[idx].session_id, sizeof(sid0));
            unlock();
            session_fail(sid0, inst0, YB_CODE_LOW_RESOURCE, true);
            continue;
        }
        *sp = s_sessions[idx];
        unlock();
        char sid[33];
        strlcpy(sid, sp->session_id, sizeof(sid));
        int64_t open_deadline = sp->created_ms + OPEN_TO_READY_LIMIT_MS;
        int64_t start_ms = now_ms();

        /* 1. resolve target */
        char code[32] = {0};
        char addrs[DNS_MAX_ADDRS][16];
        int addr_count = 0;
        int dns_budget = sp->connect_timeout_ms - (int)(now_ms() - start_ms);
        if (dns_budget < 100) dns_budget = 100;
        bool resolved = resolve_ipv4(sp->target_host, dns_budget, addrs, DNS_MAX_ADDRS, &addr_count);
        if (!resolved) {
            session_fail(sid, sp->instance, YB_CODE_DNS_FAILED, true);
            goto hs_done;
        }
        char chosen[16] = {0};
        for (int i = 0; i < addr_count; i++) {
            if (target_ip_allowed(addrs[i], sp)) {
                strlcpy(chosen, addrs[i], sizeof(chosen));
                break;
            }
        }
        if (!chosen[0]) {
            session_fail(sid, sp->instance, YB_CODE_TARGET_DENIED, true);
            goto hs_done;
        }
        int remaining = sp->connect_timeout_ms - (int)(now_ms() - start_ms);
        if (remaining <= 0) {
            session_fail(sid, sp->instance, YB_CODE_TARGET_TIMEOUT, true);
            goto hs_done;
        }
        if (session_is_cancelled(sid, sp->instance, NULL)) {
            session_fail(sid, sp->instance, "CANCELED", false);
            goto hs_done;
        }
        int target_fd = -1;
        if (!connect_tcp_target(chosen, sp->target_port, remaining, code, &target_fd)) {
            session_fail(sid, sp->instance, code, true);
            goto hs_done;
        }

        /* 2. data TLS to fixed node IP, 5 s budget */
        if (session_is_cancelled(sid, sp->instance, NULL)) {
            shutdown(target_fd, SHUT_RDWR);
            close(target_fd);
            session_fail(sid, sp->instance, "CANCELED", false);
            goto hs_done;
        }
        esp_tls_t *tls = tls_connect_numeric(sp->server_ip, sp->server_port, sp->tls_name, 5000, true, true, code);
        if (!tls) {
            shutdown(target_fd, SHUT_RDWR);
            close(target_fd);
            session_fail(sid, sp->instance, code, true);
            goto hs_done;
        }

        /* 3. BIND + READY within 2 s */
        uint32_t req_id = 1;
        yb_bind_t bind;
        memset(&bind, 0, sizeof(bind));
        strlcpy(bind.control_id, sp->control_id, sizeof(bind.control_id));
        strlcpy(bind.rule_id, sp->rule_id, sizeof(bind.rule_id));
        bind.gen = sp->gen;
        strlcpy(bind.session_id, sp->session_id, sizeof(bind.session_id));
        strlcpy(bind.ticket, sp->ticket, sizeof(bind.ticket));
        const size_t frame_cap = YB_JSON_SMALL_MAX + 1;
        frame = ctrl_calloc(1, frame_cap);
        size_t flen = 0;
        int64_t bind_deadline = now_ms() + BIND_TO_READY_MS;
        if (bind_deadline > open_deadline) bind_deadline = open_deadline;
        bool fail = false;
        if (!frame) {
            strlcpy(code, YB_CODE_LOW_RESOURCE, sizeof(code));
            fail = true;
        } else if (yb_build_bind(req_id, &bind, frame, frame_cap, &flen) != ESP_OK) {
            strlcpy(code, YB_CODE_PROTOCOL_ERROR, sizeof(code));
            fail = true;
        }
        if (!fail && !tls_write_all_deadline(tls, frame, flen, bind_deadline)) {
            strlcpy(code, session_is_cancelled(sid, sp->instance, NULL) ? "CANCELED" : YB_CODE_PAIR_TIMEOUT,
                    sizeof(code));
            fail = true;
        }
        if (!fail) {
            uint8_t hdr_buf[YB_HEADER_SIZE];
            int rr = tls_read_exact_deadline(tls, hdr_buf, YB_HEADER_SIZE, bind_deadline,
                                             &s_sessions[idx].cancelled);
            (void)rr;
            yb_header_t hdr;
            if (rr == -2) {
                strlcpy(code, "CANCELED", sizeof(code));
                fail = true;
            } else if (rr != 0) {
                strlcpy(code, YB_CODE_PAIR_TIMEOUT, sizeof(code));
                fail = true;
            } else if (yb_frame_decode_header(hdr_buf, &hdr) != YB_FRAME_OK ||
                       !yb_type_valid_from_server(hdr.type) || hdr.length > YB_JSON_SMALL_MAX) {
                strlcpy(code, YB_CODE_PROTOCOL_ERROR, sizeof(code));
                fail = true;
            } else {
                char *body = (char *)frame; /* BIND write completed */
                rr = tls_read_exact_deadline(tls, (uint8_t *)body, hdr.length, bind_deadline,
                                             &s_sessions[idx].cancelled);
                if (rr == -2) {
                    strlcpy(code, "CANCELED", sizeof(code));
                    fail = true;
                } else if (rr != 0) {
                    strlcpy(code, YB_CODE_PAIR_TIMEOUT, sizeof(code));
                    fail = true;
                } else {
                    body[hdr.length] = '\0';
                    if (hdr.type == YB_MSG_ERROR && hdr.request_id == req_id) {
                        yb_error_t err;
                        if (yb_parse_error(body, hdr.length, &err)) {
                            strlcpy(code, err.code, sizeof(code));
                        } else {
                            strlcpy(code, YB_CODE_PROTOCOL_ERROR, sizeof(code));
                        }
                        fail = true;
                    } else if (hdr.type == YB_MSG_READY && hdr.request_id == req_id) {
                        char sid_out[33] = {0};
                        if (!yb_parse_ready(body, hdr.length, sid_out) ||
                            strcmp(sid_out, sp->session_id) != 0) {
                            strlcpy(code, YB_CODE_PROTOCOL_ERROR, sizeof(code));
                            fail = true;
                        }
                    } else {
                        strlcpy(code, YB_CODE_PROTOCOL_ERROR, sizeof(code));
                        fail = true;
                    }
                }
            }
        }
        if (fail) {
            esp_tls_conn_destroy(tls);
            shutdown(target_fd, SHUT_RDWR);
            close(target_fd);
            bool canceled = session_is_cancelled(sid, sp->instance, NULL);
            session_fail(sid, sp->instance, code, !canceled);
            goto hs_done;
        }
        if (session_is_cancelled(sid, sp->instance, NULL)) {
            esp_tls_conn_destroy(tls);
            shutdown(target_fd, SHUT_RDWR);
            close(target_fd);
            session_fail(sid, sp->instance, "CANCELED", false);
            goto hs_done;
        }

        /* 4. hand off to relay */
        tcp_relay_cfg_t rcfg;
        memset(&rcfg, 0, sizeof(rcfg));
        strlcpy(rcfg.session_id, sp->session_id, sizeof(rcfg.session_id));
        strlcpy(rcfg.rule_id, sp->rule_id, sizeof(rcfg.rule_id));
        rcfg.gen = sp->gen;
        rcfg.target_fd = target_fd;
        rcfg.data_tls = tls;
        rcfg.buf_bytes = YB_BOARD_RELAY_BUF_BYTES;
        rcfg.idle_timeout_sec = 60;
        rcfg.on_closed = relay_closed_cb;
        rcfg.arg = (void *)(uintptr_t)sp->instance;
        lock();
        for (int i = 0; i < YB_BOARD_MAX_RULES; i++) {
            if (s_rules[i].used && strcmp(s_rules[i].id, sp->rule_id) == 0) {
                rcfg.idle_timeout_sec = s_rules[i].idle_timeout_sec;
                break;
            }
        }
        unlock();
        tcp_relay_t *relay = NULL;
        esp_err_t err = tcp_relay_start(&rcfg, &relay);
        if (err != ESP_OK) {
            esp_tls_conn_destroy(tls);
            shutdown(target_fd, SHUT_RDWR);
            close(target_fd);
            session_fail(sid, sp->instance, YB_CODE_LOW_RESOURCE, true);
            goto hs_done;
        }
        /* Register the relay in the session table before releasing the gated
         * relay task.  From this point the relay owns target_fd and tls; the
         * cleanup callback removes the table entry before freeing them. */
        bool cancel_now = false;
        char cancel_code[32] = "CANCELED";
        lock();
        if (s_sessions[idx].used && s_sessions[idx].instance == sp->instance &&
            strcmp(s_sessions[idx].session_id, sid) == 0) {
            s_sessions[idx].relay = relay;
            s_sessions[idx].phase = 2;
            if (s_sessions[idx].cancelled) {
                cancel_now = true;
                if (s_sessions[idx].cancel_code[0]) {
                    strlcpy(cancel_code, s_sessions[idx].cancel_code, sizeof(cancel_code));
                }
            }
        } else {
            cancel_now = true;
        }
        unlock();
        if (cancel_now) {
            tcp_relay_cancel(relay, cancel_code);
        }
        tcp_relay_activate(relay);

    hs_done:
        free(frame);
        free(sp);
    }
}

/* ------------------------------------------------------------------------- */
/* Control connection                                                        */
/* ------------------------------------------------------------------------- */

/* Control frame stream state (header + JSON body). */
typedef struct {
    uint8_t hdr[YB_HEADER_SIZE];
    size_t hdr_have;
    size_t body_have;
    bool have_header;
    yb_header_t header;
    char body[YB_JSON_MAX + 1];
} ctrl_rx_t;

static int ctrl_rx_next(esp_tls_t *tls, ctrl_rx_t *rx, yb_header_t *out_hdr,
                        const char **out_body, bool *want_write)
{
    if (want_write) *want_write = false;
    for (;;) {
        if (!rx->have_header) {
            if (rx->hdr_have < YB_HEADER_SIZE) {
                ssize_t n = esp_tls_conn_read(tls, rx->hdr + rx->hdr_have, YB_HEADER_SIZE - rx->hdr_have);
                if (n > 0) {
                    rx->hdr_have += (size_t)n;
                    if (rx->hdr_have < YB_HEADER_SIZE) continue;
                } else if (n == ESP_TLS_ERR_SSL_WANT_READ) {
                    return 0;
                } else if (n == ESP_TLS_ERR_SSL_WANT_WRITE) {
                    if (want_write) *want_write = true;
                    return 0;
                } else if (n == 0) {
                    return -2;
                } else {
                    return -1;
                }
            }
            if (yb_frame_decode_header(rx->hdr, &rx->header) != YB_FRAME_OK ||
                !yb_type_valid_from_server(rx->header.type) || !yb_type_is_json(rx->header.type) ||
                rx->header.length == 0) {
                return -3;
            }
            if (rx->header.type == YB_MSG_DATA || rx->header.type == YB_MSG_FIN) {
                return -3;
            }
            rx->have_header = true;
            rx->body_have = 0;
        }
        size_t remaining = rx->header.length - rx->body_have;
        if (remaining > 0) {
            ssize_t n = esp_tls_conn_read(tls, rx->body + rx->body_have, remaining);
            if (n > 0) {
                rx->body_have += (size_t)n;
            } else if (n == ESP_TLS_ERR_SSL_WANT_READ) {
                return 0;
            } else if (n == ESP_TLS_ERR_SSL_WANT_WRITE) {
                if (want_write) *want_write = true;
                return 0;
            } else if (n == 0) {
                return -2;
            } else {
                return -1;
            }
        }
        if (rx->body_have == rx->header.length) {
            rx->body[rx->header.length] = '\0';
            *out_hdr = rx->header;
            *out_body = rx->body;
            rx->have_header = false;
            rx->hdr_have = 0;
            rx->body_have = 0;
            return 1;
        }
    }
}

static bool send_frame_ctrl(esp_tls_t *tls, const uint8_t *frame, size_t len)
{
    return tls_write_all_deadline(tls, frame, len, now_ms() + 5000);
}

static void build_limits_json(const yb_limits_t *lim, cJSON *out)
{
    if (!lim->domain) {
        cJSON *ranges = cJSON_CreateArray();
        for (int i = 0; i < lim->port_range_count; i++) {
            cJSON *pair = cJSON_CreateArray();
            cJSON_AddItemToArray(pair, cJSON_CreateNumber(lim->port_ranges[i].lo));
            cJSON_AddItemToArray(pair, cJSON_CreateNumber(lim->port_ranges[i].hi));
            cJSON_AddItemToArray(ranges, pair);
        }
        cJSON_AddItemToObject(out, "portRanges", ranges);
        cJSON *srcs = cJSON_CreateArray();
        for (int i = 0; i < lim->source_cidr_count; i++) {
            cJSON_AddItemToArray(srcs, cJSON_CreateString(lim->source_cidrs[i]));
        }
        cJSON_AddItemToObject(out, "sourceCidrs", srcs);
    }
    cJSON_AddNumberToObject(out, "maxRules", lim->max_rules);
    cJSON_AddNumberToObject(out, "maxSessions", lim->max_sessions);
    cJSON_AddNumberToObject(out, "maxPending", lim->max_pending);
    cJSON_AddNumberToObject(out, "bandwidthKbps", lim->bandwidth_kbps);
    cJSON_AddNumberToObject(out, "queueTimeoutMs", lim->queue_timeout_ms);
    cJSON_AddNumberToObject(out, "maxQueued", lim->max_queued);
}

static int count_enabled_rules_locked(void)
{
    int n = 0;
    for (int i = 0; i < YB_BOARD_MAX_RULES; i++) {
        if (s_rules[i].used && s_rules[i].enabled) n++;
    }
    return n;
}

static bool send_rule_snapshot(esp_tls_t *tls, bool *has_pending, uint32_t *pending_rev,
                               uint32_t *pending_req_id, uint8_t **pending_frame,
                               size_t *pending_len, int64_t *pending_sent_ms,
                               bool *pending_retransmitted, uint32_t *desired_rev,
                               char (*exp_ids)[33], uint32_t *exp_gens, int *exp_count)
{
    /* Board-sized temporary owned by this call; never placed on the control
     * task stack.  Free on every exit path. */
    yb_rule_wire_t *rules = ctrl_calloc(YB_DEVICE_RULES_MAX, sizeof(*rules));
    if (!rules) return false;
    int n = 0;
    lock();
    uint32_t new_rev = s_desired_rev + 1;
    if (new_rev == 0) new_rev = 1;
    if (s_limits.valid && count_enabled_rules_locked() > s_limits.limits.max_rules) {
        /* Too many enabled rules for negotiated server limits: send empty
         * snapshot and mark all rejected with RULE_LIMIT (no arbitrary pick). */
        for (int i = 0; i < YB_BOARD_MAX_RULES; i++) {
            if (s_rules[i].used && s_rules[i].enabled) {
                s_rules[i].sync_state = RS_REJECTED;
                strlcpy(s_rules[i].last_code, YB_CODE_RULE_LIMIT, sizeof(s_rules[i].last_code));
                s_rules[i].gen = 0;
                s_rules[i].gen_assigned = false;
                s_rules[i].needs_new_gen = false;
                s_rules[i].has_published_host = false;
                s_rules[i].published_host[0] = '\0';
            }
        }
        n = 0;
    } else {
        for (int i = 0; i < YB_BOARD_MAX_RULES; i++) {
            rule_rt_t *rt = &s_rules[i];
            if (!rt->used || !rt->enabled) continue;
            if (!rt->gen_assigned || rt->needs_new_gen) {
                rt->gen = new_rev;
                rt->gen_assigned = true;
                rt->needs_new_gen = false;
                rt->has_published_host = false;
                rt->published_host[0] = '\0';
                rt->last_code[0] = '\0';
                rt->sync_state = RS_SYNCING;
            }
            if (n >= YB_DEVICE_RULES_MAX) break;
            yb_rule_wire_t *w = &rules[n++];
            memset(w, 0, sizeof(*w));
            strlcpy(w->id, rt->id, sizeof(w->id));
            w->gen = rt->gen;
            w->domain = true;
            strlcpy(w->service_type, rt->service_type, sizeof(w->service_type));
            strlcpy(w->subdomain, rt->subdomain, sizeof(w->subdomain));
            if (strcmp(rt->service_type, "https") == 0) {
                const char *tls = rt->tls_name[0] ? rt->tls_name : rt->target_host;
                strlcpy(w->tls_name, tls, sizeof(w->tls_name));
            }
            w->max_sessions = rt->max_sessions;
            w->idle_timeout_sec = rt->idle_timeout_sec;
            w->bandwidth_kbps = rt->bandwidth_kbps;
        }
    }
    s_desired_rev = new_rev;
    if (exp_ids && exp_gens && exp_count) {
        *exp_count = n;
        for (int i = 0; i < n; i++) {
            strlcpy(exp_ids[i], rules[i].id, 33);
            exp_gens[i] = rules[i].gen;
        }
    }
    s_rules_dirty = false;
    unlock();

    uint32_t req_id = next_req_id();
    size_t cap = YB_HEADER_SIZE + YB_JSON_MAX + 16;
    uint8_t *frame = ctrl_calloc(1, cap);
    if (!frame) {
        free(rules);
        return false;
    }
    size_t flen = 0;
    esp_err_t err = yb_build_rule_sync(req_id, new_rev, rules, n, frame, cap, &flen);
    if (err != ESP_OK) {
        free(rules);
        free(frame);
        ESP_LOGE(TAG, "failed to build RULE_SYNC: %s", esp_err_to_name(err));
        return false;
    }
    free(rules);
    if (!send_frame_ctrl(tls, frame, flen)) {
        free(frame);
        return false;
    }
    free(*pending_frame);
    *pending_frame = frame;
    *pending_len = flen;
    *pending_rev = new_rev;
    *pending_req_id = req_id;
    *pending_sent_ms = now_ms();
    *pending_retransmitted = false;
    *has_pending = true;
    if (desired_rev) *desired_rev = new_rev;
    ESP_LOGI(TAG, "sent RULE_SYNC rev=%u rules=%d req=%lu", (unsigned)new_rev, n, (unsigned long)req_id);
    return true;
}

/* Close all listeners/sessions for a control generation (local cleanup). */
static void drop_all_sessions_local(const char *code)
{
    lock();
    cancel_all_sessions_locked(code);
    unlock();
}

static bool g_conn_lost_cancel_all_flag = false;

/* Result codes from run_connection */
typedef struct {
    char code[32];
    bool online_established;
    bool permanent;
    bool device_busy;
    int64_t online_duration_ms;
} conn_result_t;

/* Forward declarations */
static bool handle_open_frame(esp_tls_t *tls, const yb_header_t *hdr, const char *body,
                              size_t len, bool suspect, conn_result_t *res);
static void apply_rule_result(const yb_rule_result_t *rr);

/* Control event sending helper */
static bool drain_ctrl_events(esp_tls_t *tls, const char *control_id, conn_result_t *res,
                              uint8_t *frame, size_t cap)
{
    if (!s_ctrl_evq) return true;
    ctrl_ev_t ev;
    while (xQueueReceive(s_ctrl_evq, &ev, 0) == pdTRUE) {
        if (strcmp(ev.control_id, control_id) != 0) continue;
        size_t flen = 0;
        esp_err_t err;
        if (ev.type == 1) {
            err = yb_build_open_error(ev.session_id, ev.code, frame, cap, &flen);
        } else {
            err = yb_build_cancel(ev.session_id, ev.code, frame, cap, &flen);
        }
        if (err != ESP_OK) continue;
        if (!send_frame_ctrl(tls, frame, flen)) {
            strlcpy(res->code, YB_CODE_IO_ERROR, sizeof(res->code));
            return false;
        }
    }
    return true;
}

static void process_pong(const char *body, size_t len, uint32_t req_id,
                         int64_t ping_sent_ms[MAX_PING_OUTSTANDING],
                         uint32_t ping_ids[MAX_PING_OUTSTANDING],
                         int *ping_count, int64_t *last_pong_ms, int64_t *rtt_ms,
                         bool *protocol_error)
{
    if (!yb_parse_pong(body, len) || req_id == 0) {
        *protocol_error = true;
        return;
    }
    for (int i = 0; i < *ping_count; i++) {
        if (ping_ids[i] == req_id) {
            int64_t rtt = now_ms() - ping_sent_ms[i];
            *last_pong_ms = now_ms();
            *rtt_ms = rtt;
            for (int k = i; k + 1 < *ping_count; k++) {
                ping_ids[k] = ping_ids[k + 1];
                ping_sent_ms[k] = ping_sent_ms[k + 1];
            }
            (*ping_count)--;
            return;
        }
    }
    /* unmatched PONG: ignore */
}

/* Runs one complete control connection attempt (dial -> auth -> online loop).
 * Updates s_state and runtime. Returns when the connection ends. */
static void run_connection(conn_result_t *res)
{
    memset(res, 0, sizeof(*res));
    char code[32] = YB_CODE_IO_ERROR;
    /* Expected RULE_SYNC (id,gen) set, config snapshot, and small frame buffer
     * are heap-owned for this connection so they stay off tunnel_task's stack. */
    const size_t frame_cap = YB_JSON_SMALL_MAX + 32;
    char (*exp_ids)[33] = ctrl_calloc(YB_DEVICE_RULES_MAX, sizeof(*exp_ids));
    uint32_t *exp_gens = ctrl_calloc(YB_DEVICE_RULES_MAX, sizeof(*exp_gens));
    cfg_cache_t *cfg = ctrl_calloc(1, sizeof(*cfg));
    uint8_t *frame = ctrl_calloc(1, frame_cap);
    if (!exp_ids || !exp_gens || !cfg || !frame) {
        free(exp_ids);
        free(exp_gens);
        free(cfg);
        free(frame);
        strlcpy(res->code, YB_CODE_LOW_RESOURCE, sizeof(res->code));
        return;
    }
    lock();
    *cfg = s_cfg;
    unlock();

    /* reset per-control runtime state */
    lock();
    s_control_id[0] = '\0';
    s_node_ip[0] = '\0';
    s_desired_rev = 0;
    s_acked_rev = 0;
    s_limits.valid = false;
    s_node_sample.valid = false;
    for (int i = 0; i < YB_BOARD_MAX_RULES; i++) {
        if (s_rules[i].used) {
            s_rules[i].gen = 0;
            s_rules[i].gen_assigned = false;
            s_rules[i].needs_new_gen = s_rules[i].enabled;
            s_rules[i].has_published_host = false;
            s_rules[i].published_host[0] = '\0';
            s_rules[i].last_code[0] = '\0';
            if (s_rules[i].enabled) s_rules[i].sync_state = RS_PENDING;
        }
    }
    unlock();
    xQueueReset(s_ctrl_evq);

    /* ---- dial: DNS (3 s) + TCP/TLS (5 s) ---- */
    s_state = TS_DIALING;
    int64_t t0 = now_ms();
    char node_ip[16] = {0};
    char addrs[DNS_MAX_ADDRS][16];
    int addr_count = 0;
    if (!resolve_ipv4(cfg->host, 3000, addrs, DNS_MAX_ADDRS, &addr_count) || addr_count < 1) {
        strlcpy(code, YB_CODE_DNS_FAILED, sizeof(code));
        goto fail;
    }
    strlcpy(node_ip, addrs[0], sizeof(node_ip));
    lock();
    strlcpy(s_node_ip, node_ip, sizeof(s_node_ip));
    unlock();

    esp_tls_t *tls = tls_connect_numeric(node_ip, cfg->port, cfg->tls_name, 5000, false, true, code);
    if (!tls) {
        goto fail;
    }

    /* ---- auth ---- */
    s_state = TS_AUTHENTICATING;
    uint32_t auth_req = 1;
    s_req_seq = auth_req;
    size_t flen = 0;
    char identity_id[17] = {0};
    if (config_store_tunnel_id(identity_id) != ESP_OK) {
        esp_tls_conn_destroy(tls);
        strlcpy(code, "IDENTITY_UNAVAILABLE", sizeof(code));
        goto fail;
    }
    const esp_app_desc_t *desc = esp_app_get_description();
    int capacity_max_sessions = cfg->max_sessions > 0 ? cfg->max_sessions : YB_BOARD_MAX_SESSIONS;
    if (capacity_max_sessions > YB_BOARD_MAX_SESSIONS) capacity_max_sessions = YB_BOARD_MAX_SESSIONS;
    int capacity_max_pending = capacity_max_sessions >= 2 ? 2 : 1;
    esp_err_t berr = yb_build_auth(auth_req, identity_id, cfg->token, desc ? desc->version : "0.0.0",
                                   YB_BOARD_MAX_ENABLED_RULES, capacity_max_sessions, capacity_max_pending,
                                   frame, frame_cap, &flen);
    if (berr != ESP_OK) {
        esp_tls_conn_destroy(tls);
        strlcpy(code, YB_CODE_PROTOCOL_ERROR, sizeof(code));
        goto fail;
    }
    int64_t auth_deadline = now_ms() + 3000;
    if (!tls_write_all_deadline(tls, frame, flen, auth_deadline)) {
        esp_tls_conn_destroy(tls);
        strlcpy(code, YB_CODE_IO_ERROR, sizeof(code));
        goto fail;
    }
    ctrl_rx_t *rx = ctrl_calloc(1, sizeof(*rx));
    if (!rx) {
        esp_tls_conn_destroy(tls);
        strlcpy(code, YB_CODE_LOW_RESOURCE, sizeof(code));
        goto fail;
    }
    int auth_ready = 0;
    yb_header_t auth_hdr;
    const char *auth_body = NULL;
    while (now_ms() < auth_deadline) {
        bool ww = false;
        int r = ctrl_rx_next(tls, rx, &auth_hdr, &auth_body, &ww);
        if (r == 1) {
            auth_ready = 1;
            break;
        }
        if (r < 0) break;
        int fd = tls_fd(tls);
        fd_set rf, wf;
        FD_ZERO(&rf);
        FD_ZERO(&wf);
        if (ww) FD_SET(fd, &wf);
        else FD_SET(fd, &rf);
        struct timeval tv = { .tv_sec = 0, .tv_usec = 50000 };
        select(fd + 1, &rf, &wf, NULL, &tv);
    }
    if (!auth_ready) {
        free(rx);
        esp_tls_conn_destroy(tls);
        strlcpy(code, YB_CODE_IO_ERROR, sizeof(code));
        goto fail;
    }
    if (auth_hdr.request_id != auth_req) {
        free(rx);
        esp_tls_conn_destroy(tls);
        strlcpy(code, YB_CODE_PROTOCOL_ERROR, sizeof(code));
        goto fail;
    }
    if (auth_hdr.type == YB_MSG_ERROR) {
        yb_error_t err;
        if (yb_parse_error(auth_body, auth_hdr.length, &err)) {
            strlcpy(code, err.code, sizeof(code));
            res->permanent = strcmp(err.code, YB_CODE_AUTH_FAILED) == 0 ||
                             strcmp(err.code, YB_CODE_PROTOCOL_ERROR) == 0;
            res->device_busy = strcmp(err.code, YB_CODE_DEVICE_BUSY) == 0;
        } else {
            strlcpy(code, YB_CODE_PROTOCOL_ERROR, sizeof(code));
            res->permanent = true;
        }
        free(rx);
        esp_tls_conn_destroy(tls);
        goto fail;
    }
    if (auth_hdr.type != YB_MSG_AUTH_OK) {
        free(rx);
        esp_tls_conn_destroy(tls);
        strlcpy(code, YB_CODE_PROTOCOL_ERROR, sizeof(code));
        res->permanent = true;
        goto fail;
    }
    yb_auth_ok_t auth_ok;
    if (!yb_parse_auth_ok(auth_body, auth_hdr.length, &auth_ok)) {
        free(rx);
        esp_tls_conn_destroy(tls);
        strlcpy(code, YB_CODE_PROTOCOL_ERROR, sizeof(code));
        res->permanent = true;
        goto fail;
    }

    /* auth OK */
    int64_t online_started = now_ms();
    lock();
    strlcpy(s_control_id, auth_ok.control_id, sizeof(s_control_id));
    s_last_code[0] = '\0';
    s_limits.valid = true;
    strlcpy(s_limits.control_id, auth_ok.control_id, sizeof(s_limits.control_id));
    s_limits.heartbeat_sec = auth_ok.heartbeat_sec;
    s_limits.dead_sec = auth_ok.dead_sec;
    s_limits.limits = auth_ok.limits;
    s_connected = true;
    s_online_started_ms = online_started;
    s_conn_net_gen = s_net_gen;
    s_last_connected_wall = system_time_now();
    s_desired_rev = 0;
    s_acked_rev = 0;
    for (int i = 0; i < YB_BOARD_MAX_RULES; i++) {
        if (s_rules[i].used) {
            s_rules[i].gen = 0;
            s_rules[i].gen_assigned = false;
            s_rules[i].needs_new_gen = s_rules[i].enabled;
            s_rules[i].has_published_host = false;
            s_rules[i].published_host[0] = '\0';
            s_rules[i].last_code[0] = '\0';
            if (s_rules[i].enabled) s_rules[i].sync_state = RS_PENDING;
        }
    }
    unlock();
    res->online_established = true;
    s_state = TS_SYNCING;
    ESP_LOGI(TAG, "control authenticated: controlId=%s maxRules=%d maxSessions=%d",
             auth_ok.control_id, auth_ok.limits.max_rules, auth_ok.limits.max_sessions);
    syslog_add(ESP_LOG_INFO, "tunnel", "control_established", "OK", "", "", -1, identity_id);

    /* ---- online loop ---- */
    uint32_t pending_rev = 0, pending_req_id = 0;
    rule_ack_t last_ack = {0};
    uint8_t *pending_frame = NULL;
    size_t pending_len = 0;
    int64_t pending_sent_ms = 0;
    bool pending_retrans = false;
    bool initial_sync_done = false;
    int64_t last_pong_ms = online_started;
    int64_t rtt_ms = -1;
    int64_t next_ping_ms = online_started + PING_INTERVAL_MS;
    int64_t ping_sent[MAX_PING_OUTSTANDING] = {0};
    uint32_t ping_ids[MAX_PING_OUTSTANDING] = {0};
    int ping_count = 0;
    bool suspect = false;
    bool protocol_err = false;
    bool time_unsynced = false;
    int exp_count = 0;

    while (!protocol_err) {
        int64_t now = now_ms();

        /* External state checks */
        if (s_suspended) {
            strlcpy(code, YB_CODE_IO_ERROR, sizeof(code));
            break;
        }
        if (s_manual_reconnect) {
            strlcpy(code, "MANUAL_RECONNECT", sizeof(code));
            break;
        }
        if (!s_net_up || s_net_gen != s_conn_net_gen) {
            strlcpy(code, YB_CODE_IO_ERROR, sizeof(code));
            break;
        }
        /* Clock expiry does not tear down an authenticated connection.  Keep
         * heartbeats and existing sessions alive; new OPEN requests are
         * rejected with TIME_UNSYNCED in handle_open_frame(). */
        if (!system_time_is_fresh()) {
            if (!time_unsynced) {
                time_unsynced = true;
                lock();
                strlcpy(s_last_code, YB_CODE_TIME_UNSYNCED, sizeof(s_last_code));
                unlock();
                ESP_LOGW(TAG, "system time expired; rejecting new OPEN, keeping control link");
                syslog_add(ESP_LOG_WARN, "tunnel", "time_unsynced", YB_CODE_TIME_UNSYNCED,
                           "", "", -1, identity_id);
            }
        } else if (time_unsynced) {
            time_unsynced = false;
            lock();
            if (strcmp(s_last_code, YB_CODE_TIME_UNSYNCED) == 0) s_last_code[0] = '\0';
            unlock();
            ESP_LOGI(TAG, "system time fresh again; new OPEN accepted");
        }
        /* config reload check */
        if (s_config_dirty) {
            s_config_dirty = false;
            bool rules_changed = false, enabled_now = false, review_now = false;
            bool server_changed = reload_config(&rules_changed, &enabled_now, &review_now);
            if (server_changed || !enabled_now || review_now) {
                strlcpy(code, review_now ? YB_CODE_NETWORK_REVIEW_REQUIRED : YB_CODE_IO_ERROR,
                        sizeof(code));
                if (review_now) {
                    /* not a failure for backoff purposes; outer loop handles review */
                    res->permanent = false;
                }
                break;
            }
            if (rules_changed) {
                /* handled by snapshot diffing below; mark initial sync needed too */
            }
        }
        lock();
        bool cfg_enabled = s_cfg.enabled;
        bool review = effective_review_required_locked(&s_cfg);
        unlock();
        if (!cfg_enabled || review) {
            strlcpy(code, review ? YB_CODE_NETWORK_REVIEW_REQUIRED : YB_CODE_IO_ERROR, sizeof(code));
            break;
        }

        /* drain event queue */
        if (!drain_ctrl_events(tls, s_control_id, res, frame, frame_cap)) {
            strlcpy(code, res->code, sizeof(code));
            break;
        }

        /* rule sync */
        if (pending_rev == 0) {
            bool need_sync = !initial_sync_done || s_rules_dirty;
            lock();
            if (!need_sync) {
                for (int i = 0; i < YB_BOARD_MAX_RULES; i++) {
                    if (s_rules[i].used && s_rules[i].enabled && s_rules[i].needs_new_gen) {
                        need_sync = true;
                        break;
                    }
                }
            }
            unlock();
            if (need_sync) {
                uint32_t dr = 0;
                if (!send_rule_snapshot(tls, &(bool){false}, &pending_rev, &pending_req_id,
                                        &pending_frame, &pending_len, &pending_sent_ms,
                                        &pending_retrans, &dr,
                                        exp_ids, exp_gens, &exp_count)) {
                    strlcpy(code, YB_CODE_IO_ERROR, sizeof(code));
                    break;
                }
                initial_sync_done = true;
            }
        } else if (now - pending_sent_ms >= 5000) {
            if (!pending_retrans) {
                if (!send_frame_ctrl(tls, pending_frame, pending_len)) {
                    strlcpy(code, YB_CODE_IO_ERROR, sizeof(code));
                    break;
                }
                pending_retrans = true;
                pending_sent_ms = now;
                ESP_LOGW(TAG, "RULE_SYNC rev=%u retransmitted", (unsigned)pending_rev);
            } else if (now - pending_sent_ms >= 5000) {
                strlcpy(code, YB_CODE_IO_ERROR, sizeof(code));
                ESP_LOGE(TAG, "RULE_SYNC rev=%u timed out", (unsigned)pending_rev);
                break;
            }
        }

        /* heartbeat */
        if (now - last_pong_ms >= HEARTBEAT_DEAD_MS) {
            strlcpy(code, YB_CODE_IO_ERROR, sizeof(code));
            ESP_LOGE(TAG, "control heartbeat dead (>=90 s)");
            break;
        }
        if (!suspect && now - last_pong_ms >= HEARTBEAT_SUSPECT_MS) {
            suspect = true;
            ESP_LOGW(TAG, "control heartbeat suspect (no PONG for 60 s)");
        }
        if (suspect && now - last_pong_ms < HEARTBEAT_SUSPECT_MS) {
            suspect = false;
        }
        if ((now >= next_ping_ms || s_ping_now) && ping_count < MAX_PING_OUTSTANDING) {
            s_ping_now = false;
            now = now_ms();
            uint32_t req = next_req_id();
            size_t plen = 0;
            uint8_t pbuf[32];
            if (yb_build_ping(req, pbuf, sizeof(pbuf), &plen) == ESP_OK) {
                if (!send_frame_ctrl(tls, pbuf, plen)) {
                    strlcpy(code, YB_CODE_IO_ERROR, sizeof(code));
                    break;
                }
                ping_ids[ping_count] = req;
                ping_sent[ping_count] = now;
                ping_count++;
            }
            next_ping_ms = now + PING_INTERVAL_MS;
        }

        /* read frames */
        bool did_work = false;
        bool want_write = false;
        yb_header_t hdr;
        const char *body = NULL;
        int rr = ctrl_rx_next(tls, rx, &hdr, &body, &want_write);
        if (rr == 1) {
            did_work = true;
            if (hdr.type == YB_MSG_PONG) {
                bool perr = false;
                process_pong(body, hdr.length, hdr.request_id, ping_sent, ping_ids, &ping_count,
                             &last_pong_ms, &rtt_ms, &perr);
                if (perr) protocol_err = true;
                else {
                    lock();
                    s_heartbeat_rtt_ms = rtt_ms;
                    unlock();
                }
            } else if (hdr.type == YB_MSG_RULE_RESULT) {
                yb_rule_result_t *result = ctrl_calloc(1, sizeof(*result));
                if (!result) {
                    strlcpy(code, YB_CODE_LOW_RESOURCE, sizeof(code));
                    break;
                }
                rule_ack_action_t action = RULE_ACK_INVALID;
                if (yb_parse_rule_result(body, hdr.length, result)) {
                    action = rule_ack_classify(&last_ack, hdr.request_id, result,
                                               pending_req_id, pending_rev, exp_ids, exp_gens, exp_count);
                }
                if (action != RULE_ACK_APPLY) {
                    free(result);
                    protocol_err = action == RULE_ACK_INVALID;
                } else {
                    apply_rule_result(result);
                    free(last_ack.result);
                    last_ack = (rule_ack_t){ .request_id = hdr.request_id, .result = result };
                    pending_rev = 0;
                    pending_req_id = 0;
                    free(pending_frame);
                    pending_frame = NULL;
                    pending_len = 0;
                }
            } else if (hdr.type == YB_MSG_OPEN) {
                if (!handle_open_frame(tls, &hdr, body, hdr.length, suspect, res)) {
                    protocol_err = true;
                }
            } else if (hdr.type == YB_MSG_CANCEL) {
                yb_session_event_t ev;
                if (!yb_parse_cancel(body, hdr.length, &ev)) {
                    protocol_err = true;
                } else {
                    lock();
                    for (int i = 0; i < LIVE_SESSIONS_MAX; i++) {
                        session_t *s = &s_sessions[i];
                        if (s->used && strcmp(s->session_id, ev.session_id) == 0) {
                            s->cancelled = true;
                            strlcpy(s->cancel_code, ev.code, sizeof(s->cancel_code));
                            if (s->relay) tcp_relay_cancel(s->relay, ev.code);
                        }
                    }
                    unlock();
                }
            } else if (hdr.type == YB_MSG_STATS) {
                yb_stats_t st;
                if (!yb_parse_stats(body, hdr.length, &st) ||
                    strcmp(st.control_id, s_control_id) != 0) {
                    /* ignore mismatched stats; invalid body is protocol error */
                    if (!yb_parse_stats(body, hdr.length, &st)) protocol_err = true;
                } else {
                    lock();
                    if (!s_node_sample.valid || st.seq > s_node_sample.stats.seq) {
                        s_node_sample.valid = true;
                        strlcpy(s_node_sample.control_id, st.control_id, sizeof(s_node_sample.control_id));
                        s_node_sample.stats = st;
                        s_node_sample.recv_ms = now_ms();
                    }
                    unlock();
                }
            } else if (hdr.type == YB_MSG_RULE_DOWN) {
                yb_rule_down_t rd;
                if (!yb_parse_rule_down(body, hdr.length, &rd)) {
                    protocol_err = true;
                } else if (strcmp(rd.control_id, s_control_id) == 0) {
                    rule_ack_note_down(&last_ack, &rd);
                    lock();
                    rule_rt_t *rt = find_rule_locked(rd.rule_id);
                    if (rt && rt->used && rt->gen == rd.gen && rt->enabled) {
                        rt->sync_state = RS_REJECTED;
                        rt->has_published_host = false;
                        rt->published_host[0] = '\0';
                        strlcpy(rt->last_code, rd.code, sizeof(rt->last_code));
                        strlcpy(rt->last_error, rd.code, sizeof(rt->last_error));
                        rt->last_error_time = system_time_now();
                        cancel_sessions_for_rule_locked(rd.rule_id, YB_CODE_STALE_RULE, false);
                    }
                    unlock();
                }
            } else if (hdr.type == YB_MSG_ERROR) {
                yb_error_t err;
                if (yb_parse_error(body, hdr.length, &err)) {
                    strlcpy(code, err.code, sizeof(code));
                    res->permanent = strcmp(err.code, YB_CODE_AUTH_FAILED) == 0 ||
                                     strcmp(err.code, YB_CODE_PROTOCOL_ERROR) == 0;
                    res->device_busy = strcmp(err.code, YB_CODE_DEVICE_BUSY) == 0;
                } else {
                    protocol_err = true;
                }
                break;
            } else {
                protocol_err = true;
            }
        } else if (rr < 0) {
            if (rr == -3) protocol_err = true;
            strlcpy(code, YB_CODE_IO_ERROR, sizeof(code));
            break;
        }

        if (protocol_err) {
            strlcpy(code, YB_CODE_PROTOCOL_ERROR, sizeof(code));
            res->permanent = true;
            break;
        }
        if (did_work) continue;

        /* wait for socket readability */
        bool avail = esp_tls_get_bytes_avail(tls) > 0;
        if (!avail) {
            int fd = tls_fd(tls);
            fd_set rf, wf;
            FD_ZERO(&rf);
            FD_ZERO(&wf);
            if (want_write) FD_SET(fd, &wf);
            else FD_SET(fd, &rf);
            struct timeval tv = { .tv_sec = 0, .tv_usec = 50000 };
            select(fd + 1, &rf, &wf, NULL, &tv);
        }
    }

    res->online_duration_ms = now_ms() - online_started;
    lock();
    s_connected = false;
    s_heartbeat_rtt_ms = rtt_ms;
    s_state = TS_DIALING;
    for (int i = 0; i < YB_BOARD_MAX_RULES; i++) {
        if (s_rules[i].used && s_rules[i].enabled) {
            if (s_rules[i].sync_state != RS_REJECTED) s_rules[i].sync_state = RS_OFFLINE;
            s_rules[i].gen_assigned = false;
            s_rules[i].needs_new_gen = true;
        }
    }
    unlock();
    free(pending_frame);
    free(last_ack.result);
    free(exp_ids);
    free(exp_gens);
    free(cfg);
    free(frame);
    free(rx);
    drop_all_sessions_local(YB_CODE_IO_ERROR);
    xQueueReset(s_ctrl_evq);
    if (strcmp(code, YB_CODE_NETWORK_REVIEW_REQUIRED) == 0) {
        /* not an error: outer loop enters wait_review */
        res->permanent = false;
    }
    esp_tls_conn_destroy(tls);
    strlcpy(res->code, code, sizeof(res->code));
    return;

fail:
    free(exp_ids);
    free(exp_gens);
    free(cfg);
    free(frame);
    strlcpy(res->code, code, sizeof(res->code));
}

static bool handle_open_frame(esp_tls_t *tls, const yb_header_t *hdr, const char *body,
                              size_t len, bool suspect, conn_result_t *res)
{
    (void)hdr;
    yb_open_t op;
    char err_code[32] = {0};
    if (!yb_parse_open(body, len, &op)) {
        strlcpy(res->code, YB_CODE_PROTOCOL_ERROR, sizeof(res->code));
        res->permanent = true;
        return false;
    }
    if (strcmp(op.control_id, s_control_id) != 0) {
        strlcpy(err_code, YB_CODE_STALE_RULE, sizeof(err_code));
    }
    lock();
    rule_rt_t *rt = find_rule_locked(op.rule_id);
    if (!err_code[0]) {
        if (!rt || !rt->enabled || rt->sync_state != RS_ACTIVE) {
            strlcpy(err_code, YB_CODE_STALE_RULE, sizeof(err_code));
        } else if (rt->gen != op.gen) {
            strlcpy(err_code, YB_CODE_STALE_RULE, sizeof(err_code));
        }
        /* Domain mode: visitor source IP is not filtered on the device. */
    }
    if (!err_code[0]) {
        if (suspect) {
            strlcpy(err_code, "BUSY", sizeof(err_code));
        } else if (!system_time_is_fresh()) {
            strlcpy(err_code, YB_CODE_TIME_UNSYNCED, sizeof(err_code));
        } else if (!system_can_start_session()) {
            strlcpy(err_code, YB_CODE_LOW_RESOURCE, sizeof(err_code));
        }
    }
    bool duplicate = false;
    int slot = -1;
    if (!err_code[0]) {
        int used = 0, rule_sessions = 0;
        for (int i = 0; i < LIVE_SESSIONS_MAX; i++) {
            if (s_sessions[i].used) {
                used++;
                if (strcmp(s_sessions[i].session_id, op.session_id) == 0) duplicate = true;
                if (strcmp(s_sessions[i].rule_id, op.rule_id) == 0) rule_sessions++;
            } else if (slot < 0) {
                slot = i;
            }
        }
        int max_sessions = s_cfg.max_sessions;
        if (s_limits.valid && s_limits.limits.max_sessions < max_sessions) {
            max_sessions = s_limits.limits.max_sessions;
        }
        if (max_sessions < 1) max_sessions = 1;
        if (used >= max_sessions || rule_sessions >= rt->max_sessions) {
            strlcpy(err_code, YB_CODE_QUOTA_EXCEEDED, sizeof(err_code));
        } else if (slot < 0) {
            strlcpy(err_code, YB_CODE_LOW_RESOURCE, sizeof(err_code));
        }
    }
    if (!err_code[0] && !duplicate) {
        session_t *s = &s_sessions[slot];
        memset(s, 0, sizeof(*s));
        s->used = true;
        strlcpy(s->session_id, op.session_id, sizeof(s->session_id));
        strlcpy(s->rule_id, op.rule_id, sizeof(s->rule_id));
        s->gen = op.gen;
        strlcpy(s->ticket, op.ticket, sizeof(s->ticket));
        strlcpy(s->control_id, s_control_id, sizeof(s->control_id));
        strlcpy(s->peer_ip, op.peer_ip, sizeof(s->peer_ip));
        s->peer_port = op.peer_port;
        s->phase = 0;
        s->instance = ++s_session_seq;
        if (s->instance == 0) s->instance = ++s_session_seq;
        uint32_t instance = s->instance;
        s->created_ms = now_ms();
        strlcpy(s->target_host, rt->target_host, sizeof(s->target_host));
        s->target_port = rt->target_port;
        s->connect_timeout_ms = rt->connect_timeout_ms;
        strlcpy(s->server_ip, s_node_ip, sizeof(s->server_ip));
        s->server_port = YB_TUNNEL_SERVER_PORT;
        strlcpy(s->tls_name, s_cfg.tls_name, sizeof(s->tls_name));
        strlcpy(s->wifi_prefix, s_cfg.wifi_prefix, sizeof(s->wifi_prefix));
        s->extra_count = s_cfg.extra_count;
        for (int i = 0; i < s_cfg.extra_count && i < 4; i++) {
            strlcpy(s->extra_cidrs[i], s_cfg.extra[i], sizeof(s->extra_cidrs[0]));
        }
        strlcpy(s->sta_ip, s_cfg.sta_ip, sizeof(s->sta_ip));
        rt->connections++;
        unlock();

        if (s_conn_q == NULL || xQueueSend(s_conn_q, &slot, 0) != pdTRUE) {
            lock();
            if (s_sessions[slot].used && s_sessions[slot].instance == instance &&
                strcmp(s_sessions[slot].session_id, op.session_id) == 0) {
                if (rt && rt->connections > 0) rt->connections--;
                memset(&s_sessions[slot], 0, sizeof(s_sessions[slot]));
            }
            unlock();
            strlcpy(err_code, YB_CODE_LOW_RESOURCE, sizeof(err_code));
        } else {
            return true;
        }
    } else {
        unlock();
        if (duplicate) {
            /* duplicate OPEN for same sessionId: never dial twice; ignore */
            return true;
        }
    }

    /* send OPEN_ERROR */
    uint8_t frame[256];
    size_t flen = 0;
    if (yb_build_open_error(op.session_id, err_code, frame, sizeof(frame), &flen) == ESP_OK) {
        if (!send_frame_ctrl(tls, frame, flen)) {
            strlcpy(res->code, YB_CODE_IO_ERROR, sizeof(res->code));
            return true;
        }
    }
    return true;
}

static void apply_rule_result(const yb_rule_result_t *rr)
{
    lock();
    for (int i = 0; i < rr->count; i++) {
        const yb_rule_result_item_t *it = &rr->results[i];
        rule_rt_t *rt = find_rule_locked(it->id);
        if (!rt || !rt->used) continue;
        if (rt->gen != it->gen || !rt->enabled || rt->needs_new_gen || !rt->gen_assigned) {
            continue; /* stale snapshot result for changed/disabled rule */
        }
        bool prefix_ok = true;
        if (rt->subdomain[0] && it->has_public_host) {
            size_t sn = strlen(rt->subdomain);
            if (strncmp(it->public_host, rt->subdomain, sn) != 0 || it->public_host[sn] != '.') {
                prefix_ok = false;
            }
        }
        if (strcmp(it->code, YB_CODE_OK) == 0 && it->has_public_host && prefix_ok) {
            rt->sync_state = RS_ACTIVE;
            rt->has_published_host = true;
            strlcpy(rt->published_host, it->public_host, sizeof(rt->published_host));
            strlcpy(rt->last_code, it->code, sizeof(rt->last_code));
        } else {
            rt->sync_state = RS_REJECTED;
            rt->has_published_host = false;
            rt->published_host[0] = '\0';
            strlcpy(rt->last_code, prefix_ok ? it->code : "PROTOCOL_ERROR", sizeof(rt->last_code));
            strlcpy(rt->last_error, prefix_ok ? it->code : "PROTOCOL_ERROR", sizeof(rt->last_error));
            rt->last_error_time = system_time_now();
        }
    }
    s_acked_rev = rr->rev;
    if (s_state == TS_SYNCING && s_limits.valid) s_state = TS_ONLINE;
    s_connected = true;
    unlock();
}

bool tunnel_client_is_published_host(const char *host)
{
    if (!host || !host[0] || !s_lock || !s_client_ready) return false;
    char want[160];
    strlcpy(want, host, sizeof(want));
    size_t n = strlen(want);
    if (n > 4 && strcasecmp(want + n - 4, ":443") == 0) want[n - 4] = '\0';
    if (!want[0]) return false;
    lock();
    bool found = false;
    for (int i = 0; i < YB_BOARD_MAX_RULES; i++) {
        if (s_rules[i].used && s_rules[i].enabled &&
            s_rules[i].sync_state == RS_ACTIVE && s_rules[i].has_published_host &&
            strcasecmp(s_rules[i].published_host, want) == 0) {
            found = true;
            break;
        }
    }
    unlock();
    return found;
}

/* ------------------------------------------------------------------------- */
/* Outer tunnel state machine                                                */
/* ------------------------------------------------------------------------- */

static uint32_t jitter_pct(uint32_t delay_ms)
{
    uint32_t r = esp_random() % 41; /* 0..40 => -20%..+20% */
    return delay_ms * (80 + r) / 100;
}

static void tunnel_task(void *arg)
{
    (void)arg;
    static const uint32_t backoff_base[] = { 1000, 2000, 4000, 8000, 16000, 32000, 60000 };
    int64_t last_rate_ms = now_ms();
    (void)last_rate_ms;

    for (;;) {
        if (s_stop_requested) {
            vTaskDelay(pdMS_TO_TICKS(200));
            continue;
        }
        bool rules_changed = false, enabled_now = false, review_now = false;
        s_config_dirty = false;
        bool server_changed = reload_config(&rules_changed, &enabled_now, &review_now);
        (void)rules_changed;
        if (server_changed) {
            /* New endpoint/credential/quota settings must re-arm a connection
             * that stopped after a permanent error (for example AUTH_FAILED)
             * and reset the retry backoff. */
            s_auto_retry = true;
            s_backoff_idx = 0;
            s_retry_at_ms = 0;
            s_busy_start_ms = 0;
            s_have_last_code_tls_verify = false;
        }

        if (s_manual_reconnect) {
            /* Conflated single wake-up: repeated clicks during backoff/online
             * cannot queue extra dials, and the tunnel task is the sole dialer. */
            s_manual_reconnect = false;
            s_auto_retry = true;
            s_backoff_idx = 0;
            s_retry_at_ms = 0;
            s_busy_retries = 0;
            s_have_last_code_tls_verify = false;
        }
        if (s_time_ready_flag) {
            s_time_ready_flag = false;
            if (s_have_last_code_tls_verify && s_state == TS_DIALING) {
                s_retry_at_ms = 0;
                s_have_last_code_tls_verify = false;
            }
        }

        if (s_suspended) {
            s_state = TS_DISABLED;
            if (s_connected) {
                lock();
                s_connected = false;
                unlock();
            }
            drop_all_sessions_local("CANCELED");
            vTaskDelay(pdMS_TO_TICKS(100));
            continue;
        }
        if (!s_cfg.enabled) {
            s_state = TS_DISABLED;
            lock();
            for (int i = 0; i < YB_BOARD_MAX_RULES; i++) {
                if (s_rules[i].used) {
                    if (!s_rules[i].enabled) s_rules[i].sync_state = RS_DISABLED;
                    else s_rules[i].sync_state = RS_PAUSED;
                    s_rules[i].gen_assigned = false;
                    s_rules[i].needs_new_gen = true;
                    s_rules[i].has_published_host = false;
                    s_rules[i].published_host[0] = '\0';
                }
            }
            unlock();
            drop_all_sessions_local("CANCELED");
            vTaskDelay(pdMS_TO_TICKS(100));
            continue;
        }

        /* First enable binds once to the current network.  A failed save keeps
         * the mapping paused and requires administrator network review; existing
         * configs with a missing binding never auto-bind. */
        bool unbound = (s_cfg.bound_profile[0] == '\0' || s_cfg.bound_prefix[0] == '\0');
        bool autobind_pending = false;
        lock();
        autobind_pending = s_autobind_pending;
        unlock();
        if (unbound && autobind_pending && !s_cfg.bind_review_required && !s_bind_failed) {
            if (s_net_up && s_cfg.wifi_profile[0] && s_cfg.wifi_prefix[0]) {
                int ab = try_autobind();
                if (ab == AUTOBIND_OK || ab == AUTOBIND_NONE) {
                    lock();
                    s_autobind_pending = false;
                    unlock();
                    s_config_dirty = true;
                    vTaskDelay(pdMS_TO_TICKS(50));
                    continue;
                }
                lock();
                s_autobind_pending = false;
                s_bind_failed = true;
                unlock();
                s_config_dirty = true;
                review_now = true;
            }
            /* Offline first-enable intent stays pending and waits for network. */
        }

        if (review_now) {
            s_state = TS_WAIT_REVIEW;
            lock();
            strlcpy(s_last_code, YB_CODE_NETWORK_REVIEW_REQUIRED, sizeof(s_last_code));
            for (int i = 0; i < YB_BOARD_MAX_RULES; i++) {
                if (s_rules[i].used && s_rules[i].enabled) {
                    s_rules[i].sync_state = RS_PAUSED;
                    s_rules[i].gen_assigned = false;
                }
            }
            unlock();
            drop_all_sessions_local("STALE_AGENT");
            vTaskDelay(pdMS_TO_TICKS(100));
            continue;
        }
        if (s_cfg.wifi_profile[0] && s_cfg.bound_profile[0] &&
            s_cfg.bound_prefix[0] && s_cfg.wifi_prefix[0] &&
            strcmp(s_cfg.bound_profile, s_cfg.wifi_profile) == 0 &&
            strcmp(s_cfg.bound_prefix, s_cfg.wifi_prefix) == 0) {
            /* normal matching binding; clear review code on next successful auth */
        }

        if (!s_net_up) {
            s_state = TS_WAIT_NETWORK;
            lock();
            for (int i = 0; i < YB_BOARD_MAX_RULES; i++) {
                if (s_rules[i].used && s_rules[i].enabled) {
                    s_rules[i].sync_state = RS_OFFLINE;
                    s_rules[i].gen_assigned = false;
                }
            }
            unlock();
            vTaskDelay(pdMS_TO_TICKS(100));
            continue;
        }
        if (s_cfg.wifi_profile[0] == '\0' || s_cfg.wifi_prefix[0] == '\0') {
            s_state = TS_WAIT_NETWORK;
            vTaskDelay(pdMS_TO_TICKS(100));
            continue;
        }
        if (!system_time_is_fresh()) {
            s_state = TS_WAIT_TIME;
            lock();
            for (int i = 0; i < YB_BOARD_MAX_RULES; i++) {
                if (s_rules[i].used && s_rules[i].enabled) {
                    s_rules[i].sync_state = RS_OFFLINE;
                    s_rules[i].gen_assigned = false;
                }
            }
            unlock();
            vTaskDelay(pdMS_TO_TICKS(100));
            continue;
        }

        if (!s_auto_retry) {
            s_state = TS_DISABLED;
            vTaskDelay(pdMS_TO_TICKS(100));
            continue;
        }

        int64_t now = now_ms();
        if (s_retry_at_ms > now) {
            s_state = TS_DIALING;
            vTaskDelay(pdMS_TO_TICKS(100));
            continue;
        }

        s_state = TS_DIALING;
        conn_result_t res;
        lock();
        s_attempt_active = true;
        unlock();
        run_connection(&res);
        lock();
        s_attempt_active = false;
        s_retry_at_ms = 0;
        unlock();

        if (res.code[0]) {
            lock();
            if (strcmp(res.code, "MANUAL_RECONNECT") == 0) {
                s_last_code[0] = '\0';
            } else {
                strlcpy(s_last_code, res.code, sizeof(s_last_code));
            }
            unlock();
        }
        if (strcmp(res.code, "MANUAL_RECONNECT") == 0) {
            /* Online manual reconnect: outer loop consumes the manual flag
             * and immediately starts exactly one new control dial. */
            vTaskDelay(pdMS_TO_TICKS(10));
            continue;
        }
        if (strcmp(res.code, YB_CODE_NETWORK_REVIEW_REQUIRED) == 0) {
            /* wait_review will be picked up on next loop */
            vTaskDelay(pdMS_TO_TICKS(100));
            continue;
        }
        if (res.online_established && res.online_duration_ms >= 60000) {
            s_backoff_idx = 0;
            s_busy_retries = 0;
        }
        if (res.code[0] == '\0') {
            /* connection ended without explicit code (should not happen) */
            strlcpy(res.code, YB_CODE_IO_ERROR, sizeof(res.code));
            lock();
            strlcpy(s_last_code, res.code, sizeof(s_last_code));
            unlock();
        }
        if (res.permanent && !res.device_busy) {
            s_auto_retry = false;
            s_state = TS_DISABLED;
            ESP_LOGW(TAG, "control stopped (manual retry required): %s", res.code);
            syslog_add(ESP_LOG_WARN, "tunnel", "control_stopped", res.code, "", "", -1, res.code);
            vTaskDelay(pdMS_TO_TICKS(100));
            continue;
        }
        if (res.device_busy) {
            now = now_ms();
            if (s_busy_start_ms == 0) s_busy_start_ms = now;
            if (now - s_busy_start_ms < 60000) {
                uint32_t d = jitter_pct(5000);
                s_retry_at_ms = now + d;
                s_busy_retries++;
                ESP_LOGW(TAG, "device busy, retry in %lu ms", (unsigned long)d);
                vTaskDelay(pdMS_TO_TICKS(100));
                continue;
            }
            ESP_LOGW(TAG, "device busy for >60s; check duplicate deviceId");
            s_busy_start_ms = 0;
        }
        if (strcmp(res.code, YB_CODE_TLS_VERIFY_FAILED) == 0) {
            s_retry_at_ms = now_ms() + 5 * 60 * 1000;
            s_have_last_code_tls_verify = true;
            ESP_LOGW(TAG, "TLS verification failed; retry in 5 minutes");
        } else {
            uint32_t base = backoff_base[s_backoff_idx < 7 ? s_backoff_idx : 6];
            if (s_backoff_idx < 6) s_backoff_idx++;
            uint32_t d = jitter_pct(base);
            s_retry_at_ms = now_ms() + d;
            ESP_LOGW(TAG, "control disconnected (%s); retry in %lu ms", res.code, (unsigned long)d);
        }
        syslog_add(ESP_LOG_WARN, "tunnel", "control_disconnected", res.code, "", "", -1, res.code);
        (void)last_rate_ms;
        vTaskDelay(pdMS_TO_TICKS(100));
    }
}

/* Called by the existing one-second system monitor. Skip a busy sample
 * instead of blocking resource checks, and use actual elapsed time. */
void tunnel_client_sample_rates(void)
{
    if (!tunnel_client_is_ready() || xSemaphoreTakeRecursive(s_lock, 0) != pdTRUE) return;
    int64_t now = now_ms();
    if (now <= s_last_rate_ms) {
        unlock();
        return;
    }
    double dt = (double)(now - s_last_rate_ms) / 1000.0;
    double total_up = 0.0, total_down = 0.0;
    for (int i = 0; i < YB_BOARD_MAX_RULES; i++) {
        rule_rt_t *rt = &s_rules[i];
        if (!rt->used) continue;
        uint64_t cu = rt->bytes_up, cd = rt->bytes_down;
        for (int k = 0; k < LIVE_SESSIONS_MAX; k++) {
            session_t *s = &s_sessions[k];
            if (!s->used || s->phase != 2 || !s->relay) continue;
            if (strcmp(s->rule_id, rt->id) != 0) continue;
            uint64_t su = 0, sd = 0;
            tcp_relay_snapshot(s->relay, &su, &sd);
            cu += su;
            cd += sd;
        }
        uint64_t du = cu >= rt->rate_prev_up ? cu - rt->rate_prev_up : 0;
        uint64_t dd = cd >= rt->rate_prev_down ? cd - rt->rate_prev_down : 0;
        rt->rate_up_bps = (double)du / dt;
        rt->rate_down_bps = (double)dd / dt;
        rt->rate_prev_up = cu;
        rt->rate_prev_down = cd;
        total_up += rt->rate_up_bps;
        total_down += rt->rate_down_bps;
    }
    s_rate_up_bps = total_up;
    s_rate_down_bps = total_down;
    s_last_rate_ms = now;
    unlock();
}

/* ------------------------------------------------------------------------- */
/* Event handlers / public API                                               */
/* ------------------------------------------------------------------------- */

static void config_event_handler(void *arg, esp_event_base_t base, int32_t id, void *data)
{
    (void)arg;
    if (base != YB_EVENT) return;
    if (id == YB_EVENT_CONFIG_CHANGED) {
        s_config_dirty = true;
    } else if (id == YB_EVENT_TIME_READY) {
        s_time_ready_flag = true;
    } else if (id == YB_EVENT_NET_STATE) {
        if (data) {
            const bool *up = (const bool *)data;
            tunnel_client_notify_network_event(*up);
        }
    }
}

esp_err_t tunnel_client_init(void)
{
    taskENTER_CRITICAL(&s_init_mux);
    bool busy = s_init_busy;
    if (!busy) s_init_busy = true;
    taskEXIT_CRITICAL(&s_init_mux);
    if (busy) return ESP_ERR_INVALID_STATE;
    if (s_client_ready) {
        taskENTER_CRITICAL(&s_init_mux);
        s_init_busy = false;
        taskEXIT_CRITICAL(&s_init_mux);
        return ESP_OK;
    }

    esp_event_handler_instance_t ev_inst = NULL;
    esp_err_t ret = ESP_ERR_NO_MEM;
    s_init_error[0] = '\0';
    s_lock = xSemaphoreCreateRecursiveMutex();
    if (!s_lock) goto fail;
    s_conn_q = xQueueCreate(LIVE_SESSIONS_MAX, sizeof(int));
    if (!s_conn_q) goto fail;
    s_ctrl_evq = xQueueCreate(CTRL_EVT_Q_LEN, sizeof(ctrl_ev_t));
    if (!s_ctrl_evq) goto fail;
    for (int i = 0; i < DNS_SLOTS; i++) {
        s_dns_slots[i].done = xSemaphoreCreateBinary();
        if (!s_dns_slots[i].done) goto fail;
        s_dns_slots[i].busy = false;
    }
    memset(&s_cfg, 0, sizeof(s_cfg));
    s_cfg_loaded = false;
    s_autobind_pending = false;
    s_bind_failed = false;
    s_config_dirty = true;
    s_rules_dirty = true;
    s_state = TS_DISABLED;
    s_last_code[0] = '\0';
    if (esp_event_handler_instance_register(YB_EVENT, ESP_EVENT_ANY_ID, config_event_handler,
                                             NULL, &ev_inst) != ESP_OK) {
        ev_inst = NULL;
        goto fail;
    }
    for (int i = 0; i < YB_BOARD_MAX_DATA_HANDSHAKES; i++) {
        if (xTaskCreate(handshake_worker_task, "yb_hs", 7168, NULL, 6, &s_hs_tasks[i]) != pdPASS) {
            s_hs_tasks[i] = NULL;
            goto fail;
        }
    }
    s_last_rate_ms = now_ms();
    if (xTaskCreate(tunnel_task, "tunnel", 9216, NULL, 5, &s_task) != pdPASS) {
        s_task = NULL;
        goto fail;
    }
    s_client_ready = true;
    taskENTER_CRITICAL(&s_init_mux);
    s_init_busy = false;
    taskEXIT_CRITICAL(&s_init_mux);
    return ESP_OK;

fail:
    /* Reclaim every partially allocated handle and leave the component in a
     * clean uninitialized state so a later retry can succeed. */
    if (s_task) { vTaskDelete(s_task); s_task = NULL; }
    for (int i = 0; i < YB_BOARD_MAX_DATA_HANDSHAKES; i++) {
        if (s_hs_tasks[i]) { vTaskDelete(s_hs_tasks[i]); s_hs_tasks[i] = NULL; }
    }
    if (ev_inst) esp_event_handler_instance_unregister(YB_EVENT, ESP_EVENT_ANY_ID, ev_inst);
    if (s_conn_q) { vQueueDelete(s_conn_q); s_conn_q = NULL; }
    if (s_ctrl_evq) { vQueueDelete(s_ctrl_evq); s_ctrl_evq = NULL; }
    for (int i = 0; i < DNS_SLOTS; i++) {
        if (s_dns_slots[i].done) { vSemaphoreDelete(s_dns_slots[i].done); s_dns_slots[i].done = NULL; }
        s_dns_slots[i].busy = false;
    }
    if (s_lock) { vSemaphoreDelete(s_lock); s_lock = NULL; }
    s_client_ready = false;
    strlcpy(s_init_error, "LOW_RESOURCE", sizeof(s_init_error));
    ESP_LOGE(TAG, "tunnel init failed: critical queue/task allocation failed");
    syslog_add(ESP_LOG_ERROR, "tunnel", "init_failed", "LOW_RESOURCE", "", "", -1, NULL);
    taskENTER_CRITICAL(&s_init_mux);
    s_init_busy = false;
    taskEXIT_CRITICAL(&s_init_mux);
    return ret;
}

void tunnel_client_add_stack_metrics(cJSON *out)
{
    /* Only successfully published worker handles live until reboot. */
    if (!out || !tunnel_client_is_ready()) return;
    lock();
    uint32_t relay_min = s_closed_relay_min;
    unlock();
    if (relay_min != UINT32_MAX) cJSON_AddNumberToObject(out, "relay_closed", relay_min);
    cJSON_AddNumberToObject(out, "tunnel", uxTaskGetStackHighWaterMark(s_task));
    for (int i = 0; i < YB_BOARD_MAX_DATA_HANDSHAKES; i++) {
        char name[16];
        snprintf(name, sizeof(name), "yb_hs_%d", i + 1);
        cJSON_AddNumberToObject(out, name, uxTaskGetStackHighWaterMark(s_hs_tasks[i]));
    }
}

bool tunnel_client_is_ready(void)
{
    return s_client_ready && s_task != NULL && s_lock != NULL;
}

void tunnel_client_set_wifi_provider(tunnel_wifi_info_fn fn, void *arg)
{
    s_wifi_provider = fn;
    s_wifi_arg = arg;
}

void tunnel_client_notify_network_event(bool up)
{
    if (!s_lock || !s_client_ready) {
        s_config_dirty = true;
        return;
    }
    lock();
    bool was = s_net_up;
    s_net_up = up;
    if (up) {
        s_net_gen++;
        /* a recovered network wakes the backoff timer once */
        s_retry_at_ms = 0;
    } else if (was) {
        s_net_gen++;
    }
    unlock();
    s_config_dirty = true;
    if (!up) {
        drop_all_sessions_local(YB_CODE_IO_ERROR);
    }
}

void tunnel_client_notify_config_changed(void)
{
    s_config_dirty = true;
}

void tunnel_client_notify_time_event(bool ready)
{
    if (ready) s_time_ready_flag = true;
}

tunnel_reconnect_result_t tunnel_client_manual_reconnect_ex(int *sessions_affected)
{
    if (sessions_affected) *sessions_affected = 0;
    if (!s_lock || !s_client_ready) return TUNNEL_RECONNECT_DISABLED;
    lock();
    bool enabled = s_cfg.enabled;
    bool suspended = s_suspended;
    bool review = effective_review_required_locked(&s_cfg) || s_state == TS_WAIT_REVIEW;
    if (!enabled || suspended || s_stop_requested) {
        unlock();
        return TUNNEL_RECONNECT_DISABLED;
    }
    if (review) {
        /* Never clear the pause reason or bypass administrator network review. */
        unlock();
        return TUNNEL_RECONNECT_WAIT_REVIEW;
    }
    if (s_manual_reconnect) {
        /* A previous click already scheduled the single coalesced retry. */
        unlock();
        return TUNNEL_RECONNECT_ALREADY_IN_PROGRESS;
    }
    if (s_attempt_active && !s_connected) {
        /* A dial/authenticate is already running on the single control task. */
        unlock();
        return TUNNEL_RECONNECT_ALREADY_IN_PROGRESS;
    }
    if (s_connected) {
        int n = 0;
        for (int i = 0; i < LIVE_SESSIONS_MAX; i++) {
            if (s_sessions[i].used) n++;
        }
        if (sessions_affected) *sessions_affected = n;
    }
    s_manual_reconnect = true;
    unlock();
    return TUNNEL_RECONNECT_TRIGGERED;
}

bool tunnel_client_manual_reconnect(void)
{
    return tunnel_client_manual_reconnect_ex(NULL) == TUNNEL_RECONNECT_TRIGGERED;
}

void tunnel_client_request_heartbeat(void)
{
    s_ping_now = true;
}

void tunnel_client_set_suspended(bool suspended)
{
    s_suspended = suspended;
    if (!suspended) {
        s_manual_reconnect = true;
        s_config_dirty = true;
    }
}

int tunnel_client_active_session_count(void)
{
    int n = 0;
    if (!s_lock) return 0;
    lock();
    for (int i = 0; i < LIVE_SESSIONS_MAX; i++) {
        /* Closing/cancelled sockets still occupy resources until reclaimed. */
        if (s_sessions[i].used && s_sessions[i].phase == 2) n++;
    }
    unlock();
    return n;
}

int tunnel_client_pending_session_count(void)
{
    int n = 0;
    if (!s_lock) return 0;
    lock();
    for (int i = 0; i < LIVE_SESSIONS_MAX; i++) {
        if (s_sessions[i].used && s_sessions[i].phase != 2) n++;
    }
    unlock();
    return n;
}

static void add_iso_or_null(cJSON *o, const char *key, time_t t)
{
    char iso[24] = {0};
    if (t > 0) system_time_format_iso(t, iso, sizeof(iso));
    if (iso[0]) cJSON_AddStringToObject(o, key, iso);
    else cJSON_AddNullToObject(o, key);
}

cJSON *tunnel_client_status_json(void)
{
    cJSON *o = cJSON_CreateObject();
    if (!o) return NULL;
    if (!s_client_ready || !s_lock) {
        cJSON_AddStringToObject(o, "state", "disabled");
        cJSON_AddStringToObject(o, "lastCode",
                                s_init_error[0] ? s_init_error : "LOW_RESOURCE");
        cJSON_AddNullToObject(o, "lastConnectedAt");
        cJSON_AddNullToObject(o, "heartbeatRttMs");
        cJSON_AddNumberToObject(o, "retryInSec", 0);
        cJSON_AddNumberToObject(o, "desiredRev", 0);
        cJSON_AddNumberToObject(o, "ackedRev", 0);
        cJSON_AddNumberToObject(o, "activeRules", 0);
        cJSON_AddNumberToObject(o, "activeSessions", 0);
        cJSON_AddNumberToObject(o, "pendingSessions", 0);
        cJSON_AddNullToObject(o, "effectiveLimits");
        cJSON_AddBoolToObject(o, "networkReviewRequired", false);
        return o;
    }
    lock();
    tunnel_state_t st = s_state;
    char last_code[32];
    strlcpy(last_code, s_last_code, sizeof(last_code));
    int64_t retry_at = s_retry_at_ms;
    bool review = effective_review_required_locked(&s_cfg);
    bool limits_valid = s_limits.valid;
    yb_limits_t limits = s_limits.limits;
    int64_t hb_rtt = s_heartbeat_rtt_ms;
    uint32_t desired = s_desired_rev, acked = s_acked_rev;
    int active_rules = 0;
    for (int i = 0; i < YB_BOARD_MAX_RULES; i++) {
        if (s_rules[i].used && s_rules[i].enabled && s_rules[i].sync_state == RS_ACTIVE) active_rules++;
    }
    int active_sessions = 0, pending_sessions = 0;
    for (int i = 0; i < LIVE_SESSIONS_MAX; i++) {
        if (!s_sessions[i].used) continue;
        if (s_sessions[i].phase == 2) active_sessions++;
        else pending_sessions++;
    }
    time_t last_connected = (time_t)s_last_connected_wall;
    unlock();

    cJSON_AddStringToObject(o, "state", state_name(st));
    if (last_code[0]) cJSON_AddStringToObject(o, "lastCode", last_code);
    else cJSON_AddNullToObject(o, "lastCode");
    add_iso_or_null(o, "lastConnectedAt", last_connected);
    if (hb_rtt >= 0) cJSON_AddNumberToObject(o, "heartbeatRttMs", (double)hb_rtt);
    else cJSON_AddNullToObject(o, "heartbeatRttMs");
    int64_t now = now_ms();
    if (retry_at > now) {
        cJSON_AddNumberToObject(o, "retryInSec", (double)((retry_at - now + 999) / 1000));
    } else {
        cJSON_AddNumberToObject(o, "retryInSec", 0);
    }
    cJSON_AddNumberToObject(o, "desiredRev", desired);
    cJSON_AddNumberToObject(o, "ackedRev", acked);
    cJSON_AddNumberToObject(o, "activeRules", active_rules);
    cJSON_AddNumberToObject(o, "activeSessions", active_sessions);
    cJSON_AddNumberToObject(o, "pendingSessions", pending_sessions);
    char device_id[17] = {0};
    if (config_store_tunnel_id(device_id) == ESP_OK) cJSON_AddStringToObject(o, "deviceId", device_id);
    else cJSON_AddNullToObject(o, "deviceId");
    if (limits_valid) {
        cJSON *lim = cJSON_CreateObject();
        build_limits_json(&limits, lim);
        cJSON_AddItemToObject(o, "effectiveLimits", lim);
    } else {
        cJSON_AddNullToObject(o, "effectiveLimits");
    }
    cJSON_AddBoolToObject(o, "networkReviewRequired", review);
    return o;
}

cJSON *tunnel_client_stats_json(void)
{
    cJSON *o = cJSON_CreateObject();
    if (!o) return NULL;
    uint64_t total_up = 0, total_down = 0, total_conn = 0, total_fail = 0;
    double rate_up = 0, rate_down = 0;
    int active_sessions = 0, pending_sessions = 0;
    node_sample_t ns;
    memset(&ns, 0, sizeof(ns));
    cJSON *rules = cJSON_CreateArray();
    if (!rules) {
        cJSON_Delete(o);
        return NULL;
    }
    if (!s_client_ready || !s_lock) {
        cJSON *totals = cJSON_CreateObject();
        cJSON_AddNumberToObject(totals, "connections", 0);
        cJSON_AddNumberToObject(totals, "failures", 0);
        cJSON_AddStringToObject(totals, "bytesUp", "0");
        cJSON_AddStringToObject(totals, "bytesDown", "0");
        cJSON_AddNumberToObject(totals, "rateUpBps", 0);
        cJSON_AddNumberToObject(totals, "rateDownBps", 0);
        cJSON_AddNumberToObject(totals, "activeSessions", 0);
        cJSON_AddNumberToObject(totals, "pendingSessions", 0);
        cJSON_AddItemToObject(o, "totals", totals);
        cJSON_AddItemToObject(o, "rules", rules);
        cJSON_AddNullToObject(o, "nodeSample");
        return o;
    }
    lock();
    rate_up = s_rate_up_bps;
    rate_down = s_rate_down_bps;
    for (int i = 0; i < YB_BOARD_MAX_RULES; i++) {
        rule_rt_t *rt = &s_rules[i];
        if (!rt->used) continue;
        uint64_t bu = 0, bd = 0;
        rule_total_bytes_locked(rt, &bu, &bd);
        total_conn += rt->connections;
        total_fail += rt->failures;
        total_up += bu;
        total_down += bd;
        cJSON *r = cJSON_CreateObject();
        if (r) {
            cJSON_AddStringToObject(r, "id", rt->id);
            cJSON_AddNumberToObject(r, "connections", (double)rt->connections);
            cJSON_AddNumberToObject(r, "failures", (double)rt->failures);
            char b1[32], b2[32];
            snprintf(b1, sizeof(b1), "%llu", (unsigned long long)bu);
            snprintf(b2, sizeof(b2), "%llu", (unsigned long long)bd);
            cJSON_AddStringToObject(r, "bytesUp", b1);
            cJSON_AddStringToObject(r, "bytesDown", b2);
            cJSON_AddNumberToObject(r, "rateUpBps", rt->rate_up_bps);
            cJSON_AddNumberToObject(r, "rateDownBps", rt->rate_down_bps);
            if (rt->last_error[0]) cJSON_AddStringToObject(r, "lastError", rt->last_error);
            else cJSON_AddNullToObject(r, "lastError");
            add_iso_or_null(r, "lastErrorAt", rt->last_error_time);
            cJSON_AddItemToArray(rules, r);
        }
    }
    for (int i = 0; i < LIVE_SESSIONS_MAX; i++) {
        if (!s_sessions[i].used) continue;
        if (s_sessions[i].phase == 2) active_sessions++;
        else pending_sessions++;
    }
    ns = s_node_sample;
    unlock();

    cJSON *totals = cJSON_CreateObject();
    cJSON_AddNumberToObject(totals, "connections", (double)total_conn);
    cJSON_AddNumberToObject(totals, "failures", (double)total_fail);
    char upbuf[32], downbuf[32];
    snprintf(upbuf, sizeof(upbuf), "%llu", (unsigned long long)total_up);
    snprintf(downbuf, sizeof(downbuf), "%llu", (unsigned long long)total_down);
    cJSON_AddStringToObject(totals, "bytesUp", upbuf);
    cJSON_AddStringToObject(totals, "bytesDown", downbuf);
    cJSON_AddNumberToObject(totals, "rateUpBps", rate_up);
    cJSON_AddNumberToObject(totals, "rateDownBps", rate_down);
    cJSON_AddNumberToObject(totals, "activeSessions", active_sessions);
    cJSON_AddNumberToObject(totals, "pendingSessions", pending_sessions);
    cJSON_AddItemToObject(o, "totals", totals);
    cJSON_AddItemToObject(o, "rules", rules);

    if (ns.valid) {
        cJSON *node = cJSON_CreateObject();
        int64_t age_ms = now_ms() - ns.recv_ms;
        if (age_ms < 0) age_ms = 0;
        cJSON_AddNumberToObject(node, "ageSec", (double)(age_ms / 1000));
        cJSON_AddBoolToObject(node, "stale", age_ms > 30000);
        cJSON_AddNumberToObject(node, "seq", ns.stats.seq);
        cJSON_AddNumberToObject(node, "queued", ns.stats.queued);
        cJSON_AddNumberToObject(node, "pending", ns.stats.pending);
        cJSON_AddNumberToObject(node, "active", ns.stats.active);
        cJSON_AddNumberToObject(node, "queueTimeouts", ns.stats.queue_timeouts);
        cJSON_AddNumberToObject(node, "quotaDrops", ns.stats.quota_drops);
        cJSON_AddNumberToObject(node, "aclDrops", ns.stats.acl_drops);
        cJSON_AddNumberToObject(node, "pairTimeouts", ns.stats.pair_timeouts);
        cJSON_AddNumberToObject(node, "receivedAtUptimeMs", (double)ns.recv_ms);
        cJSON_AddItemToObject(o, "nodeSample", node);
    } else {
        cJSON_AddNullToObject(o, "nodeSample");
    }
    return o;
}

cJSON *tunnel_client_sessions_json(void)
{
    cJSON *arr = cJSON_CreateArray();
    if (!arr) return NULL;
    if (!s_client_ready || !s_lock) return arr;
    lock();
    for (int i = 0; i < LIVE_SESSIONS_MAX; i++) {
        session_t *s = &s_sessions[i];
        if (!s->used) continue;
        cJSON *o = cJSON_CreateObject();
        if (!o) continue;
        cJSON_AddStringToObject(o, "id", s->session_id);
        cJSON_AddStringToObject(o, "ruleId", s->rule_id);
        cJSON_AddNumberToObject(o, "gen", s->gen);
        cJSON_AddStringToObject(o, "controlId", s->control_id);
        cJSON_AddStringToObject(o, "peerIp", s->peer_ip);
        cJSON_AddNumberToObject(o, "peerPort", s->peer_port);
        cJSON_AddStringToObject(o, "state", s->phase == 2 ? "active" : "pending");
        cJSON_AddStringToObject(o, "phase", s->phase == 2 ? "forwarding" : "dialing");
        cJSON_AddNumberToObject(o, "durationMs", (double)(now_ms() - s->created_ms));
        uint64_t bu = 0, bd = 0;
        if (s->phase == 2 && s->relay) tcp_relay_snapshot(s->relay, &bu, &bd);
        char b1[32], b2[32];
        snprintf(b1, sizeof(b1), "%llu", (unsigned long long)bu);
        snprintf(b2, sizeof(b2), "%llu", (unsigned long long)bd);
        cJSON_AddStringToObject(o, "bytesUp", b1);
        cJSON_AddStringToObject(o, "bytesDown", b2);
        cJSON_AddItemToArray(arr, o);
    }
    unlock();
    return arr;
}

bool tunnel_client_disconnect_session(const char *session_id)
{
    if (!session_id || !s_lock || !s_client_ready) return false;
    bool found = false;
    lock();
    for (int i = 0; i < LIVE_SESSIONS_MAX; i++) {
        session_t *s = &s_sessions[i];
        if (!s->used || strcmp(s->session_id, session_id) != 0) continue;
        found = true;
        s->cancelled = true;
        strlcpy(s->cancel_code, "CANCELED", sizeof(s->cancel_code));
        if (s->relay) tcp_relay_cancel(s->relay, "CANCELED");
        if (s->control_id[0]) {
            ctrl_ev_t ev = {0};
            ev.type = 2;
            strlcpy(ev.control_id, s->control_id, sizeof(ev.control_id));
            strlcpy(ev.session_id, s->session_id, sizeof(ev.session_id));
            strlcpy(ev.code, "CANCELED", sizeof(ev.code));
            if (s_ctrl_evq) xQueueSend(s_ctrl_evq, &ev, 0);
        }
        break;
    }
    unlock();
    return found;
}

static const char *target_state_name(int st)
{
    switch (st) {
    case 1: return "reachable";
    case 2: return "unreachable";
    default: return "unknown";
    }
}

static void enrich_rule_json(cJSON *out, const cJSON *rule, const rule_rt_t *rt,
                             const cfg_cache_t *cfg, bool have_rt)
{
    (void)cfg;
    char published[254] = {0};
    bool has_published = false;
    cJSON *https_addr = NULL;
    if (have_rt) {
        lock();
        const char *ss = sync_state_name(rt->sync_state);
        if (!rt->enabled) ss = "disabled";
        else if (!cfg->enabled) ss = "paused";
        cJSON_AddStringToObject(out, "syncState", ss);
        has_published = rt->has_published_host;
        if (has_published) strlcpy(published, rt->published_host, sizeof(published));
        cJSON_AddStringToObject(out, "targetState", target_state_name(rt->target_state));
        add_iso_or_null(out, "targetCheckedAt", rt->target_checked_wall);
        if (rt->last_code[0]) cJSON_AddStringToObject(out, "lastCode", rt->last_code);
        else cJSON_AddNullToObject(out, "lastCode");
        cJSON_AddNumberToObject(out, "gen", rt->gen);
        unlock();
    } else {
        const cJSON *en = cJSON_GetObjectItemCaseSensitive(rule, "enabled");
        cJSON_AddStringToObject(out, "syncState", cJSON_IsTrue(en)
                                                     ? (cfg->enabled ? "offline" : "paused")
                                                     : "disabled");
        cJSON_AddStringToObject(out, "targetState", "unknown");
        cJSON_AddNullToObject(out, "targetCheckedAt");
        cJSON_AddNullToObject(out, "lastCode");
    }
    cJSON_AddStringToObject(out, "effectivePublicHost", has_published ? published : "");
    if (has_published) {
        char url[280];
        snprintf(url, sizeof(url), "https://%s", published);
        https_addr = cJSON_CreateString(url);
    }
    cJSON_AddItemToObject(out, "httpsAddress", https_addr ? https_addr : cJSON_CreateNull());
    /* Full public host is only exposed after a successful Go RULE_RESULT. */
    if (has_published) cJSON_AddStringToObject(out, "publishedHost", published);
    else cJSON_AddNullToObject(out, "publishedHost");
}

cJSON *tunnel_client_rules_view(void)
{
    cJSON *snap = config_store_get_snapshot();
    if (!snap) return NULL;
    const cJSON *rules = cJSON_GetObjectItemCaseSensitive(snap, "rules");
    bool have_lock = s_client_ready && s_lock != NULL;
    cfg_cache_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    if (have_lock) {
        lock();
        cfg = s_cfg;
        unlock();
    }
    cJSON *arr = cJSON_CreateArray();
    if (!arr) {
        cJSON_Delete(snap);
        return NULL;
    }
    for (const cJSON *r = rules ? rules->child : NULL; r; r = r->next) {
        cJSON *item = cJSON_Duplicate(r, true);
        if (!item) continue;
        const cJSON *id = cJSON_GetObjectItemCaseSensitive(r, "id");
        rule_rt_t *rt = NULL;
        if (have_lock && id && cJSON_IsString(id)) {
            lock();
            rt = find_rule_locked(id->valuestring);
            if (rt) {
                /* run enrichment while locked: enrich also locks (recursive) */
                unlock();
                enrich_rule_json(item, r, rt, &cfg, true);
                cJSON_AddItemToArray(arr, item);
                continue;
            }
            unlock();
        }
        enrich_rule_json(item, r, NULL, &cfg, false);
        cJSON_AddItemToArray(arr, item);
    }
    cJSON_Delete(snap);
    return arr;
}

cJSON *tunnel_client_rule_view(const char *id)
{
    cJSON *all = tunnel_client_rules_view();
    if (!all) return NULL;
    cJSON *found = NULL;
    for (cJSON *it = all->child; it; it = it->next) {
        const cJSON *jid = cJSON_GetObjectItemCaseSensitive(it, "id");
        if (jid && cJSON_IsString(jid) && strcmp(jid->valuestring, id) == 0) {
            found = cJSON_Duplicate(it, true);
            break;
        }
    }
    cJSON_Delete(all);
    return found;
}

bool tunnel_client_rule_retry(const char *id, char *code, size_t code_sz,
                              char *msg, size_t msg_sz)
{
    if (code && code_sz) code[0] = '\0';
    if (msg && msg_sz) msg[0] = '\0';
    if (!id) return false;
    if (!s_lock || !s_client_ready) {
        if (code && code_sz) strlcpy(code, "LOW_RESOURCE", code_sz);
        if (msg && msg_sz) strlcpy(msg, "穿透组件未就绪", msg_sz);
        return false;
    }
    lock();
    rule_rt_t *rt = find_rule_locked(id);
    if (!rt || !rt->used) {
        unlock();
        if (code && code_sz) strlcpy(code, "NOT_FOUND", code_sz);
        if (msg && msg_sz) strlcpy(msg, "规则不存在", msg_sz);
        return false;
    }
    if (!rt->enabled) {
        unlock();
        if (code && code_sz) strlcpy(code, "INVALID_STATE", code_sz);
        if (msg && msg_sz) strlcpy(msg, "停用的规则不能重试", msg_sz);
        return false;
    }
    rt->needs_new_gen = true;
    rt->sync_state = RS_PENDING;
    rt->has_published_host = false;
    rt->published_host[0] = '\0';
    rt->last_code[0] = '\0';
    unlock();
    s_config_dirty = true;
    return true;
}

void tunnel_client_rule_probe_update(const char *id, const char *target_host,
                                     int target_port, bool reachable, const char *code)
{
    if (!id || !s_lock || !s_client_ready) return;
    lock();
    rule_rt_t *rt = find_rule_locked(id);
    if (rt && strcmp(rt->target_host, target_host ? target_host : "") == 0 &&
        rt->target_port == (uint16_t)target_port) {
        rt->target_state = reachable ? 1 : 2;
        rt->target_checked_wall = system_time_now();
        if (!reachable && code && code[0]) {
            strlcpy(rt->last_error, code, sizeof(rt->last_error));
            rt->last_error_time = rt->target_checked_wall;
        }
    }
    unlock();
}

/* ------------------------------------------------------------------------- */
/* Candidate server probe (PROBE)                                            */
/* ------------------------------------------------------------------------- */

cJSON *tunnel_client_probe_server(const char *host, int port, const char *tls_name,
                                  const char *device_id, const char *token,
                                  int max_sessions, bool *ok,
                                  char *code, size_t code_sz,
                                  char *msg, size_t msg_sz)
{
    (void)host;
    (void)port;
    (void)tls_name;
    (void)device_id;
    if (ok) *ok = false;
    if (code && code_sz) code[0] = '\0';
    if (msg && msg_sz) msg[0] = '\0';
    cJSON *res = cJSON_CreateObject();
    if (!res) return NULL;
    cJSON *steps = cJSON_AddObjectToObject(res, "steps");
    int64_t t_total = now_ms();
    if (!s_client_ready || !s_lock) {
        if (code && code_sz) strlcpy(code, "LOW_RESOURCE", code_sz);
        if (msg && msg_sz) strlcpy(msg, "穿透组件未就绪", msg_sz);
        cJSON_AddBoolToObject(res, "ok", false);
        cJSON_AddStringToObject(res, "code", "LOW_RESOURCE");
        return res;
    }
    /* Probe shares the fixed endpoint and firmware device id with runtime. */
    host = YB_TUNNEL_SERVER_HOST;
    port = (int)YB_TUNNEL_SERVER_PORT;
    tls_name = YB_TUNNEL_SERVER_TLS_NAME;
    char identity_id[17] = {0};
    if (config_store_tunnel_id(identity_id) != ESP_OK) {
        if (code && code_sz) strlcpy(code, "IDENTITY_UNAVAILABLE", code_sz);
        if (msg && msg_sz) strlcpy(msg, "设备身份读取失败", msg_sz);
        cJSON_AddBoolToObject(res, "ok", false);
        cJSON_AddStringToObject(res, "code", "IDENTITY_UNAVAILABLE");
        return res;
    }
    device_id = identity_id;

    /* DNS */
    char addrs[DNS_MAX_ADDRS][16];
    int addr_count = 0;
    int64_t t0 = now_ms();
    bool resolved;
    if (yb_valid_ipv4(host)) {
        strlcpy(addrs[0], host, 16);
        addr_count = 1;
        resolved = true;
    } else {
        resolved = resolve_ipv4(host, 3000, addrs, DNS_MAX_ADDRS, &addr_count);
    }
    int64_t dns_ms = now_ms() - t0;
    cJSON_AddNumberToObject(steps, "dnsMs", (double)dns_ms);
    if (!resolved || addr_count < 1) {
        if (code && code_sz) strlcpy(code, YB_CODE_DNS_FAILED, code_sz);
        if (msg && msg_sz) strlcpy(msg, "DNS 解析失败或超时", msg_sz);
        cJSON_AddBoolToObject(res, "ok", false);
        cJSON_AddStringToObject(res, "code", YB_CODE_DNS_FAILED);
        return res;
    }

    /* TCP */
    t0 = now_ms();
    char cbuf[32] = {0};
    int probe_fd = -1;
    if (!connect_tcp_target(addrs[0], (uint16_t)port, 5000, cbuf, &probe_fd)) {
        int64_t tcp_ms = now_ms() - t0;
        cJSON_AddNumberToObject(steps, "tcpMs", (double)tcp_ms);
        if (code && code_sz) strlcpy(code, cbuf[0] ? cbuf : YB_CODE_IO_ERROR, code_sz);
        if (msg && msg_sz) strlcpy(msg, "无法连接服务器接入端口", msg_sz);
        cJSON_AddBoolToObject(res, "ok", false);
        cJSON_AddStringToObject(res, "code", code && code[0] ? code : YB_CODE_IO_ERROR);
        return res;
    }
    int64_t tcp_ms = now_ms() - t0;
    cJSON_AddNumberToObject(steps, "tcpMs", (double)tcp_ms);

    /* TLS (TCP + TLS share the 5 s control-connection budget) */
    t0 = now_ms();
    char tls_err[32] = {0};
    int tls_budget = 5000 - (int)tcp_ms;
    if (tls_budget < 500) tls_budget = 500;
    esp_tls_t *tls = tls_connect_numeric(addrs[0], (uint16_t)port, tls_name, tls_budget, false, false, tls_err);
    int64_t tls_ms = now_ms() - t0;
    cJSON_AddNumberToObject(steps, "tlsMs", (double)tls_ms);
    if (!tls) {
        shutdown(probe_fd, SHUT_RDWR);
        close(probe_fd);
        if (code && code_sz) strlcpy(code, tls_err[0] ? tls_err : YB_CODE_TLS_VERIFY_FAILED, code_sz);
        if (msg && msg_sz) strlcpy(msg, "TLS 握手或证书校验失败", msg_sz);
        cJSON_AddBoolToObject(res, "ok", false);
        cJSON_AddStringToObject(res, "code", tls_err[0] ? tls_err : YB_CODE_TLS_VERIFY_FAILED);
        return res;
    }
    /* close the plain tcp socket we used to measure TCP */
    shutdown(probe_fd, SHUT_RDWR);
    close(probe_fd);

    /* PROBE */
    t0 = now_ms();
    uint32_t req = 1;
    const size_t frame_cap = YB_JSON_SMALL_MAX + 1;
    uint8_t *frame = ctrl_calloc(1, frame_cap);
    if (!frame) {
        esp_tls_conn_destroy(tls);
        if (code && code_sz) strlcpy(code, YB_CODE_LOW_RESOURCE, code_sz);
        if (msg && msg_sz) strlcpy(msg, "内存不足，无法构造 PROBE", msg_sz);
        cJSON_AddBoolToObject(res, "ok", false);
        cJSON_AddStringToObject(res, "code", YB_CODE_LOW_RESOURCE);
        return res;
    }
    size_t flen = 0;
    const esp_app_desc_t *desc = esp_app_get_description();
    int cap_sessions = max_sessions > 0 ? max_sessions : YB_BOARD_MAX_SESSIONS;
    if (cap_sessions > YB_BOARD_MAX_SESSIONS) cap_sessions = YB_BOARD_MAX_SESSIONS;
    int cap_pending = cap_sessions >= 2 ? 2 : 1;
    if (yb_build_probe(req, device_id, token, desc ? desc->version : "0.0.0",
                       YB_BOARD_MAX_ENABLED_RULES, cap_sessions, cap_pending,
                       frame, frame_cap, &flen) != ESP_OK) {
        free(frame);
        esp_tls_conn_destroy(tls);
        if (code && code_sz) strlcpy(code, "INVALID_ARG", code_sz);
        if (msg && msg_sz) strlcpy(msg, "构造 PROBE 失败", msg_sz);
        cJSON_AddBoolToObject(res, "ok", false);
        cJSON_AddStringToObject(res, "code", "INVALID_ARG");
        return res;
    }
    int64_t auth_deadline = now_ms() + 3000;
    bool sent = tls_write_all_deadline(tls, frame, flen, auth_deadline);
    char err_code[32] = {0};
    cJSON *limits_out = NULL;
    if (sent) {
        uint8_t hdr_buf[YB_HEADER_SIZE];
        int rr = tls_read_exact_deadline(tls, hdr_buf, sizeof(hdr_buf), auth_deadline, NULL);
        yb_header_t hdr;
        if (rr == 0 && yb_frame_decode_header(hdr_buf, &hdr) == YB_FRAME_OK &&
            yb_type_valid_from_server(hdr.type) && yb_type_is_json(hdr.type) &&
            hdr.length <= YB_JSON_SMALL_MAX && hdr.request_id == req) {
            char *body = (char *)frame; /* PROBE write completed */
            rr = tls_read_exact_deadline(tls, (uint8_t *)body, hdr.length, auth_deadline, NULL);
            if (rr == 0) {
                body[hdr.length] = '\0';
                if (hdr.type == YB_MSG_PROBE_OK) {
                    yb_limits_t lim;
                    if (yb_parse_probe_ok(body, hdr.length, &lim)) {
                        limits_out = cJSON_CreateObject();
                        build_limits_json(&lim, limits_out);
                    } else {
                        strlcpy(err_code, YB_CODE_PROTOCOL_ERROR, sizeof(err_code));
                    }
                } else if (hdr.type == YB_MSG_ERROR) {
                    yb_error_t err;
                    if (yb_parse_error(body, hdr.length, &err)) strlcpy(err_code, err.code, sizeof(err_code));
                    else strlcpy(err_code, YB_CODE_PROTOCOL_ERROR, sizeof(err_code));
                } else {
                    strlcpy(err_code, YB_CODE_PROTOCOL_ERROR, sizeof(err_code));
                }
            }
        }
        if (!err_code[0] && !limits_out) {
            strlcpy(err_code, YB_CODE_IO_ERROR, sizeof(err_code));
        }
    } else {
        strlcpy(err_code, YB_CODE_IO_ERROR, sizeof(err_code));
    }
    int64_t auth_ms = now_ms() - t0;
    cJSON_AddNumberToObject(steps, "authMs", (double)auth_ms);
    free(frame);
    esp_tls_conn_destroy(tls);

    if (!limits_out) {
        if (code && code_sz) strlcpy(code, err_code[0] ? err_code : YB_CODE_IO_ERROR, code_sz);
        if (msg && msg_sz) strlcpy(msg, "PROBE 鉴权失败", msg_sz);
        cJSON_AddBoolToObject(res, "ok", false);
        cJSON_AddStringToObject(res, "code", err_code[0] ? err_code : YB_CODE_IO_ERROR);
        return res;
    }
    cJSON_AddNumberToObject(steps, "totalMs", (double)(now_ms() - t_total));
    cJSON_AddItemToObject(res, "limits", limits_out);
    cJSON_AddBoolToObject(res, "ok", true);
    if (ok) *ok = true;
    if (code && code_sz) strlcpy(code, YB_CODE_OK, code_sz);
    return res;
}
