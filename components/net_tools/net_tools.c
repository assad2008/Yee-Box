#include "net_tools.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "freertos/semphr.h"
#include "esp_attr.h"
#include "esp_log.h"
#include "esp_timer.h"
#include "esp_tls.h"
#include "esp_tls_errors.h"
#include "esp_crt_bundle.h"
#include "lwip/sockets.h"
#include "lwip/netdb.h"
#include "lwip/ip_addr.h"
#include "ping/ping_sock.h"
#include "netinet/tcp.h"

#include "board_config.h"
#include "yb_protocol.h"
#include "config_store.h"
#include "system_manager.h"
#include "tunnel_client.h"


#define NET_JOB_LIMIT_MS   12000

static net_tools_net_info_fn s_net_provider;
static void *s_net_arg;

void net_tools_set_network_provider(net_tools_net_info_fn fn, void *arg)
{
    s_net_provider = fn;
    s_net_arg = arg;
}

/* ------------------------------------------------------------------------- */
/* Bounded DNS resolver                                                      */
/* ------------------------------------------------------------------------- */

#define NT_DNS_SLOTS 2
#define NT_DNS_MAX   4

typedef struct {
    bool busy;
    char host[260];
    char addrs[NT_DNS_MAX][16];
    int count;
    volatile bool timed_out;
    SemaphoreHandle_t done;
} nt_dns_slot_t;

static nt_dns_slot_t s_dns[NT_DNS_SLOTS] EXT_RAM_BSS_ATTR;
static SemaphoreHandle_t s_dns_lock;

esp_err_t net_tools_init(void)
{
    if (s_dns_lock && s_dns[0].done && s_dns[1].done) return ESP_OK;
    if (!s_dns_lock) s_dns_lock = xSemaphoreCreateMutex();
    if (!s_dns_lock) return ESP_ERR_NO_MEM;
    for (int i = 0; i < NT_DNS_SLOTS; i++) {
        if (!s_dns[i].done) s_dns[i].done = xSemaphoreCreateBinary();
        if (!s_dns[i].done) {
            for (int k = 0; k < NT_DNS_SLOTS; k++) {
                if (s_dns[k].done) { vSemaphoreDelete(s_dns[k].done); s_dns[k].done = NULL; }
            }
            vSemaphoreDelete(s_dns_lock);
            s_dns_lock = NULL;
            return ESP_ERR_NO_MEM;
        }
        s_dns[i].busy = false;
        s_dns[i].timed_out = false;
    }
    return ESP_OK;
}

bool net_tools_ready(void)
{
    return s_dns_lock != NULL && s_dns[0].done != NULL && s_dns[1].done != NULL;
}

static void nt_dns_task(void *arg)
{
    nt_dns_slot_t *slot = (nt_dns_slot_t *)arg;
    struct addrinfo hints;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    struct addrinfo *res = NULL;
    int rc = getaddrinfo(slot->host, NULL, &hints, &res);
    int n = 0;
    if (rc == 0 && res) {
        for (struct addrinfo *ai = res; ai && n < NT_DNS_MAX; ai = ai->ai_next) {
            if (ai->ai_family != AF_INET) continue;
            struct sockaddr_in *sin = (struct sockaddr_in *)ai->ai_addr;
            uint32_t v = ntohl(sin->sin_addr.s_addr);
            char ip[16];
            snprintf(ip, sizeof(ip), "%u.%u.%u.%u", (unsigned)((v >> 24) & 0xFF),
                     (unsigned)((v >> 16) & 0xFF), (unsigned)((v >> 8) & 0xFF),
                     (unsigned)(v & 0xFF));
            bool dup = false;
            for (int k = 0; k < n; k++) {
                if (strcmp(slot->addrs[k], ip) == 0) dup = true;
            }
            if (!dup) strlcpy(slot->addrs[n++], ip, sizeof(slot->addrs[0]));
        }
        freeaddrinfo(res);
    }
    slot->count = n;
    if (!slot->timed_out) xSemaphoreGive(slot->done);
    xSemaphoreTake(s_dns_lock, portMAX_DELAY);
    slot->busy = false;
    xSemaphoreGive(s_dns_lock);
    vTaskDelete(NULL);
}

/* Returns 0 ok, -1 timeout/failure, -2 no records */
static int nt_resolve(const char *host, int timeout_ms, char addrs[][16], int max_addrs, int *count_out)
{
    if (count_out) *count_out = 0;
    if (!host || !host[0] || timeout_ms <= 0) return -1;
    if (config_host_is_ipv4(host)) {
        if (max_addrs > 0) strlcpy(addrs[0], host, 16);
        if (count_out) *count_out = 1;
        return 0;
    }
    if (!s_dns_lock) return -1;
    int idx = -1;
    xSemaphoreTake(s_dns_lock, portMAX_DELAY);
    for (int i = 0; i < NT_DNS_SLOTS; i++) {
        if (!s_dns[i].busy) {
            s_dns[i].busy = true;
            s_dns[i].timed_out = false;
            idx = i;
            break;
        }
    }
    xSemaphoreGive(s_dns_lock);
    if (idx < 0) return -1;
    nt_dns_slot_t *slot = &s_dns[idx];
    xSemaphoreTake(slot->done, 0);
    strlcpy(slot->host, host, sizeof(slot->host));
    slot->count = 0;
    if (xTaskCreate(nt_dns_task, "nt_dns", 3072, slot, 3, NULL) != pdPASS) {
        xSemaphoreTake(s_dns_lock, portMAX_DELAY);
        slot->busy = false;
        xSemaphoreGive(s_dns_lock);
        return -1;
    }
    if (xSemaphoreTake(slot->done, pdMS_TO_TICKS(timeout_ms)) != pdTRUE) {
        slot->timed_out = true;
        return -1;
    }
    int n = slot->count < max_addrs ? slot->count : max_addrs;
    for (int i = 0; i < n; i++) strlcpy(addrs[i], slot->addrs[i], 16);
    if (count_out) *count_out = n;
    return n > 0 ? 0 : -2;
}

/* ------------------------------------------------------------------------- */
/* Target scope check                                                        */
/* ------------------------------------------------------------------------- */

static bool ip4_u32(const char *s, uint32_t *out)
{
    unsigned a, b, c, d;
    if (!s || sscanf(s, "%u.%u.%u.%u", &a, &b, &c, &d) != 4) return false;
    if (a > 255 || b > 255 || c > 255 || d > 255) return false;
    *out = (a << 24) | (b << 16) | (c << 8) | d;
    return true;
}

static bool cidr_v4(const char *cidr, uint32_t *net, int *prefix)
{
    if (!cidr || !yb_valid_cidr_v4(cidr)) return false;
    char ip[16];
    const char *slash = strchr(cidr, '/');
    if (!slash || (size_t)(slash - cidr) >= sizeof(ip)) return false;
    memcpy(ip, cidr, (size_t)(slash - cidr));
    ip[slash - cidr] = '\0';
    if (!ip4_u32(ip, net)) return false;
    *prefix = atoi(slash + 1);
    return true;
}

static bool ip_in_cidr_ok(uint32_t ip, const char *cidr)
{
    uint32_t net = 0;
    int prefix = 0;
    if (!cidr_v4(cidr, &net, &prefix)) return false;
    uint32_t mask = prefix == 0 ? 0u : (0xFFFFFFFFu << (32 - prefix));
    if ((ip & mask) != net) return false;
    if (prefix <= 30) {
        uint32_t bcast = net | ~mask;
        if (ip == net || ip == bcast) return false;
    }
    return true;
}

static bool private_net_check(uint32_t addr)
{
    if ((addr & 0xFF000000u) == 0x0A000000u) return true;
    if ((addr & 0xFFF00000u) == 0xAC100000u) return true;
    if ((addr & 0xFFFF0000u) == 0xC0A80000u) return true;
    return false;
}

bool net_tools_ip_in_scope(const char *ip, char *reason_code, size_t code_sz)
{
    if (reason_code && code_sz) strlcpy(reason_code, "TARGET_DENIED", code_sz);
    uint32_t addr = 0;
    if (!ip4_u32(ip, &addr)) return false;
    if ((addr >> 24) == 0 || (addr >> 24) == 127 ||
        (addr >> 16) == 0xA9FEu || (addr >> 24) >= 224) {
        return false;
    }
    if ((addr & 0xFFFFFF00u) == 0xC0A80400u ||
        (addr & 0xFFFFFF00u) == 0xC0A83200u ||
        (addr & 0xFFFFFF00u) == 0xAC140400u) {
        return false;
    }
    char sta_ip[16] = {0}, prefix[20] = {0};
    if (s_net_provider) s_net_provider(sta_ip, sizeof(sta_ip), prefix, sizeof(prefix), s_net_arg);
    if (sta_ip[0]) {
        uint32_t self = 0;
        if (ip4_u32(sta_ip, &self) && addr == self) return false;
    }
    if (prefix[0] && ip_in_cidr_ok(addr, prefix)) {
        uint32_t net = 0;
        int plen = 0;
        if (cidr_v4(prefix, &net, &plen) && private_net_check(net)) {
            return true;
        }
    }
    cJSON *snap = config_store_get_snapshot();
    if (snap) {
        const cJSON *tun = cJSON_GetObjectItemCaseSensitive(snap, "tunnel");
        const cJSON *extra = tun ? cJSON_GetObjectItemCaseSensitive(tun, "extraTargetCidrs") : NULL;
        if (extra && cJSON_IsArray(extra)) {
            for (const cJSON *it = extra->child; it; it = it->next) {
                if (cJSON_IsString(it) && ip_in_cidr_ok(addr, it->valuestring)) {
                    cJSON_Delete(snap);
                    return true;
                }
            }
        }
        cJSON_Delete(snap);
    }
    return false;
}

/* ------------------------------------------------------------------------- */
/* TCP helper                                                                */
/* ------------------------------------------------------------------------- */

static int tcp_connect_ip(const char *ip, int port, int timeout_ms, char code[32], int64_t *dt_ms)
{
    int64_t t0 = esp_timer_get_time() / 1000;
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) {
        strlcpy(code, "LOW_RESOURCE", 32);
        return -1;
    }
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags >= 0) fcntl(fd, F_SETFL, flags | O_NONBLOCK);
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_port = htons((uint16_t)port);
    sa.sin_addr.s_addr = inet_addr(ip);
    int rc = connect(fd, (struct sockaddr *)&sa, sizeof(sa));
    if (rc < 0 && errno != EINPROGRESS) {
        close(fd);
        strlcpy(code, "TARGET_REFUSED", 32);
        return -1;
    }
    if (rc < 0) {
        int64_t deadline = t0 + timeout_ms;
        for (;;) {
            int64_t now = esp_timer_get_time() / 1000;
            if (now >= deadline) {
                close(fd);
                strlcpy(code, "TARGET_TIMEOUT", 32);
                return -1;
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
                strlcpy(code, "TARGET_REFUSED", 32);
                return -1;
            }
            if (sel > 0) {
                int so_err = 0;
                socklen_t slen = sizeof(so_err);
                getsockopt(fd, SOL_SOCKET, SO_ERROR, &so_err, &slen);
                if (so_err == 0) break;
                close(fd);
                strlcpy(code, so_err == ETIMEDOUT ? "TARGET_TIMEOUT" : "TARGET_REFUSED", 32);
                return -1;
            }
        }
    }
    int one = 1;
    setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
    if (dt_ms) *dt_ms = esp_timer_get_time() / 1000 - t0;
    return fd;
}

/* Allow the rule target test to reach this device's own management server on
 * port 443 (loopback or current STA address) when exposing the web UI. */
static bool nt_self_management_target(const char *ip, int port)
{
    if (port != 443 && port != YB_MGMT_LOCAL_HTTP_PORT) return false;
    uint32_t addr = 0;
    if (!ip4_u32(ip, &addr)) return false;
    if (addr == 0x7F000001u) return true;
    char sta_ip[16] = {0}, prefix[20] = {0};
    if (s_net_provider) s_net_provider(sta_ip, sizeof(sta_ip), prefix, sizeof(prefix), s_net_arg);
    uint32_t self = 0;
    return sta_ip[0] && ip4_u32(sta_ip, &self) && addr == self;
}

bool net_tools_test_target(const char *host, int port, int timeout_ms,
                           bool *reachable, char *code, size_t code_sz,
                           uint32_t *duration_ms)
{
    if (reachable) *reachable = false;
    if (code && code_sz) code[0] = '\0';
    if (duration_ms) *duration_ms = 0;
    if (!host || port < 1 || port > 65535) return false;
    int64_t t0 = esp_timer_get_time() / 1000;
    int to = timeout_ms < 500 ? 500 : (timeout_ms > 8000 ? 8000 : timeout_ms);
    char addrs[NT_DNS_MAX][16];
    int n = 0;
    char cc[32] = {0};
    int rr = nt_resolve(host, to, addrs, NT_DNS_MAX, &n);
    if (rr != 0 || n <= 0) {
        strlcpy(cc, "DNS_FAILED", sizeof(cc));
        goto out;
    }
    char chosen[16] = {0};
    for (int i = 0; i < n; i++) {
        if (net_tools_ip_in_scope(addrs[i], NULL, 0) ||
            nt_self_management_target(addrs[i], port)) {
            strlcpy(chosen, addrs[i], sizeof(chosen));
            break;
        }
    }
    if (!chosen[0]) {
        strlcpy(cc, "TARGET_DENIED", sizeof(cc));
        goto out;
    }
    int remaining = to - (int)(esp_timer_get_time() / 1000 - t0);
    if (remaining < 50) remaining = 50;
    int fd = tcp_connect_ip(chosen, port, remaining, cc, NULL);
    if (fd < 0) goto out;
    close(fd);
    if (reachable) *reachable = true;
    strlcpy(cc, "OK", sizeof(cc));
out:
    if (code && code_sz) strlcpy(code, cc, code_sz);
    if (duration_ms) *duration_ms = (uint32_t)(esp_timer_get_time() / 1000 - t0);
    return strcmp(cc, "OK") == 0;
}

/* ------------------------------------------------------------------------- */
/* TLS helpers for HTTP diagnostic                                           */
/* ------------------------------------------------------------------------- */

static int nt_tls_fd(esp_tls_t *tls)
{
    int fd = -1;
    if (esp_tls_get_conn_sockfd(tls, &fd) != ESP_OK) return -1;
    return fd;
}

static bool nt_tls_write(esp_tls_t *tls, const void *buf, size_t len, int64_t deadline)
{
    const uint8_t *p = buf;
    size_t off = 0;
    int fd = nt_tls_fd(tls);
    while (off < len) {
        ssize_t n = esp_tls_conn_write(tls, p + off, len - off);
        if (n > 0) {
            off += (size_t)n;
            continue;
        }
        int64_t now = esp_timer_get_time() / 1000;
        if (now >= deadline) return false;
        fd_set rf, wf;
        FD_ZERO(&rf);
        FD_ZERO(&wf);
        if (n == ESP_TLS_ERR_SSL_WANT_READ) FD_SET(fd, &rf);
        else if (n == ESP_TLS_ERR_SSL_WANT_WRITE) FD_SET(fd, &wf);
        else return false;
        int wait = (int)(deadline - now);
        if (wait > 50) wait = 50;
        struct timeval tv = { .tv_sec = 0, .tv_usec = wait * 1000 };
        select(fd + 1, &rf, &wf, NULL, &tv);
    }
    return true;
}

static ssize_t nt_tls_read_some(esp_tls_t *tls, void *buf, size_t len, int64_t deadline)
{
    int fd = nt_tls_fd(tls);
    while (esp_timer_get_time() / 1000 < deadline) {
        ssize_t n = esp_tls_conn_read(tls, buf, len);
        if (n >= 0) return n;
        int64_t now = esp_timer_get_time() / 1000;
        if (now >= deadline) return -1;
        fd_set rf, wf;
        FD_ZERO(&rf);
        FD_ZERO(&wf);
        if (n == ESP_TLS_ERR_SSL_WANT_READ) FD_SET(fd, &rf);
        else if (n == ESP_TLS_ERR_SSL_WANT_WRITE) FD_SET(fd, &wf);
        else return -1;
        int wait = (int)(deadline - now);
        if (wait > 50) wait = 50;
        struct timeval tv = { .tv_sec = 0, .tv_usec = wait * 1000 };
        select(fd + 1, &rf, &wf, NULL, &tv);
    }
    return -1;
}

/* ------------------------------------------------------------------------- */
/* Diagnostic implementations                                                */
/* ------------------------------------------------------------------------- */

static int64_t mono_ms(void) { return esp_timer_get_time() / 1000; }

typedef struct {
    uint32_t sent;
    uint32_t received;
    double min_ms;
    double max_ms;
    double total_ms;
    bool ended;
    SemaphoreHandle_t done;
} ping_ctx_t;

static void ping_on_success(esp_ping_handle_t hdl, void *args)
{
    ping_ctx_t *ctx = (ping_ctx_t *)args;
    uint32_t elapsed = 0;
    esp_ping_get_profile(hdl, ESP_PING_PROF_TIMEGAP, &elapsed, sizeof(elapsed));
    ctx->received++;
    double rtt = (double)elapsed;
    if (ctx->received == 1 || rtt < ctx->min_ms) ctx->min_ms = rtt;
    if (rtt > ctx->max_ms) ctx->max_ms = rtt;
    ctx->total_ms += rtt;
}

static void ping_on_timeout(esp_ping_handle_t hdl, void *args)
{
    (void)hdl;
    (void)args;
}

static void ping_on_end(esp_ping_handle_t hdl, void *args)
{
    ping_ctx_t *ctx = (ping_ctx_t *)args;
    esp_ping_get_profile(hdl, ESP_PING_PROF_SEQNO, &ctx->sent, sizeof(ctx->sent));
    /* seqno is last sequence number (1 based) */
    ctx->ended = true;
    xSemaphoreGive(ctx->done);
}

static void diag_ping(yb_job_t *job, const cJSON *params, cJSON *result, int64_t deadline)
{
    const char *host = cJSON_GetObjectItemCaseSensitive(params, "host")->valuestring;
    const cJSON *jc = cJSON_GetObjectItemCaseSensitive(params, "count");
    int count = (jc && cJSON_IsNumber(jc)) ? (int)jc->valuedouble : 4;
    int64_t start = mono_ms();
    cJSON_AddBoolToObject(result, "ok", false);
    char addrs[NT_DNS_MAX][16];
    int n = 0;
    int dns_budget = 3000;
    if (nt_resolve(host, dns_budget, addrs, NT_DNS_MAX, &n) != 0 || n <= 0) {
        cJSON_AddStringToObject(result, "code", "DNS_FAILED");
        return;
    }
    char chosen[16] = {0};
    for (int i = 0; i < n; i++) {
        if (net_tools_ip_in_scope(addrs[i], NULL, 0)) {
            strlcpy(chosen, addrs[i], sizeof(chosen));
            break;
        }
    }
    if (!chosen[0]) {
        cJSON_AddStringToObject(result, "code", "TARGET_DENIED");
        return;
    }
    ping_ctx_t ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.min_ms = 1e12;
    ctx.done = xSemaphoreCreateBinary();
    if (!ctx.done) {
        cJSON_AddStringToObject(result, "code", "LOW_RESOURCE");
        return;
    }
    esp_ping_config_t cfg = ESP_PING_DEFAULT_CONFIG();
    cfg.count = (uint32_t)count;
    cfg.interval_ms = 1000;
    cfg.timeout_ms = 1000;
    cfg.data_size = 32;
    if (!ipaddr_aton(chosen, &cfg.target_addr)) {
        vSemaphoreDelete(ctx.done);
        cJSON_AddStringToObject(result, "code", "DNS_FAILED");
        return;
    }
    esp_ping_callbacks_t cbs;
    memset(&cbs, 0, sizeof(cbs));
    cbs.cb_args = &ctx;
    cbs.on_ping_success = ping_on_success;
    cbs.on_ping_timeout = ping_on_timeout;
    cbs.on_ping_end = ping_on_end;
    esp_ping_handle_t hdl = NULL;
    esp_err_t err = esp_ping_new_session(&cfg, &cbs, &hdl);
    if (err != ESP_OK || !hdl) {
        vSemaphoreDelete(ctx.done);
        cJSON_AddStringToObject(result, "code", "LOW_RESOURCE");
        return;
    }
    esp_ping_start(hdl);
    bool canceled = false;
    while (!ctx.ended) {
        if (job_cancelled(job)) {
            canceled = true;
            break;
        }
        if (mono_ms() >= deadline) break;
        if (xSemaphoreTake(ctx.done, pdMS_TO_TICKS(50)) == pdTRUE) break;
    }
    esp_ping_stop(hdl);
    esp_ping_delete_session(hdl);
    /* wait a beat for callbacks to settle */
    vTaskDelay(pdMS_TO_TICKS(20));
    vSemaphoreDelete(ctx.done);
    if (canceled) {
        /* worker marks canceled; still return a result */
        cJSON_AddStringToObject(result, "code", "CANCELED");
        return;
    }
    double now = (double)(mono_ms() - start);
    uint32_t sent = ctx.sent ? ctx.sent : (uint32_t)count;
    if (ctx.received == 0) sent = (uint32_t)count;
    else if (sent < ctx.received) sent = ctx.received;
    uint32_t received = ctx.received;
    double avg = received ? ctx.total_ms / received : 0;
    cJSON_AddNumberToObject(result, "sent", sent);
    cJSON_AddNumberToObject(result, "received", received);
    cJSON_AddNumberToObject(result, "lossPct", sent ? (double)(sent - received) * 100.0 / sent : 100);
    if (received > 0) {
        cJSON_AddNumberToObject(result, "minMs", ctx.min_ms);
        cJSON_AddNumberToObject(result, "avgMs", avg);
        cJSON_AddNumberToObject(result, "maxMs", ctx.max_ms);
        cJSON_AddBoolToObject(result, "ok", true);
        cJSON_AddStringToObject(result, "code", "OK");
    } else {
        cJSON_AddNullToObject(result, "minMs");
        cJSON_AddNullToObject(result, "avgMs");
        cJSON_AddNullToObject(result, "maxMs");
        cJSON_AddStringToObject(result, "code", "NO_REPLY");
    }
    if (now > deadline) { /* total limit reached */ }
}

static void diag_dns(yb_job_t *job, const cJSON *params, cJSON *result, int64_t deadline)
{
    (void)job;
    (void)deadline;
    const char *host = cJSON_GetObjectItemCaseSensitive(params, "host")->valuestring;
    int64_t t0 = mono_ms();
    char addrs[NT_DNS_MAX][16];
    int n = 0;
    int rc = nt_resolve(host, 3000, addrs, NT_DNS_MAX, &n);
    int64_t dt = mono_ms() - t0;
    cJSON *arr = cJSON_CreateArray();
    for (int i = 0; i < n; i++) cJSON_AddItemToArray(arr, cJSON_CreateString(addrs[i]));
    cJSON_AddItemToObject(result, "addresses", arr);
    cJSON_AddNumberToObject(result, "resolveMs", (double)dt);
    if (rc == 0) {
        cJSON_AddBoolToObject(result, "ok", true);
        cJSON_AddStringToObject(result, "code", "OK");
    } else if (rc == -2) {
        cJSON_AddBoolToObject(result, "ok", false);
        cJSON_AddStringToObject(result, "code", "DNS_NO_RECORD");
    } else {
        cJSON_AddBoolToObject(result, "ok", false);
        cJSON_AddStringToObject(result, "code", "DNS_TIMEOUT");
    }
}

static void diag_tcp(yb_job_t *job, const cJSON *params, cJSON *result, int64_t deadline)
{
    (void)job;
    (void)deadline;
    const char *host = cJSON_GetObjectItemCaseSensitive(params, "host")->valuestring;
    int port = (int)cJSON_GetObjectItemCaseSensitive(params, "port")->valuedouble;
    const cJSON *jt = cJSON_GetObjectItemCaseSensitive(params, "timeoutMs");
    int timeout = (jt && cJSON_IsNumber(jt)) ? (int)jt->valuedouble : 3000;
    int64_t start = mono_ms();
    cJSON_AddBoolToObject(result, "ok", false);
    char addrs[NT_DNS_MAX][16];
    int n = 0;
    int rc = nt_resolve(host, timeout, addrs, NT_DNS_MAX, &n);
    int64_t resolve_ms = mono_ms() - start;
    cJSON_AddNumberToObject(result, "resolveMs", (double)resolve_ms);
    if (rc != 0 || n <= 0) {
        cJSON_AddStringToObject(result, "code", "DNS_FAILED");
        cJSON_AddNullToObject(result, "address");
        cJSON_AddNullToObject(result, "connectMs");
        return;
    }
    char chosen[16] = {0};
    for (int i = 0; i < n; i++) {
        if (net_tools_ip_in_scope(addrs[i], NULL, 0)) {
            strlcpy(chosen, addrs[i], sizeof(chosen));
            break;
        }
    }
    if (!chosen[0]) {
        cJSON_AddStringToObject(result, "code", "TARGET_DENIED");
        cJSON_AddNullToObject(result, "address");
        cJSON_AddNullToObject(result, "connectMs");
        return;
    }
    cJSON_AddStringToObject(result, "address", chosen);
    int remaining = timeout - (int)resolve_ms;
    if (remaining < 50) remaining = 50;
    char cc[32] = {0};
    int64_t conn_ms = 0;
    int fd = tcp_connect_ip(chosen, port, remaining, cc, &conn_ms);
    cJSON_AddNumberToObject(result, "connectMs", (double)conn_ms);
    if (fd < 0) {
        cJSON_AddStringToObject(result, "code", cc[0] ? cc : "TARGET_REFUSED");
        return;
    }
    close(fd);
    cJSON_AddBoolToObject(result, "ok", true);
    cJSON_AddStringToObject(result, "code", "OK");
}

typedef struct {
    bool https;
    char host[254];
    int port;
    char path[200];
} parsed_url_t;

static bool parse_url(const char *url, parsed_url_t *out)
{
    memset(out, 0, sizeof(*out));
    const char *p;
    if (strncmp(url, "http://", 7) == 0) {
        out->https = false;
        p = url + 7;
        out->port = 80;
    } else if (strncmp(url, "https://", 8) == 0) {
        out->https = true;
        p = url + 8;
        out->port = 443;
    } else {
        return false;
    }
    const char *slash = strchr(p, '/');
    size_t host_len = slash ? (size_t)(slash - p) : strlen(p);
    if (host_len == 0 || host_len >= sizeof(out->host)) return false;
    memcpy(out->host, p, host_len);
    out->host[host_len] = '\0';
    char *colon = strchr(out->host, ':');
    if (colon) {
        *colon = '\0';
        int port = atoi(colon + 1);
        if (port < 1 || port > 65535) return false;
        out->port = port;
    }
    strlcpy(out->path, slash ? slash : "/", sizeof(out->path));
    return true;
}

static int parse_status_code(const char *headers)
{
    const char *sp = strchr(headers, ' ');
    if (!sp) return 0;
    int code = atoi(sp + 1);
    if (code < 100 || code > 599) return 0;
    return code;
}

static void diag_http(yb_job_t *job, const cJSON *params, cJSON *result, int64_t deadline)
{
    const char *url = cJSON_GetObjectItemCaseSensitive(params, "url")->valuestring;
    const cJSON *je = cJSON_GetObjectItemCaseSensitive(params, "expectedStatus");
    int expected = (je && cJSON_IsNumber(je)) ? (int)je->valuedouble : 0;
    int64_t start = mono_ms();
    int64_t hard_deadline = start + 8000;
    if (hard_deadline > deadline) hard_deadline = deadline;

    cJSON_AddBoolToObject(result, "ok", false);
    cJSON_AddNullToObject(result, "status");
    cJSON_AddNullToObject(result, "resolveMs");
    cJSON_AddNullToObject(result, "connectMs");
    cJSON_AddNullToObject(result, "tlsMs");
    cJSON_AddNullToObject(result, "firstByteMs");
    cJSON_AddBoolToObject(result, "matched", false);

    parsed_url_t *pu = calloc(1, sizeof(*pu));
    if (!pu) {
        cJSON_AddStringToObject(result, "code", "LOW_RESOURCE");
        return;
    }
    if (!parse_url(url, pu)) {
        free(pu);
        cJSON_AddStringToObject(result, "code", "INVALID_URL");
        return;
    }
    int64_t t0 = mono_ms();
    char addrs[NT_DNS_MAX][16];
    int n = 0;
    int rc = nt_resolve(pu->host, 3000, addrs, NT_DNS_MAX, &n);
    int64_t resolve_ms = mono_ms() - t0;
    cJSON_ReplaceItemInObjectCaseSensitive(result, "resolveMs", cJSON_CreateNumber((double)resolve_ms));
    if (rc != 0 || n <= 0) {
        free(pu);
        cJSON_AddStringToObject(result, "code", "DNS_FAILED");
        return;
    }
    char chosen[16] = {0};
    for (int i = 0; i < n; i++) {
        if (net_tools_ip_in_scope(addrs[i], NULL, 0)) {
            strlcpy(chosen, addrs[i], sizeof(chosen));
            break;
        }
    }
    if (!chosen[0]) {
        free(pu);
        cJSON_AddStringToObject(result, "code", "TARGET_DENIED");
        return;
    }
    int64_t connect_ms = 0, tls_ms = 0;
    int fd = -1;
    esp_tls_t *tls = NULL;
    if (!pu->https) {
        int remaining = (int)(hard_deadline - mono_ms());
        if (remaining < 50) remaining = 50;
        if (remaining > 5000) remaining = 5000;
        char cc[32] = {0};
        fd = tcp_connect_ip(chosen, pu->port, remaining, cc, &connect_ms);
        if (fd < 0) {
            free(pu);
            cJSON_ReplaceItemInObjectCaseSensitive(result, "connectMs", cJSON_CreateNumber((double)connect_ms));
            cJSON_AddStringToObject(result, "code", cc[0] ? cc : "TARGET_REFUSED");
            return;
        }
        cJSON_ReplaceItemInObjectCaseSensitive(result, "connectMs", cJSON_CreateNumber((double)connect_ms));
        cJSON_ReplaceItemInObjectCaseSensitive(result, "tlsMs", cJSON_CreateNumber(0));
    } else {
        int remaining = (int)(hard_deadline - mono_ms());
        if (remaining < 500) remaining = 500;
        if (remaining > 5000) remaining = 5000;
        char cc[32] = {0};
        int64_t t_tcp = mono_ms();
        int probe_fd = tcp_connect_ip(chosen, pu->port, remaining, cc, &connect_ms);
        cJSON_ReplaceItemInObjectCaseSensitive(result, "connectMs", cJSON_CreateNumber((double)connect_ms));
        if (probe_fd < 0) {
            free(pu);
            cJSON_AddStringToObject(result, "code", cc[0] ? cc : "TARGET_REFUSED");
            return;
        }
        close(probe_fd);
        (void)t_tcp;
        remaining = (int)(hard_deadline - mono_ms());
        if (remaining < 500) remaining = 500;
        if (remaining > 5000) remaining = 5000;
        tls = esp_tls_init();
        if (!tls) {
            free(pu);
            cJSON_AddStringToObject(result, "code", "LOW_RESOURCE");
            return;
        }
        esp_tls_cfg_t cfg;
        memset(&cfg, 0, sizeof(cfg));
        cfg.common_name = pu->host;
        cfg.crt_bundle_attach = esp_crt_bundle_attach;
        cfg.non_block = true;
        cfg.timeout_ms = remaining;
        cfg.addr_family = ESP_TLS_AF_INET;
        int64_t t_tls = mono_ms();
        int tr = esp_tls_conn_new_sync(chosen, (int)strlen(chosen), pu->port, &cfg, tls);
        tls_ms = mono_ms() - t_tls;
        cJSON_ReplaceItemInObjectCaseSensitive(result, "tlsMs", cJSON_CreateNumber((double)tls_ms));
        if (tr != 1) {
            int cert_flags = 0, mb_err = 0;
            esp_tls_error_handle_t eh = NULL;
            if (esp_tls_get_error_handle(tls, &eh) == ESP_OK && eh) {
                esp_tls_get_and_clear_error_type(eh, ESP_TLS_ERR_TYPE_MBEDTLS_CERT_FLAGS, &cert_flags);
                esp_tls_get_and_clear_error_type(eh, ESP_TLS_ERR_TYPE_MBEDTLS, &mb_err);
            }
            int mb_mag = mb_err < 0 ? -mb_err : mb_err;
            bool verify = cert_flags != 0 ||
                          (mb_mag >= 0x2700 && mb_mag < 0x3000) || mb_mag == 0x7A00;
            esp_tls_conn_destroy(tls);
            free(pu);
            cJSON_AddStringToObject(result, "code", verify ? "TLS_VERIFY_FAILED" : "TARGET_TIMEOUT");
            return;
        }
    }

    char port_suffix[8] = "";
    bool default_port = (pu->https && pu->port == 443) || (!pu->https && pu->port == 80);
    if (!default_port) snprintf(port_suffix, sizeof(port_suffix), ":%u", (unsigned)pu->port);
    /* The diagnostic only needs the status line. Reuse the heap buffer
     * after the write, including when the line spans multiple reads. */
    const size_t io_cap = 600;
    char *io = malloc(io_cap);
    if (!io) {
        if (tls) esp_tls_conn_destroy(tls);
        if (fd >= 0) close(fd);
        free(pu);
        cJSON_AddStringToObject(result, "code", "LOW_RESOURCE");
        return;
    }
    int req_len = snprintf(io, io_cap,
                           "GET %s HTTP/1.1\r\nHost: %s%s\r\nUser-Agent: YeeBox-Diag/1\r\n"
                           "Accept: */*\r\nConnection: close\r\n\r\n",
                           pu->path, pu->host, port_suffix);
    free(pu);
    pu = NULL;
    if (req_len <= 0 || req_len >= (int)io_cap) {
        free(io);
        if (tls) esp_tls_conn_destroy(tls);
        if (fd >= 0) close(fd);
        cJSON_AddStringToObject(result, "code", "INVALID_URL");
        return;
    }

    size_t have = 0;
    bool first_byte = false;
    int64_t first_byte_ms = 0;
    int64_t read_deadline = hard_deadline;
    bool ok_read = false;
    if (tls) {
        if (!nt_tls_write(tls, io, (size_t)req_len, read_deadline)) {
            free(io);
            esp_tls_conn_destroy(tls);
            cJSON_AddStringToObject(result, "code", "TARGET_TIMEOUT");
            return;
        }
        while (have < io_cap - 1 && mono_ms() < read_deadline) {
            if (job_cancelled(job)) break;
            ssize_t n = nt_tls_read_some(tls, io + have, io_cap - 1 - have, read_deadline);
            if (n < 0) break;
            if (n == 0) break;
            if (!first_byte) {
                first_byte = true;
                first_byte_ms = mono_ms() - start;
            }
            have += (size_t)n;
            io[have] = '\0';
            if (strstr(io, "\r\n")) {
                ok_read = true;
                break;
            }
        }
        esp_tls_conn_destroy(tls);
    } else {
        if (send(fd, io, (size_t)req_len, 0) != req_len) {
            free(io);
            close(fd);
            cJSON_AddStringToObject(result, "code", "IO_ERROR");
            return;
        }
        while (have < io_cap - 1 && mono_ms() < read_deadline) {
            if (job_cancelled(job)) break;
            fd_set rf;
            FD_ZERO(&rf);
            FD_SET(fd, &rf);
            int64_t now = mono_ms();
            if (now >= read_deadline) break;
            int wait = (int)(read_deadline - now);
            if (wait > 50) wait = 50;
            struct timeval tv = { .tv_sec = 0, .tv_usec = wait * 1000 };
            int sel = select(fd + 1, &rf, NULL, NULL, &tv);
            if (sel < 0 && errno != EINTR) break;
            if (sel == 0) continue;
            ssize_t n = recv(fd, io + have, io_cap - 1 - have, 0);
            if (n <= 0) break;
            if (!first_byte) {
                first_byte = true;
                first_byte_ms = mono_ms() - start;
            }
            have += (size_t)n;
            io[have] = '\0';
            if (strstr(io, "\r\n")) {
                ok_read = true;
                break;
            }
        }
        close(fd);
    }
    io[have] = '\0';
    int code = have > 0 ? parse_status_code(io) : 0;
    free(io);
    if (code > 0) {
        cJSON_ReplaceItemInObjectCaseSensitive(result, "status", cJSON_CreateNumber(code));
    }
    if (first_byte) {
        cJSON_ReplaceItemInObjectCaseSensitive(result, "firstByteMs", cJSON_CreateNumber((double)first_byte_ms));
    }
    if (code > 0) {
        bool matched = expected ? (code == expected) : (code >= 200 && code <= 299);
        cJSON_ReplaceItemInObjectCaseSensitive(result, "matched", cJSON_CreateBool(matched));
        cJSON_ReplaceItemInObjectCaseSensitive(result, "ok", cJSON_CreateBool(matched));
        cJSON_AddStringToObject(result, "code", matched ? "OK" : "STATUS_MISMATCH");
    } else {
        cJSON_AddStringToObject(result, "code", ok_read ? "HTTP_INVALID" : "TARGET_TIMEOUT");
    }
}

static void diag_tunnel(yb_job_t *job, cJSON *result)
{
    (void)job;
    tunnel_client_request_heartbeat();
    vTaskDelay(pdMS_TO_TICKS(200));
    cJSON *st = tunnel_client_status_json();
    if (!st) {
        cJSON_AddBoolToObject(result, "ok", false);
        cJSON_AddStringToObject(result, "code", "LOW_RESOURCE");
        return;
    }
    const char *state = "";
    const cJSON *joint = cJSON_GetObjectItemCaseSensitive(st, "state");
    if (joint && cJSON_IsString(joint)) state = joint->valuestring;
    const cJSON *lc = cJSON_GetObjectItemCaseSensitive(st, "lastCode");
    const cJSON *rtt = cJSON_GetObjectItemCaseSensitive(st, "heartbeatRttMs");
    const cJSON *ar = cJSON_GetObjectItemCaseSensitive(st, "activeRules");
    const cJSON *ps = cJSON_GetObjectItemCaseSensitive(st, "pendingSessions");
    cJSON_AddStringToObject(result, "state", state);
    if (rtt && cJSON_IsNumber(rtt)) cJSON_AddNumberToObject(result, "heartbeatRttMs", rtt->valuedouble);
    else cJSON_AddNullToObject(result, "heartbeatRttMs");
    if (lc && cJSON_IsString(lc)) cJSON_AddStringToObject(result, "lastCode", lc->valuestring);
    else cJSON_AddNullToObject(result, "lastCode");
    cJSON_AddNumberToObject(result, "activeRules", ar && cJSON_IsNumber(ar) ? ar->valuedouble : 0);
    cJSON_AddNumberToObject(result, "pendingSessions", ps && cJSON_IsNumber(ps) ? ps->valuedouble : 0);
    bool online = strcmp(state, "online") == 0;
    cJSON_AddBoolToObject(result, "ok", online);
    cJSON_AddStringToObject(result, "code", online ? "OK" : "TUNNEL_OFFLINE");
    cJSON_Delete(st);
}

void net_tools_diag_job_fn(yb_job_t *job)
{
    const char *input = job_input(job);
    if (!input) {
        job_set_error(job, "INVALID_PARAMS", "缺少诊断参数", false);
        return;
    }
    cJSON *params = cJSON_Parse(input);
    if (!params || !cJSON_IsObject(params)) {
        if (params) cJSON_Delete(params);
        job_set_error(job, "INVALID_PARAMS", "诊断参数无效", false);
        return;
    }
    if (!system_can_start_tool()) {
        cJSON_Delete(params);
        job_set_error(job, "LOW_RESOURCE", "设备资源不足或正在维护", true);
        return;
    }
    const cJSON *jt = cJSON_GetObjectItemCaseSensitive(params, "type");
    const char *type = (jt && cJSON_IsString(jt)) ? jt->valuestring : "";
    job_set_phase(job, type);

    int64_t start = mono_ms();
    int64_t deadline = start + NET_JOB_LIMIT_MS;
    cJSON *result = cJSON_CreateObject();
    if (!result) {
        cJSON_Delete(params);
        job_set_error(job, "LOW_RESOURCE", "内存不足", false);
        return;
    }
    cJSON_AddStringToObject(result, "type", type);
    if (strcmp(type, "ping") == 0) diag_ping(job, params, result, deadline);
    else if (strcmp(type, "dns") == 0) diag_dns(job, params, result, deadline);
    else if (strcmp(type, "tcp") == 0) diag_tcp(job, params, result, deadline);
    else if (strcmp(type, "http") == 0) diag_http(job, params, result, deadline);
    else if (strcmp(type, "tunnel") == 0) diag_tunnel(job, result);
    else {
        cJSON_Delete(result);
        cJSON_Delete(params);
        job_set_error(job, "INVALID_PARAMS", "未知诊断类型", false);
        return;
    }
    cJSON_AddNumberToObject(result, "durationMs", (double)(mono_ms() - start));
    cJSON_Delete(params);
    job_set_phase(job, "done");
    job_set_result(job, result);
}

yb_job_t *net_tools_submit_diagnostic(const cJSON *params, uint64_t owner_tag,
                                      yb_job_done_cb_t cb, void *done_arg)
{
    if (!params || !net_tools_ready()) return NULL;
    char *input = cJSON_PrintUnformatted(params);
    if (!input) return NULL;
    yb_job_t *job = jobs_submit("diagnostic", net_tools_diag_job_fn, input, owner_tag, cb, done_arg);
    cJSON_free(input);
    if (!job) return NULL;
    return job;
}
