#include "tcp_relay.h"
#include "relay_tls_write.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "esp_log.h"
#include "esp_timer.h"
#include "esp_heap_caps.h"
#include "lwip/sockets.h"
#include "netinet/tcp.h"

#include "board_config.h"
#include "yb_protocol.h"


#define RELAY_WRITE_TIMEOUT_MS   15000
#define RELAY_RST_BUDGET_MS      200

typedef struct {
    uint8_t *buf;
    size_t cap;
    size_t head;
    size_t count;
} ring_t;

struct tcp_relay {
    tcp_relay_cfg_t cfg;
    ring_t up;      /* target -> TLS */
    ring_t down;    /* TLS -> target */
    portMUX_TYPE mux;
    volatile bool cancel;
    char cancel_code[32];
    TaskHandle_t task;

    /* outbound (up) framing state */
    uint8_t tx_hdr[YB_HEADER_SIZE];
    size_t tx_hdr_off;
    size_t tx_hdr_len;
    size_t tx_payload_len;
    size_t tx_payload_sent;
    bool tx_active;
    bool tx_is_fin;
    bool target_eof;
    bool up_fin_sent;
    bool up_closed;

    /* inbound (down) framing state */
    uint8_t rx_hdr[YB_HEADER_SIZE];
    size_t rx_hdr_have;
    yb_header_t rx_header;
    size_t rx_body_have;
    int down_state;
    bool down_finished;

    uint64_t bytes_up;
    uint64_t bytes_down;
    int64_t last_progress_ms;
    /* Pending-write timers are armed only while outbound data/FIN exists and
     * are reset on actual TLS/target write progress; they never reuse an old
     * data-read timestamp. */
    bool up_wait_active;
    int64_t up_wait_since_ms;
    bool down_wait_active;
    int64_t down_wait_since_ms;
    relay_write_retry_t tx_retry;
    bool rx_want_write;
    int tls_fd;
    bool failed;
    char fail_code[32];
};

enum {
    DS_HDR = 0,
    DS_BODY,
    DS_WRITE,
    DS_RST,
    DS_DONE,
};

static int64_t now_ms(void)
{
    return esp_timer_get_time() / 1000;
}

static void ring_init(ring_t *r, uint8_t *buf, size_t cap)
{
    r->buf = buf;
    r->cap = cap;
    r->head = 0;
    r->count = 0;
}

static size_t ring_free(const ring_t *r) { return r->cap - r->count; }

static void ring_pop(ring_t *r, size_t n)
{
    if (n > r->count) n = r->count;
    r->head = (r->head + n) % r->cap;
    r->count -= n;
}

/* Returns pointer to contiguous readable slice at offset from head. */
static uint8_t *ring_slice(ring_t *r, size_t offset, size_t *len)
{
    if (offset >= r->count) {
        *len = 0;
        return NULL;
    }
    size_t pos = (r->head + offset) % r->cap;
    size_t contig = r->cap - pos;
    size_t avail = r->count - offset;
    *len = contig < avail ? contig : avail;
    return r->buf + pos;
}

static void relay_fail(tcp_relay_t *r, const char *code)
{
    if (r->failed) return;
    r->failed = true;
    strlcpy(r->fail_code, code ? code : YB_CODE_IO_ERROR, sizeof(r->fail_code));
}

static void relay_add_bytes(tcp_relay_t *r, bool up, uint64_t n)
{
    if (n == 0) return;
    taskENTER_CRITICAL(&r->mux);
    if (up) r->bytes_up += n;
    else r->bytes_down += n;
    taskEXIT_CRITICAL(&r->mux);
}

static ssize_t tls_read_some(tcp_relay_t *r, uint8_t *buf, size_t len)
{
    ssize_t ret = esp_tls_conn_read(r->cfg.data_tls, buf, len);
    r->rx_want_write = ret == ESP_TLS_ERR_SSL_WANT_WRITE;
    if (ret > 0) return ret;
    if (ret == ESP_TLS_ERR_SSL_WANT_READ || r->rx_want_write) return 0;
    return -1;
}

/* Best-effort RST write with short budget before destroying the TLS object. */
static void send_rst_best_effort(tcp_relay_t *r, const char *code)
{
    if (!r->cfg.data_tls || !r->tls_fd || r->tls_fd < 0) return;
    uint8_t frame[256];
    size_t flen = 0;
    if (yb_build_rst(code ? code : YB_CODE_IO_ERROR, frame, sizeof(frame), &flen) != ESP_OK) {
        return;
    }
    size_t off = 0;
    int64_t deadline = now_ms() + RELAY_RST_BUDGET_MS;
    while (off < flen && now_ms() < deadline) {
        ssize_t n = esp_tls_conn_write(r->cfg.data_tls, frame + off, flen - off);
        if (n > 0) {
            off += (size_t)n;
            continue;
        }
        if (n == ESP_TLS_ERR_SSL_WANT_READ || n == ESP_TLS_ERR_SSL_WANT_WRITE) {
            fd_set rf, wf;
            FD_ZERO(&rf);
            FD_ZERO(&wf);
            if (n == ESP_TLS_ERR_SSL_WANT_READ) FD_SET(r->tls_fd, &rf);
            else FD_SET(r->tls_fd, &wf);
            struct timeval tv = { .tv_sec = 0, .tv_usec = 20000 };
            select(r->tls_fd + 1, &rf, &wf, NULL, &tv);
            continue;
        }
        break;
    }
}

/* Start a new outbound DATA or FIN frame if none active. */
static void start_next_outbound_frame(tcp_relay_t *r)
{
    if (r->tx_active) return;
    if (r->up.count > 0) {
        size_t n = r->up.count;
        if (n > YB_DATA_MAX) n = YB_DATA_MAX;
        yb_header_t h = {
            .magic = YB_MAGIC, .version = YB_VERSION, .type = YB_MSG_DATA,
            .request_id = 0, .length = (uint32_t)n,
        };
        if (yb_frame_encode_header(&h, r->tx_hdr) != ESP_OK) {
            relay_fail(r, YB_CODE_IO_ERROR);
            return;
        }
        r->tx_hdr_len = YB_HEADER_SIZE;
        r->tx_hdr_off = 0;
        r->tx_payload_len = n;
        r->tx_payload_sent = 0;
        r->tx_active = true;
        r->tx_is_fin = false;
    } else if (r->target_eof && !r->up_fin_sent && !r->up_closed) {
        yb_header_t h = {
            .magic = YB_MAGIC, .version = YB_VERSION, .type = YB_MSG_FIN,
            .request_id = 0, .length = 0,
        };
        if (yb_frame_encode_header(&h, r->tx_hdr) != ESP_OK) {
            relay_fail(r, YB_CODE_IO_ERROR);
            return;
        }
        r->tx_hdr_len = YB_HEADER_SIZE;
        r->tx_hdr_off = 0;
        r->tx_payload_len = 0;
        r->tx_payload_sent = 0;
        r->tx_active = true;
        r->tx_is_fin = true;
    }
}

/* Flush outbound frame to TLS. Returns bytes written this call. */
static size_t flush_outbound(tcp_relay_t *r, size_t budget)
{
    size_t total = 0;
    while (total < budget) {
        start_next_outbound_frame(r);
        if (r->failed) return total;
        if (!r->tx_active) {
            if (r->up_fin_sent) r->up_closed = true;
            break;
        }
        /* header first */
        if (r->tx_hdr_off < r->tx_hdr_len) {
            size_t n = 0;
            size_t want = r->tx_hdr_len - r->tx_hdr_off;
            if (want > budget - total) want = budget - total;
            if (!relay_tls_write(r->cfg.data_tls, &r->tx_retry, r->tx_hdr + r->tx_hdr_off, want, &n)) {
                relay_fail(r, YB_CODE_IO_ERROR);
                return total;
            }
            if (n == 0) break;
            r->tx_hdr_off += n;
            total += n;
            r->up_wait_active = true;
            r->up_wait_since_ms = now_ms();
            continue;
        }
        /* payload */
        if (r->tx_payload_sent < r->tx_payload_len) {
            size_t off = r->tx_payload_sent;
            /* read payload from ring at offset (do not pop until complete) */
            size_t chunk_len = r->tx_payload_len - off;
            size_t budget_left = budget - total;
            if (chunk_len > budget_left) chunk_len = budget_left;
            size_t si_len = 0;
            uint8_t *slice = ring_slice(&r->up, off, &si_len);
            if (!slice || si_len == 0) {
                relay_fail(r, YB_CODE_IO_ERROR);
                return total;
            }
            if (chunk_len > si_len) chunk_len = si_len;
            size_t n = 0;
            if (!relay_tls_write(r->cfg.data_tls, &r->tx_retry, slice, chunk_len, &n)) {
                relay_fail(r, YB_CODE_IO_ERROR);
                return total;
            }
            if (n == 0) break;
            r->tx_payload_sent += n;
            total += n;
            r->last_progress_ms = now_ms();
            r->up_wait_active = true;
            r->up_wait_since_ms = r->last_progress_ms;
            continue;
        }
        /* frame complete */
        if (r->tx_is_fin) {
            r->up_fin_sent = true;
            r->up_closed = true;
        } else {
            ring_pop(&r->up, r->tx_payload_len);
            relay_add_bytes(r, true, r->tx_payload_len);
        }
        r->tx_active = false;
        r->tx_hdr_off = 0;
        r->tx_payload_len = 0;
        r->tx_payload_sent = 0;
    }
    return total;
}

static void handle_fin_or_rst(tcp_relay_t *r)
{
    uint8_t type = r->rx_header.type;
    uint32_t len = r->rx_header.length;
    if (type == YB_MSG_FIN) {
        if (r->down_finished) {
            relay_fail(r, YB_CODE_PROTOCOL_ERROR);
            return;
        }
        r->down_finished = true;
        r->down_state = DS_DONE;
        shutdown(r->cfg.target_fd, SHUT_WR);
    } else if (type == YB_MSG_RST || type == YB_MSG_DATA) {
        /* DS_HDR is only reached after all previous DATA was flushed.
         * Assemble one complete frame in the now-empty downstream buffer.
         * RST is parsed in place and never made visible to the target. */
        size_t limit = type == YB_MSG_RST ? YB_JSON_SMALL_MAX : YB_DATA_MAX;
        if (r->down_finished || r->down.count || !len || len > limit || len > r->down.cap) {
            relay_fail(r, YB_CODE_PROTOCOL_ERROR);
            return;
        }
        r->down.head = 0;
        r->rx_body_have = 0;
        r->down_state = type == YB_MSG_RST ? DS_RST : DS_BODY;
    } else {
        relay_fail(r, YB_CODE_PROTOCOL_ERROR);
    }
}

/* Process inbound TLS data: returns bytes consumed (including header bytes). */
static size_t process_inbound_tls(tcp_relay_t *r, size_t budget)
{
    size_t total = 0;
    while (total < budget) {
        if (r->down_state == DS_HDR) {
            size_t want = YB_HEADER_SIZE - r->rx_hdr_have;
            if (want > budget - total) want = budget - total;
            ssize_t n = tls_read_some(r, r->rx_hdr + r->rx_hdr_have, want);
            if (n < 0) {
                relay_fail(r, YB_CODE_IO_ERROR);
                return total;
            }
            if (n == 0) break;
            r->rx_hdr_have += (size_t)n;
            total += (size_t)n;
            if (r->rx_hdr_have == YB_HEADER_SIZE) {
                yb_frame_result_t fr = yb_frame_decode_header(r->rx_hdr, &r->rx_header);
                if (fr != YB_FRAME_OK || !yb_type_valid_from_server(r->rx_header.type) ||
                    (r->rx_header.type != YB_MSG_DATA && r->rx_header.type != YB_MSG_FIN &&
                     r->rx_header.type != YB_MSG_RST)) {
                    relay_fail(r, YB_CODE_PROTOCOL_ERROR);
                    return total;
                }
                r->rx_hdr_have = 0;
                handle_fin_or_rst(r);
                if (r->failed) return total;
            }
        } else if (r->down_state == DS_BODY || r->down_state == DS_RST) {
            size_t want = r->rx_header.length - r->rx_body_have;
            if (want > budget - total) want = budget - total;
            ssize_t n = tls_read_some(r, r->down.buf + r->rx_body_have, want);
            if (n < 0) {
                relay_fail(r, YB_CODE_IO_ERROR);
                return total;
            }
            if (n == 0) break;
            r->rx_body_have += (size_t)n;
            total += (size_t)n;
            if (r->down_state == DS_BODY) r->last_progress_ms = now_ms();
            if (r->rx_body_have < r->rx_header.length) continue;
            if (r->down_state == DS_RST) {
                char code[32] = {0};
                if (!yb_parse_rst((const char *)r->down.buf, r->rx_header.length, code)) {
                    relay_fail(r, YB_CODE_PROTOCOL_ERROR);
                } else {
                    relay_fail(r, code);
                }
                return total;
            }
            r->down.count = r->rx_body_have;
            r->down_state = DS_WRITE;
            r->down_wait_active = true;
            r->down_wait_since_ms = now_ms();
            break; /* write out before parsing next frame */
        } else {
            break;
        }
    }
    return total;
}

static size_t flush_down_to_target(tcp_relay_t *r, size_t budget)
{
    size_t total = 0;
    while (r->down_state == DS_WRITE && r->down.count > 0 && total < budget) {
        size_t slen = 0;
        uint8_t *slice = ring_slice(&r->down, 0, &slen);
        if (!slice || slen == 0) break;
        if (slen > budget - total) slen = budget - total;
        ssize_t n = send(r->cfg.target_fd, slice, slen, MSG_DONTWAIT);
        if (n > 0) {
            ring_pop(&r->down, (size_t)n);
            total += (size_t)n;
            relay_add_bytes(r, false, (uint64_t)n);
            r->last_progress_ms = now_ms();
            r->down_wait_active = true;
            r->down_wait_since_ms = r->last_progress_ms;
        } else if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            break;
        } else {
            relay_fail(r, YB_CODE_IO_ERROR);
            return total;
        }
    }
    if (r->down_state == DS_WRITE && r->down.count == 0 && !r->failed) {
        r->down_state = DS_HDR;
    }
    return total;
}

static size_t read_target_to_up(tcp_relay_t *r, size_t budget)
{
    if (r->target_eof || r->failed) return 0;
    size_t total = 0;
    while (total < budget && ring_free(&r->up) > 0) {
        size_t free_sp = ring_free(&r->up);
        size_t want = free_sp < (budget - total) ? free_sp : (budget - total);
        if (want > 4096) want = 4096;
        size_t tail = (r->up.head + r->up.count) % r->up.cap;
        size_t contig = r->up.cap - tail;
        if (want > contig) want = contig;
        ssize_t n = recv(r->cfg.target_fd, r->up.buf + tail, want, MSG_DONTWAIT);
        if (n > 0) {
            r->up.count += (size_t)n;
            total += (size_t)n;
            r->last_progress_ms = now_ms();
        } else if (n == 0) {
            r->target_eof = true;
            break;
        } else if (errno == EAGAIN || errno == EWOULDBLOCK) {
            break;
        } else {
            relay_fail(r, YB_CODE_IO_ERROR);
            break;
        }
    }
    return total;
}

static void relay_task(void *arg)
{
    tcp_relay_t *r = (tcp_relay_t *)arg;
    /* Stay gated until the owner has registered the relay in its session
     * table.  Task notifications latch, so an activate() before this wait
     * cannot be lost. */
    ulTaskNotifyTake(pdTRUE, portMAX_DELAY);
    r->last_progress_ms = now_ms();
    r->up_wait_active = false;
    r->down_wait_active = false;
    r->up_wait_since_ms = 0;
    r->down_wait_since_ms = 0;

    while (!r->failed) {
        bool cancel = false;
        char ccode[32] = {0};
        taskENTER_CRITICAL(&r->mux);
        cancel = r->cancel;
        strlcpy(ccode, r->cancel_code, sizeof(ccode));
        taskEXIT_CRITICAL(&r->mux);
        if (cancel) {
            relay_fail(r, ccode[0] ? ccode : YB_CODE_IO_ERROR);
            break;
        }

        /* final conditions */
        if (r->up_closed && r->down_finished && r->up.count == 0 && !r->tx_active) {
            break; /* normal close */
        }

        size_t moved = 0;
        moved += flush_outbound(r, 4096);
        if (r->failed) break;
        moved += flush_down_to_target(r, 4096);
        if (r->failed) break;
        /* A write waiting for TLS input must consume that input itself. */
        if (!r->tx_retry.want_read) moved += process_inbound_tls(r, 4096);
        if (r->failed) break;
        if (r->down_state == DS_WRITE) {
            moved += flush_down_to_target(r, 4096);
            if (r->failed) break;
        }
        moved += read_target_to_up(r, 4096);
        if (r->failed) break;

        int64_t now = now_ms();
        if (r->cfg.idle_timeout_sec > 0 &&
            now - r->last_progress_ms >= (int64_t)r->cfg.idle_timeout_sec * 1000) {
            relay_fail(r, YB_CODE_IDLE_TIMEOUT);
            break;
        }
        bool up_pending = r->tx_active || r->up.count > 0 ||
                          (r->target_eof && !r->up_fin_sent);
        if (up_pending) {
            if (!r->up_wait_active) {
                r->up_wait_active = true;
                r->up_wait_since_ms = now;
            } else if (now - r->up_wait_since_ms >= RELAY_WRITE_TIMEOUT_MS) {
                relay_fail(r, YB_CODE_WRITE_TIMEOUT);
                break;
            }
        } else {
            r->up_wait_active = false;
        }
        bool down_pending = (r->down_state == DS_WRITE && r->down.count > 0);
        if (down_pending) {
            if (!r->down_wait_active) {
                r->down_wait_active = true;
                r->down_wait_since_ms = now;
            } else if (now - r->down_wait_since_ms >= RELAY_WRITE_TIMEOUT_MS) {
                relay_fail(r, YB_CODE_WRITE_TIMEOUT);
                break;
            }
        } else {
            r->down_wait_active = false;
        }
        if (r->up_closed && r->down_finished && r->up.count == 0 && !r->tx_active) {
            break;
        }
        if (moved > 0) {
            continue; /* keep draining; per-call budgets cap work */
        }

        /* select wait */
        fd_set rf, wf;
        FD_ZERO(&rf);
        FD_ZERO(&wf);
        int maxfd = -1;
        if (!r->target_eof && !r->up_closed && ring_free(&r->up) > 0) {
            FD_SET(r->cfg.target_fd, &rf);
            if (r->cfg.target_fd > maxfd) maxfd = r->cfg.target_fd;
        }
        if (r->down_state == DS_WRITE && r->down.count > 0) {
            FD_SET(r->cfg.target_fd, &wf);
            if (r->cfg.target_fd > maxfd) maxfd = r->cfg.target_fd;
        }
        bool can_read_tls = (r->down_state == DS_HDR || r->down_state == DS_BODY ||
                             r->down_state == DS_RST) && !r->down_finished;
        bool tls_avail = esp_tls_get_bytes_avail(r->cfg.data_tls) > 0;
        if ((can_read_tls && !tls_avail && !r->rx_want_write) || r->tx_retry.want_read) {
            FD_SET(r->tls_fd, &rf);
            if (r->tls_fd > maxfd) maxfd = r->tls_fd;
        }
        bool tx_pending = r->tx_active || r->up.count > 0 ||
                          (r->target_eof && !r->up_fin_sent);
        if (!r->tx_retry.want_read && (tx_pending || r->rx_want_write)) {
            FD_SET(r->tls_fd, &wf);
            if (r->tls_fd > maxfd) maxfd = r->tls_fd;
        }
        if (maxfd < 0) maxfd = r->tls_fd > r->cfg.target_fd ? r->tls_fd : r->cfg.target_fd;
        struct timeval tv = { .tv_sec = 0, .tv_usec = 50000 };
        int rc = select(maxfd + 1, &rf, &wf, NULL, &tv);
        if (rc < 0 && errno != EINTR) {
            relay_fail(r, YB_CODE_IO_ERROR);
            break;
        }
    }

    char code[32];
    if (r->failed) {
        strlcpy(code, r->fail_code, sizeof(code));
    } else {
        strlcpy(code, YB_CODE_OK, sizeof(code));
    }
    /* Never inject RST into an incomplete frame or retry a blocked write
     * with RST bytes. Closing the TLS connection is the only safe abort. */
    if (r->failed && !r->tx_active && !r->tx_retry.buf) {
        send_rst_best_effort(r, code);
    }

    /* Cleanup: callback first so the owner can remove the session and clear
     * its pointer while the relay remains valid, then free resources. */
    uint64_t up = 0, down = 0;
    tcp_relay_snapshot(r, &up, &down);
    esp_tls_t *tls = r->cfg.data_tls;
    int target_fd = r->cfg.target_fd;
    char sid[33];
    strlcpy(sid, r->cfg.session_id, sizeof(sid));
    void (*cb)(const char *, const char *, uint64_t, uint64_t, void *) = r->cfg.on_closed;
    void *cb_arg = r->cfg.arg;
    if (cb) cb(sid, code, up, down, cb_arg);

    if (target_fd >= 0) {
        shutdown(target_fd, SHUT_RDWR);
        close(target_fd);
    }
    if (tls) esp_tls_conn_destroy(tls);
    free(r->up.buf);
    free(r->down.buf);
    free(r);
    vTaskDelete(NULL);
}

esp_err_t tcp_relay_start(const tcp_relay_cfg_t *cfg, tcp_relay_t **out)
{
    if (!cfg || !out || cfg->target_fd < 0 || !cfg->data_tls) return ESP_ERR_INVALID_ARG;
    size_t buf_bytes = cfg->buf_bytes ? cfg->buf_bytes : YB_BOARD_RELAY_BUF_BYTES;
    if (buf_bytes < YB_DATA_MAX) buf_bytes = YB_DATA_MAX;
    int tls_fd = -1;
    if (esp_tls_get_conn_sockfd(cfg->data_tls, &tls_fd) != ESP_OK || tls_fd < 0) {
        return ESP_ERR_INVALID_STATE;
    }
    tcp_relay_t *r = calloc(1, sizeof(*r));
    if (!r) return ESP_ERR_NO_MEM;
    r->cfg = *cfg;
    r->cfg.session_id[sizeof(r->cfg.session_id) - 1] = '\0';
    r->cfg.rule_id[sizeof(r->cfg.rule_id) - 1] = '\0';
    r->mux = (portMUX_TYPE)portMUX_INITIALIZER_UNLOCKED;
    r->tls_fd = tls_fd;
    uint8_t *up_buf = heap_caps_malloc(buf_bytes, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
    uint8_t *down_buf = heap_caps_malloc(buf_bytes, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
    if (!up_buf || !down_buf) {
        if (up_buf) heap_caps_free(up_buf);
        if (down_buf) heap_caps_free(down_buf);
        up_buf = heap_caps_malloc(buf_bytes, MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT);
        down_buf = heap_caps_malloc(buf_bytes, MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT);
    }
    if (!up_buf || !down_buf) {
        if (up_buf) heap_caps_free(up_buf);
        if (down_buf) heap_caps_free(down_buf);
        free(r);
        return ESP_ERR_NO_MEM;
    }
    ring_init(&r->up, up_buf, buf_bytes);
    ring_init(&r->down, down_buf, buf_bytes);
    r->down_state = DS_HDR;
    if (xTaskCreate(relay_task, "relay", 4096, r, 5, &r->task) != pdPASS) {
        r->task = NULL;
        heap_caps_free(up_buf);
        heap_caps_free(down_buf);
        free(r);
        return ESP_ERR_NO_MEM;
    }
    *out = r;
    return ESP_OK;
}

void tcp_relay_activate(tcp_relay_t *relay)
{
    if (!relay || !relay->task) return;
    xTaskNotifyGive(relay->task);
}

void tcp_relay_cancel(tcp_relay_t *relay, const char *code)
{
    if (!relay) return;
    taskENTER_CRITICAL(&relay->mux);
    relay->cancel = true;
    strlcpy(relay->cancel_code, code ? code : YB_CODE_IO_ERROR, sizeof(relay->cancel_code));
    taskEXIT_CRITICAL(&relay->mux);
}

void tcp_relay_snapshot(const tcp_relay_t *relay, uint64_t *bytes_up, uint64_t *bytes_down)
{
    if (bytes_up) *bytes_up = 0;
    if (bytes_down) *bytes_down = 0;
    if (!relay) return;
    /* mux is logically mutable for locking even through a const pointer. */
    portMUX_TYPE *mux = (portMUX_TYPE *)&relay->mux;
    taskENTER_CRITICAL(mux);
    if (bytes_up) *bytes_up = relay->bytes_up;
    if (bytes_down) *bytes_down = relay->bytes_down;
    taskEXIT_CRITICAL(mux);
}
