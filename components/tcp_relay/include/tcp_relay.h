#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "esp_err.h"
#include "esp_tls.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct tcp_relay tcp_relay_t;

typedef struct {
    char session_id[33];
    char rule_id[33];
    uint32_t gen;
    int target_fd;              /* connected non-blocking TCP socket */
    esp_tls_t *data_tls;        /* established non-blocking TLS; READY consumed */
    size_t buf_bytes;           /* per-direction ring buffer (8 KiB / 4 KiB) */
    int idle_timeout_sec;
    void (*on_closed)(const char *session_id, const char *code,
                      uint64_t bytes_up, uint64_t bytes_down, void *arg);
    void *arg;
} tcp_relay_cfg_t;

/* Takes ownership of target_fd and data_tls.  Returns ESP_OK and creates the
 * single relay task in a gated state: the task does not touch the sockets until
 * tcp_relay_activate() is called.  This lets the owner register the relay in
 * its session table first, so an immediate FIN/RST callback cannot race with
 * registration.  On failure target_fd/data_tls are NOT closed. */
esp_err_t tcp_relay_start(const tcp_relay_cfg_t *cfg, tcp_relay_t **out);

/* Release the gated relay task after it has been registered by its owner.
 * May be called at most once and only while the relay is still alive. */
void tcp_relay_activate(tcp_relay_t *relay);

/* Thread-safe best-effort cancel; relay sends RST(code) and closes. */
void tcp_relay_cancel(tcp_relay_t *relay, const char *code);

/* Coherent snapshot of active business payload counters (excludes frame
 * headers and TLS overhead).  Safe to call while the relay is alive; the
 * on_closed callback clears the owner's pointer before freeing the relay. */
void tcp_relay_snapshot(const tcp_relay_t *relay, uint64_t *bytes_up, uint64_t *bytes_down);

#ifdef __cplusplus
}
#endif
