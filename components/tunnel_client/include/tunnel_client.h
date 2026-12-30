#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "cJSON.h"
#include "esp_err.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Loopback-only plain HTTP management listener used when the device exposes
 * its own management UI through a tunnel rule. */
#define YB_MGMT_LOCAL_HTTP_PORT 8080

typedef bool (*tunnel_wifi_info_fn)(char *profile_id, size_t pid_sz,
                                    char *prefix, size_t prefix_sz,
                                    char *sta_ip, size_t ip_sz, void *arg);

esp_err_t tunnel_client_init(void);
bool tunnel_client_is_ready(void);
void tunnel_client_sample_rates(void);
void tunnel_client_add_stack_metrics(cJSON *out);
void tunnel_client_set_wifi_provider(tunnel_wifi_info_fn fn, void *arg);
void tunnel_client_notify_network_event(bool up);
void tunnel_client_notify_config_changed(void);
void tunnel_client_notify_time_event(bool ready);

typedef enum {
    TUNNEL_RECONNECT_TRIGGERED = 0,
    TUNNEL_RECONNECT_ALREADY_IN_PROGRESS,
    TUNNEL_RECONNECT_WAIT_REVIEW,
    TUNNEL_RECONNECT_DISABLED,
} tunnel_reconnect_result_t;

/* Manual reconnect: exchanges one coalesced wake-up/reconnect request with the
 * single control task.  Online reconnects interrupt current sessions, backoff
 * wakes immediately, auth-failed re-enables one attempt, wait_review preserves
 * the pause reason, and an in-progress dial is not duplicated. */
tunnel_reconnect_result_t tunnel_client_manual_reconnect_ex(int *sessions_affected);
bool tunnel_client_manual_reconnect(void);
void tunnel_client_request_heartbeat(void);
void tunnel_client_set_suspended(bool suspended);

cJSON *tunnel_client_status_json(void);
cJSON *tunnel_client_stats_json(void);
cJSON *tunnel_client_sessions_json(void);
bool tunnel_client_disconnect_session(const char *session_id);

cJSON *tunnel_client_rules_view(void);
cJSON *tunnel_client_rule_view(const char *id);
/* True when host matches a currently published domain rule of this device.
 * Lets the local management server accept requests forwarded by the tunnel. */
bool tunnel_client_is_published_host(const char *host);
bool tunnel_client_rule_retry(const char *id, char *code, size_t code_sz,
                              char *msg, size_t msg_sz);
void tunnel_client_rule_probe_update(const char *id, const char *target_host,
                                     int target_port, bool reachable, const char *code);

/* Candidate server test (does not save or disturb the live control link). */
cJSON *tunnel_client_probe_server(const char *host, int port, const char *tls_name,
                                  const char *device_id, const char *token,
                                  int max_sessions, bool *ok,
                                  char *code, size_t code_sz,
                                  char *msg, size_t msg_sz);

/* Summary used by the web status provider. */
int tunnel_client_active_session_count(void);
int tunnel_client_pending_session_count(void);

#ifdef __cplusplus
}
#endif
