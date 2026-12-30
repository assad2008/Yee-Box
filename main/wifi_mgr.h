#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "esp_err.h"
#include "cJSON.h"
#include "jobs.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef enum {
    WIFI_AP_OFF = 0,
    WIFI_AP_PROVISIONING,
    WIFI_AP_RECOVERY,
} wifi_ap_state_t;

typedef void (*wifi_net_event_cb_t)(bool up, void *arg);
typedef int (*wifi_count_provider_t)(void *arg);

esp_err_t wifi_mgr_init(void);
bool wifi_mgr_is_ready(void);
void wifi_mgr_set_net_event_cb(wifi_net_event_cb_t cb, void *arg);
void wifi_mgr_set_active_session_provider(wifi_count_provider_t fn, void *arg);
void wifi_mgr_set_cert_fingerprint(const char *fp);

cJSON *wifi_mgr_status_json(void);
bool wifi_mgr_get_wifi_info(char *profile_id, size_t pid_sz,
                            char *prefix, size_t prefix_sz,
                            char *sta_ip, size_t ip_sz);
bool wifi_mgr_is_sta_online(void);
bool wifi_mgr_get_sta_info(char *sta_ip, size_t ip_sz, char *prefix, size_t prefix_sz);

void wifi_mgr_reconnect_now(void);
void wifi_mgr_open_ap_window(bool recovery);
bool wifi_mgr_ap_set_enabled(bool enabled);
bool wifi_mgr_ap_writes_allowed(void);
void wifi_mgr_forget(bool open_recovery);

bool wifi_mgr_ap_client_allowed(const char *local_ip, const char *peer_ip);
bool wifi_mgr_provision_peer_info(const char *local_ip, const char *peer_ip,
                                  char token_out[33], int *expires_in_sec,
                                  char *phase, size_t phase_sz);
bool wifi_mgr_provision_validate(const char *local_ip, const char *peer_ip,
                                 const char *token, bool require_writable);

yb_job_t *wifi_mgr_scan_submit(const cJSON *params, uint64_t owner_tag,
                               yb_job_done_cb_t cb, void *arg,
                               char *err_code, size_t code_sz,
                               int *http_status, int *retry_after_sec);
cJSON *wifi_mgr_scan_cache_json(void);

yb_job_t *wifi_mgr_candidate_submit(const char *ssid, const char *security,
                                    const char *password, bool hidden,
                                    bool provision, uint32_t expected_rev,
                                    uint64_t owner_tag, yb_job_done_cb_t cb, void *arg,
                                    char *err_code, size_t code_sz, int *http_status);

#ifdef __cplusplus
}
#endif
