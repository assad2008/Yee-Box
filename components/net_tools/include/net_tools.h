#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "cJSON.h"
#include "esp_err.h"
#include "jobs.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef bool (*net_tools_net_info_fn)(char *sta_ip, size_t ip_sz,
                                      char *prefix, size_t prefix_sz, void *arg);

esp_err_t net_tools_init(void);
bool net_tools_ready(void);
void net_tools_set_network_provider(net_tools_net_info_fn fn, void *arg);

/* Validates and submits a diagnostic job. Returns NULL when validation fails
 * or the job queue is full; caller fills error fields beforehand using
 * config_validate_diag_params. */
yb_job_t *net_tools_submit_diagnostic(const cJSON *params, uint64_t owner_tag,
                                      yb_job_done_cb_t cb, void *done_arg);

/* Synchronous TCP probe used by rule target test. */
bool net_tools_test_target(const char *host, int port, int timeout_ms,
                           bool *reachable, char *code, size_t code_sz,
                           uint32_t *duration_ms);

/* Internal job callback (also usable by scheduler). */
void net_tools_diag_job_fn(yb_job_t *job);

/* Scope check for an IPv4 address against current STA private network and
 * tunnel extraTargetCidrs. */
bool net_tools_ip_in_scope(const char *ip, char *reason_code, size_t code_sz);

#ifdef __cplusplus
}
#endif
