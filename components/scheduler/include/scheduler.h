#pragma once

#include <stdbool.h>

#include "cJSON.h"
#include "esp_err.h"
#include "jobs.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef bool (*scheduler_env_fn)(bool *sta_online, int *active_sessions, void *arg);
typedef yb_job_t *(*scheduler_scan_submit_fn)(const cJSON *params, const char *task_id,
                                              yb_job_done_cb_t cb, void *arg);

esp_err_t scheduler_init(void);
bool scheduler_ready(void);
void scheduler_notify_config_changed(void);
void scheduler_set_environment_provider(scheduler_env_fn fn, void *arg);
void scheduler_set_scan_submitter(scheduler_scan_submit_fn fn);
void scheduler_set_paused(bool paused);
void scheduler_reset_runtime(void);

/* Views: caller owns returned JSON. */
cJSON *scheduler_tasks_view(void);
cJSON *scheduler_task_view(const char *id, char *err_code, size_t code_sz,
                           char *err_msg, size_t msg_sz);
cJSON *scheduler_runs_for_task(const char *task_id);

/* Trigger an immediate trial run without changing the next scheduled time.
 * Returns 0 and fills job_id_buf when a job was started, -1 not found, -2 skipped/busy. */
int scheduler_run_now(const char *task_id, char *job_id_buf, size_t job_id_sz,
                      char *err_code, size_t code_sz, char *err_msg, size_t msg_sz);

#ifdef __cplusplus
}
#endif
