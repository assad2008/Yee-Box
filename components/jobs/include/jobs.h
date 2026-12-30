#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "cJSON.h"
#include "esp_err.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef enum {
    YB_JOB_QUEUED = 0,
    YB_JOB_RUNNING,
    YB_JOB_SUCCEEDED,
    YB_JOB_FAILED,
    YB_JOB_CANCELED,
} yb_job_state_t;

typedef struct yb_job yb_job_t;
typedef void (*yb_job_fn_t)(yb_job_t *job);
typedef void (*yb_job_done_cb_t)(const char *job_id, yb_job_state_t state,
                                 const char *result_json, const char *error_json, void *arg);

esp_err_t jobs_init(void);
bool jobs_ready(void);

/* Submit a job.  input_json is copied (may be NULL).  owner_tag is an opaque
 * client binding hash (0 for admin jobs) stored privately for isolation.
 * Returns NULL when the 4-entry queue is full. */
yb_job_t *jobs_submit(const char *type, yb_job_fn_t fn, const char *input_json,
                      uint64_t owner_tag, yb_job_done_cb_t done_cb, void *done_arg);

/* Accessors for the job function. */
const char *job_id(const yb_job_t *job);
const char *job_input(const yb_job_t *job);
bool job_cancelled(const yb_job_t *job);
void job_set_phase(yb_job_t *job, const char *phase);
void job_set_result_json(yb_job_t *job, const char *json);
void job_set_result(yb_job_t *job, cJSON *result /* consumed */);
void job_set_error(yb_job_t *job, const char *code, const char *message, bool retryable);
void job_clear_error(yb_job_t *job);

/* Management view: {id,type,state,phase,createdAt,startedAt,finishedAt,
 * result,error,uptimeMs}.  Caller owns.  Returns NULL if unknown/pruned. */
cJSON *jobs_get_json(const char *id);

/* Look up job state and optional fields.  Returns false if not found.
 * owner_tag returns 0 for admin jobs; provision requests must compare. */
bool jobs_query(const char *id, yb_job_state_t *state, char *result_buf, size_t result_sz,
                char *error_buf, size_t error_sz, uint64_t *owner_tag);

/* Cancel: queues -> canceled, running -> best effort flag, finished -> ok
 * (idempotent). Returns 0 on success, -1 not found. */
int jobs_cancel(const char *id);
bool jobs_has_active(void);

/* Convenience: parse result JSON copy (caller deletes), or NULL. */
cJSON *jobs_get_result(const char *id, uint64_t *owner_tag);

const char *job_state_name(yb_job_state_t st);

#ifdef __cplusplus
}
#endif
