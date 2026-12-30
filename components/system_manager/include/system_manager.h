#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <time.h>

#include "esp_err.h"
#include "esp_log.h"
#include "cJSON.h"
#include "jobs.h"

#ifdef __cplusplus
extern "C" {
#endif

/* ------------------------------------------------------------------------- */
/* Status providers                                                          */
/* ------------------------------------------------------------------------- */

typedef void (*system_status_provider_t)(cJSON *root, void *arg);
typedef int (*system_int_provider_t)(void *arg);

esp_err_t system_manager_init(void);
bool system_manager_ready(void);
void system_manager_set_retry_cb(void (*fn)(void));
void system_manager_register_status_provider(system_status_provider_t fn, void *arg);
void system_manager_register_socket_provider(system_int_provider_t fn, void *arg);
void system_manager_register_session_provider(system_int_provider_t fn, void *arg);

/* Hardware / partition / project-name verification performed at boot. */
bool system_check_hardware(void);
bool system_hardware_ok(void);

/* ------------------------------------------------------------------------- */
/* Runtime log ring                                                          */
/* ------------------------------------------------------------------------- */

void syslog_add(esp_log_level_t level, const char *module, const char *event,
                const char *code, const char *rule_id, const char *request_id,
                int duration_ms, const char *detail);

#define SYSLOG_E(module, event, ...) syslog_add(ESP_LOG_ERROR, module, event, "", "", "", -1, NULL)
#define SYSLOG_W(module, event, code, detail) \
    syslog_add(ESP_LOG_WARN, module, event, code, "", "", -1, detail)
#define SYSLOG_I(module, event, code, detail) \
    syslog_add(ESP_LOG_INFO, module, event, code, "", "", -1, detail)
#define SYSLOG_D(module, event, code, detail) \
    syslog_add(ESP_LOG_DEBUG, module, event, code, "", "", -1, detail)

const char *syslog_level_name(esp_log_level_t level);
bool syslog_level_from_name(const char *s, esp_log_level_t *out);

cJSON *system_logs_query(const char *module, const char *level, const char *rule_id,
                         const char *cursor, int limit, char **next_cursor_out);
typedef void (*syslog_export_cb_t)(const char *ndjson_line, void *ctx);
void system_logs_export(const char *module, const char *level, const char *rule_id,
                        syslog_export_cb_t cb, void *ctx);

/* ------------------------------------------------------------------------- */
/* Time                                                                      */
/* ------------------------------------------------------------------------- */

typedef enum {
    SYSTEM_TIME_UNSYNCED = 0,
    SYSTEM_TIME_SYNCED,
    SYSTEM_TIME_STALE,
} system_time_state_t;

system_time_state_t system_time_state(void);
bool system_time_is_fresh(void);      /* synced and not stale */
bool system_time_is_ready(void);
const char *system_time_state_name(void);

void system_time_network_event(bool up);
void system_time_on_settings_changed(void);
time_t system_time_now(void);
void system_time_format_iso(time_t t, char *out, size_t out_sz);
cJSON *system_time_status_json(void);
cJSON *system_time_sync_now(void);
int system_time_utc_offset_min(void);
void system_time_local_tm(time_t utc, struct tm *out);
esp_err_t system_time_init_internal(void);

/* ------------------------------------------------------------------------- */
/* Settings, menu and status                                                 */
/* ------------------------------------------------------------------------- */

cJSON *system_status_json(void);
bool system_validate_settings(const cJSON *settings, char *field, size_t field_sz,
                              char *msg, size_t msg_sz);
void system_apply_settings(const cJSON *settings);

cJSON *system_menu_json(void);
cJSON *system_menu_defaults_json(void);
bool system_validate_menu(const cJSON *menu, char *field, size_t field_sz,
                          char *msg, size_t msg_sz);

/* ------------------------------------------------------------------------- */
/* Resource protection / maintenance lock                                    */
/* ------------------------------------------------------------------------- */

bool system_protection_active(void);
bool system_can_start_tool(void);
bool system_can_start_session(void);
bool system_maintenance_lock(void);
void system_set_maintenance_lock(bool locked);
bool system_can_run_selftest(void);

/* Selftest job (memory bandwidth). Job id is static; submit copies it. */
char *system_selftest_submit(void);
void system_selftest_job_fn(yb_job_t *job);

/* ------------------------------------------------------------------------- */
/* Backup / restore                                                          */
/* ------------------------------------------------------------------------- */

cJSON *system_backup_json(void);
bool system_validate_backup(const cJSON *backup, char *msg, size_t msg_sz);
cJSON *system_restore_dry_run(const cJSON *backup);
esp_err_t system_restore_apply(const cJSON *backup, uint32_t expected_rev,
                               uint32_t *new_rev, char *err_code, size_t code_sz,
                               char *err_msg, size_t msg_sz);

/* Reboot after an HTTP response has been flushed. */
void system_reboot_soon(int delay_ms);

#ifdef __cplusplus
}
#endif
