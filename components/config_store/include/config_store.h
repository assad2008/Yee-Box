#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "esp_err.h"
#include "esp_event.h"
#include "cJSON.h"

#ifdef __cplusplus
extern "C" {
#endif

#define YB_CFG_SCHEMA_VERSION      2u
#define YB_CFG_MAX_SNAPSHOT_BYTES  65536u
#define YB_CFG_NVS_PARTITION       "yb_cfg"

/* Fixed public access endpoint shared by connection, probe, reconnect and
 * data connections (domain mode). */
#define YB_TUNNEL_SERVER_HOST      "link.pubapp.dev"
#define YB_TUNNEL_SERVER_PORT      7443u
#define YB_TUNNEL_SERVER_TLS_NAME  "link.pubapp.dev"
#define YB_TUNNEL_PUBLIC_SUFFIX    "link.pubapp.dev"

ESP_EVENT_DECLARE_BASE(YB_EVENT);

typedef enum {
    YB_EVENT_CONFIG_CHANGED = 1,
    YB_EVENT_OTA_STATE,
    YB_EVENT_NET_STATE,
    YB_EVENT_TIME_READY,
    YB_EVENT_TIME_LOST,
} yb_event_id_t;

typedef struct {
    uint32_t revision;
    char scope[24];
} yb_config_changed_t;

esp_err_t config_store_init(void);

/* True when the persisted snapshot/pointer was corrupt and safe defaults are
 * being served in local recovery mode (tunnel and scheduler stay disabled). */
bool config_store_is_recovery(void);

uint32_t config_store_revision(void);

/* Caller owns the returned deep copy. */
cJSON *config_store_get_snapshot(void);
cJSON *config_store_default_snapshot(void);

/* Serialize a snapshot (compact UTF-8 JSON); caller frees with cJSON_free. */
char *config_store_serialize(const cJSON *root);

/* Atomically commit a complete candidate snapshot with optimistic revision
 * check.  The candidate is copied and its `revision` is set to expected+1.
 * On failure error buffers are filled with machine code / field / message.
 * Returns ESP_ERR_INVALID_VERSION on stale revision, ESP_ERR_INVALID_ARG on
 * validation failure, ESP_ERR_INVALID_SIZE when > 64 KiB. */
esp_err_t config_store_commit(const cJSON *candidate, uint32_t expected_rev,
                              const char *scope, uint32_t *new_rev,
                              char *err_code, size_t code_sz,
                              char *err_field, size_t field_sz,
                              char *err_msg, size_t msg_sz);

/* Credentials record (kept outside the snapshot). Caller owns returned copy. */
cJSON *config_store_get_credentials(void);
esp_err_t config_store_wifi_get(char *ssid, size_t ssid_sz, char *security, size_t sec_sz,
                                char *password, size_t pass_sz, bool *hidden);
esp_err_t config_store_wifi_set(const char *ssid, const char *security,
                                const char *password, bool hidden);
bool config_store_wifi_has_saved(void);
/* Stable 16-char lowercase Base32 tunnel device id stored in nvs/yb_factory
 * key "tunnel_id"; generated once with esp_fill_random and verified by
 * read-back. Never regenerates on NVS read errors. */
esp_err_t config_store_tunnel_id(char out[17]);

esp_err_t config_store_set_tunnel_token(const char *token); /* NULL/"" clears */
bool config_store_get_tunnel_token(char out[44]);

/* Two-phase tunnel token update: stage the new credential, commit the
 * snapshot, then activate the staged credential. Discarding or a failed
 * commit keeps the previously active token in use. */
esp_err_t config_store_stage_tunnel_token(const char *token); /* NULL/"" stages clear */
esp_err_t config_store_activate_staged_token(void);
void config_store_discard_staged_token(void);

/* Atomic snapshot + optional token commit. Holds the config store lock across
 * staging, snapshot persistence, active pointer switch, and token activation,
 * only posting YB_EVENT_CONFIG_CHANGED after both snapshot and token match.
 * On boot after power loss, a staged token matching the active revision is
 * automatically reconciled. */
esp_err_t config_store_commit_with_token(const cJSON *candidate, uint32_t expected_rev,
                                         const char *scope,
                                         bool update_token, const char *token,
                                         uint32_t *new_rev,
                                         char *err_code, size_t code_sz,
                                         char *err_field, size_t field_sz,
                                         char *err_msg, size_t msg_sz);

/* Atomically reads the current snapshot copy and active tunnel token under the
 * same lock so tunnel_client never pairs a new snapshot with an old token. */
esp_err_t config_store_get_tunnel_state(cJSON **snap_out, char token_out[44], bool *token_set);

/* Legacy panel namespace migration */
bool config_store_legacy_wifi_read(char *ssid, size_t ssid_sz, char *pass, size_t pass_sz, bool *hidden);
void config_store_legacy_wifi_clear(void);
bool config_store_migration_done(void);
void config_store_set_migration_done(void);

/* Small helper records kept in yb_cfg main namespace */
esp_err_t config_store_task_marker_get(const char *task_id, char *out, size_t out_sz);
esp_err_t config_store_task_marker_set(const char *task_id, const char *value);
esp_err_t config_store_ota_record_get(char **json_out);
esp_err_t config_store_ota_record_set(const char *json);

/* Factory reset wipes the user snapshot and credentials in yb_cfg and leaves
 * the factory identity/baseline namespace in `nvs` untouched. */
esp_err_t config_store_factory_reset(void);

/* ------------------------------------------------------------------------- */
/* Shared schema validation / normalization (config_validate.c)              */
/* ------------------------------------------------------------------------- */

bool config_validate_snapshot(const cJSON *root, char *code, size_t code_sz,
                              char *field, size_t field_sz, char *msg, size_t msg_sz);
bool config_validate_settings(const cJSON *settings, char *field, size_t field_sz,
                              char *msg, size_t msg_sz);
bool config_validate_menu(const cJSON *menu, char *field, size_t field_sz,
                          char *msg, size_t msg_sz);
bool config_validate_tunnel_server(const cJSON *tunnel, char *code, size_t code_sz,
                                   char *field, size_t field_sz, char *msg, size_t msg_sz);
bool config_validate_rule(const cJSON *rule, int device_max_sessions,
                          char *code, size_t code_sz, char *field, size_t field_sz,
                          char *msg, size_t msg_sz);
bool config_validate_task(const cJSON *task, char *code, size_t code_sz,
                          char *field, size_t field_sz, char *msg, size_t msg_sz);
bool config_validate_diag_params(const cJSON *params, bool allow_tunnel,
                                 char *code, size_t code_sz, char *field, size_t field_sz,
                                 char *msg, size_t msg_sz);

/* Fill defaults in-place; call before validate. */
void config_normalize_rule(cJSON *rule, int device_max_sessions);
void config_normalize_task(cJSON *task);
void config_normalize_tunnel(cJSON *tunnel);

/* CIDR helpers: accept canonical IPv4 CIDR or a single IPv4 (normalized /32). */
bool config_validate_subdomain(const char *s);
bool config_validate_tls_name(const char *s);
bool config_normalize_cidr(const char *in, char out[20]);
bool config_ipv4_in_cidr(const char *ip, const char *cidr);
bool config_ipv4_private(const char *ip);
bool config_host_is_ipv4(const char *s);
bool config_validate_hostname(const char *s);
bool config_validate_host_or_ipv4(const char *s);

/* Built-in menu metadata (also exposed as JSON by system_manager). */
typedef struct {
    const char *id;
    const char *label;
    const char *parent;
    bool is_group;
    bool fixed_visible;
} config_menu_item_t;
const config_menu_item_t *config_menu_items(size_t *count);

#ifdef __cplusplus
}
#endif
