#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "esp_err.h"
#include "cJSON.h"

/* Firmware builds define YB_BOARD_ID and have boards/<profile> on the include
 * path.  Host-side protocol tests do not, and use the protocol maximum. */
#ifdef YB_BOARD_ID
#include "board_config.h"
#endif

#ifdef __cplusplus
extern "C" {
#endif

/* -------------------------------------------------------------------------
 * YB/1 tunnel protocol — shared constants (section 8)
 * ------------------------------------------------------------------------- */

#define YB_MAGIC                    0x5942u   /* ASCII "YB" */
#define YB_VERSION                  1u
#define YB_HEADER_SIZE              12u
#define YB_JSON_MAX                 8192u
#define YB_JSON_SMALL_MAX           1024u
#define YB_DATA_MAX                 4096u
#define YB_MAX_FRAME_BODY           YB_JSON_MAX

/* Message types */
typedef enum {
    YB_MSG_AUTH         = 0x01,
    YB_MSG_AUTH_OK      = 0x02,
    YB_MSG_PROBE        = 0x03,
    YB_MSG_PROBE_OK     = 0x04,
    YB_MSG_PING         = 0x05,
    YB_MSG_PONG         = 0x06,
    YB_MSG_RULE_SYNC    = 0x10,
    YB_MSG_RULE_RESULT  = 0x11,
    YB_MSG_OPEN         = 0x20,
    YB_MSG_OPEN_ERROR   = 0x21,
    YB_MSG_CANCEL       = 0x22,
    YB_MSG_STATS        = 0x23,
    YB_MSG_RULE_DOWN    = 0x24,
    YB_MSG_BIND         = 0x30,
    YB_MSG_READY        = 0x31,
    YB_MSG_DATA         = 0x40,
    YB_MSG_FIN          = 0x41,
    YB_MSG_RST          = 0x42,
    YB_MSG_ERROR        = 0x7F,
} yb_msg_type_t;

/* Result codes (strings on the wire) */
#define YB_CODE_OK                       "OK"
#define YB_CODE_AUTH_FAILED              "AUTH_FAILED"
#define YB_CODE_DEVICE_BUSY              "DEVICE_BUSY"
#define YB_CODE_PROTOCOL_ERROR           "PROTOCOL_ERROR"
#define YB_CODE_BAD_SNAPSHOT             "BAD_SNAPSHOT"
#define YB_CODE_RULE_LIMIT               "RULE_LIMIT"
#define YB_CODE_PORT_DENIED              "PORT_DENIED"
#define YB_CODE_DOMAIN_INVALID           "DOMAIN_INVALID"
#define YB_CODE_DOMAIN_IN_USE            "DOMAIN_IN_USE"
#define YB_CODE_DOMAIN_ALLOC_FAILED      "DOMAIN_ALLOC_FAILED"
#define YB_CODE_PORT_IN_USE              "PORT_IN_USE"
#define YB_CODE_ACL_DENIED               "ACL_DENIED"
#define YB_CODE_ACL_REQUIRED             "ACL_REQUIRED"
#define YB_CODE_QUOTA_EXCEEDED           "QUOTA_EXCEEDED"
#define YB_CODE_LISTENER_FAILED          "LISTENER_FAILED"
#define YB_CODE_QUEUE_FULL               "QUEUE_FULL"
#define YB_CODE_QUEUE_TIMEOUT            "QUEUE_TIMEOUT"
#define YB_CODE_LOW_RESOURCE             "LOW_RESOURCE"
#define YB_CODE_STALE_RULE               "STALE_RULE"
#define YB_CODE_TARGET_DENIED            "TARGET_DENIED"
#define YB_CODE_TARGET_REFUSED           "TARGET_REFUSED"
#define YB_CODE_TARGET_TIMEOUT           "TARGET_TIMEOUT"
#define YB_CODE_DNS_FAILED               "DNS_FAILED"
#define YB_CODE_TLS_VERIFY_FAILED        "TLS_VERIFY_FAILED"
#define YB_CODE_TICKET_INVALID           "TICKET_INVALID"
#define YB_CODE_DATA_TLS_TIMEOUT         "DATA_TLS_TIMEOUT"
#define YB_CODE_PAIR_TIMEOUT             "PAIR_TIMEOUT"
#define YB_CODE_IO_ERROR                 "IO_ERROR"
#define YB_CODE_WRITE_TIMEOUT            "WRITE_TIMEOUT"
#define YB_CODE_IDLE_TIMEOUT             "IDLE_TIMEOUT"
#define YB_CODE_TIME_UNSYNCED            "TIME_UNSYNCED"
#define YB_CODE_NETWORK_REVIEW_REQUIRED  "NETWORK_REVIEW_REQUIRED"
#define YB_CODE_SUBNET_CONFLICT          "SUBNET_CONFLICT"
#define YB_CODE_BUSY                     "BUSY"

/* -------------------------------------------------------------------------
 * Frame header helpers
 * ------------------------------------------------------------------------- */

typedef enum {
    YB_FRAME_OK = 0,
    YB_FRAME_BAD_MAGIC,
    YB_FRAME_BAD_VERSION,
    YB_FRAME_BAD_TYPE,
    YB_FRAME_BAD_LENGTH,
} yb_frame_result_t;

typedef struct {
    uint16_t magic;
    uint8_t version;
    uint8_t type;
    uint32_t request_id;
    uint32_t length;
} yb_header_t;

bool yb_type_is_known(uint8_t type);
bool yb_type_is_json(uint8_t type);
yb_frame_result_t yb_frame_decode_header(const uint8_t in[YB_HEADER_SIZE], yb_header_t *out);
esp_err_t yb_frame_encode_header(const yb_header_t *hdr, uint8_t out[YB_HEADER_SIZE]);

/* Returns the maximum body length for a type, or 0 if unknown. */
uint32_t yb_type_max_body(uint8_t type);

/* Direction checks. DATA/FIN/RST/CANCEL exist on both sides. */
bool yb_type_valid_from_device(uint8_t type);
bool yb_type_valid_from_server(uint8_t type);

/* -------------------------------------------------------------------------
 * Strict JSON helpers
 * ------------------------------------------------------------------------- */

/* Validates that buf[0..len) is a single UTF-8 JSON object with no duplicate
 * keys, no trailing data and valid JSON numbers.  If out is non-NULL a cJSON
 * tree is returned and must be released with cJSON_Delete. */
bool yb_json_validate_object(const char *buf, size_t len);
bool yb_json_parse_object(const char *buf, size_t len, cJSON **out);
bool yb_json_validate_object_limit(const char *buf, size_t len, size_t max_len);
bool yb_json_parse_object_limit(const char *buf, size_t len, size_t max_len, cJSON **out);

/* -------------------------------------------------------------------------
 * Common field validation helpers
 * ------------------------------------------------------------------------- */

bool yb_valid_id(const char *s);                 /* ^[a-z0-9][a-z0-9_-]{0,31}$ */
bool yb_valid_domain_device_id(const char *s);   /* ^[a-z2-7]{16}$ */
bool yb_valid_subdomain_label(const char *s);    /* 1..63 [a-z0-9-], ends alnum */
bool yb_valid_tls_name(const char *s);           /* lowercase DNS name or IPv4 */
bool yb_valid_ipv4(const char *s);
bool yb_valid_cidr_v4(const char *s);            /* canonical network address */
bool yb_valid_token(const char *s);              /* 43 base64url chars */
bool yb_valid_hex32(const char *s);              /* 32 lowercase hex chars */
bool yb_valid_code(const char *s);               /* 1..31 uppercase/digit/_ */
bool yb_cidr_subset(const char *sub, const char *parent);

/* -------------------------------------------------------------------------
 * Message structs (subset needed by the device)
 * ------------------------------------------------------------------------- */

#define YB_MAX_RANGES       8
#define YB_MAX_SOURCES      8
#define YB_MAX_RULES_SYNC   32

/* Board-local rule snapshot/result capacity.  S3 holds 32 rules, classic
 * ESP32 8; keeping the structs board-sized avoids large fixed buffers on the
 * tightly constrained classic target while preserving the 32-rule wire cap. */
#if defined(YB_BOARD_MAX_RULES) && (YB_BOARD_MAX_RULES < YB_MAX_RULES_SYNC)
#define YB_DEVICE_RULES_MAX YB_BOARD_MAX_RULES
#else
#define YB_DEVICE_RULES_MAX YB_MAX_RULES_SYNC
#endif

typedef struct {
    uint16_t lo;
    uint16_t hi;
} yb_port_range_t;

typedef struct {
    yb_port_range_t port_ranges[YB_MAX_RANGES];
    int port_range_count;
    char source_cidrs[YB_MAX_SOURCES][20];
    int source_cidr_count;
    int max_rules;
    int max_sessions;
    int max_pending;
    int bandwidth_kbps;
    int queue_timeout_ms;
    int max_queued;
    bool domain; /* domain-mode limits omit portRanges/sourceCidrs */
} yb_limits_t;

typedef struct {
    char control_id[33];
    int heartbeat_sec;
    int dead_sec;
    yb_limits_t limits;
    bool domain_mode;
} yb_auth_ok_t;

typedef struct {
    char id[33];
    uint32_t gen;
    /* Legacy (port/ACL) schema. */
    uint16_t remote_port;
    char allowed_sources[YB_MAX_SOURCES][20];
    int allowed_source_count;
    /* Domain-mode schema. */
    bool domain;
    char service_type[8]; /* http | https | tcp */
    char subdomain[64];   /* normalized label or empty */
    char tls_name[254];   /* https only */
    int max_sessions;
    int idle_timeout_sec;
    int bandwidth_kbps;
} yb_rule_wire_t;

typedef struct {
    char id[33];
    uint32_t gen;
    char code[32];
    bool has_bound_port;
    uint16_t bound_port;
    bool domain;
    bool has_public_host;
    char public_host[254];
} yb_rule_result_item_t;

typedef struct {
    uint32_t rev;
    yb_rule_result_item_t results[YB_DEVICE_RULES_MAX];
    int count;
} yb_rule_result_t;

typedef struct {
    char control_id[33];
    char rule_id[33];
    uint32_t gen;
    char session_id[33];
    char ticket[44];
    char peer_ip[16];
    uint16_t peer_port;
} yb_open_t;

typedef struct {
    char session_id[33];
    char code[32];
} yb_session_event_t;

typedef struct {
    char control_id[33];
    uint32_t seq;
    uint32_t queued;
    uint32_t pending;
    uint32_t active;
    uint32_t queue_timeouts;
    uint32_t quota_drops;
    uint32_t acl_drops;
    uint32_t pair_timeouts;
} yb_stats_t;

typedef struct {
    char control_id[33];
    char rule_id[33];
    uint32_t gen;
    char code[32];
} yb_rule_down_t;

typedef struct {
    char control_id[33];
    char rule_id[33];
    uint32_t gen;
    char session_id[33];
    char ticket[44];
} yb_bind_t;

typedef struct {
    char code[32];
    bool retryable;
} yb_error_t;

/* -------------------------------------------------------------------------
 * Builders — write a complete frame into buf (cap bytes), *out_len set.
 * Return ESP_OK, ESP_ERR_INVALID_ARG, ESP_ERR_INVALID_SIZE or ESP_ERR_NO_MEM.
 * ------------------------------------------------------------------------- */

esp_err_t yb_build_auth(uint32_t request_id, const char *device_id, const char *token,
                        const char *firmware, int max_rules, int max_sessions, int max_pending,
                        uint8_t *buf, size_t cap, size_t *out_len);
esp_err_t yb_build_probe(uint32_t request_id, const char *device_id, const char *token,
                         const char *firmware, int max_rules, int max_sessions, int max_pending,
                         uint8_t *buf, size_t cap, size_t *out_len);
esp_err_t yb_build_ping(uint32_t request_id, uint8_t *buf, size_t cap, size_t *out_len);
esp_err_t yb_build_rule_sync(uint32_t request_id, uint32_t rev,
                             const yb_rule_wire_t *rules, int rule_count,
                             uint8_t *buf, size_t cap, size_t *out_len);
esp_err_t yb_build_open_error(const char *session_id, const char *code,
                              uint8_t *buf, size_t cap, size_t *out_len);
esp_err_t yb_build_cancel(const char *session_id, const char *code,
                          uint8_t *buf, size_t cap, size_t *out_len);
esp_err_t yb_build_bind(uint32_t request_id, const yb_bind_t *bind,
                        uint8_t *buf, size_t cap, size_t *out_len);
esp_err_t yb_build_ready(uint32_t request_id, const char *session_id,
                         uint8_t *buf, size_t cap, size_t *out_len);
esp_err_t yb_build_rst(const char *code, uint8_t *buf, size_t cap, size_t *out_len);
esp_err_t yb_build_data(const uint8_t *data, size_t len,
                        uint8_t *buf, size_t cap, size_t *out_len);
esp_err_t yb_build_fin(uint8_t *buf, size_t cap, size_t *out_len);

/* -------------------------------------------------------------------------
 * Parsers — body is the frame payload (not including the 12-byte header).
 * Return true on success. Unknown fields / wrong types / bounds fail.
 * ------------------------------------------------------------------------- */

bool yb_parse_auth_ok(const char *body, size_t len, yb_auth_ok_t *out);
bool yb_parse_probe_ok(const char *body, size_t len, yb_limits_t *out);
bool yb_parse_pong(const char *body, size_t len);
bool yb_parse_rule_result(const char *body, size_t len, yb_rule_result_t *out);
bool yb_parse_open(const char *body, size_t len, yb_open_t *out);
bool yb_parse_open_error(const char *body, size_t len, yb_session_event_t *out);
bool yb_parse_cancel(const char *body, size_t len, yb_session_event_t *out);
bool yb_parse_stats(const char *body, size_t len, yb_stats_t *out);
bool yb_parse_rule_down(const char *body, size_t len, yb_rule_down_t *out);
bool yb_parse_ready(const char *body, size_t len, char session_id_out[33]);
bool yb_parse_bind(const char *body, size_t len, yb_bind_t *out);
bool yb_parse_rst(const char *body, size_t len, char code_out[32]);
bool yb_parse_error(const char *body, size_t len, yb_error_t *out);

#ifdef __cplusplus
}
#endif
