#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "esp_err.h"

#ifdef __cplusplus
extern "C" {
#endif

#define YB_AUTH_USERNAME        "admin"
#define YB_AUTH_DEFAULT_PASSWORD "admin123654!"

typedef enum {
    AUTH_LOGIN_OK = 0,
    AUTH_LOGIN_INVALID,
    AUTH_LOGIN_RATE_LIMITED,
    AUTH_LOGIN_UNAVAILABLE,
} auth_login_result_t;

typedef struct {
    char session_id[65];
    char csrf_token[65];
    bool default_password;
} auth_session_t;

esp_err_t auth_init(void);
bool auth_ready(void);
bool auth_account_corrupt(void);
bool auth_default_password_in_use(void);

auth_login_result_t auth_login(const char *username, const char *password,
                               const char *source_ip, auth_session_t *out,
                               int *retry_after_sec);
bool auth_validate_session(const char *session_id, bool touch);
void auth_logout(const char *session_id);
void auth_logout_all(void);
bool auth_session_csrf(const char *session_id, char out[65]);

/* Verify password for a sensitive action.  Applies rate limiting. */
bool auth_verify_password(const char *password, const char *source_ip,
                          bool *rate_limited, int *retry_after_sec);

bool auth_change_password(const char *session_id, const char *current_password,
                          const char *new_password, char *err_code, size_t code_sz,
                          char *err_msg, size_t msg_sz);

/* One-time confirmation ticket bound to session + action + revision (60 s). */
esp_err_t auth_confirm_create(const char *session_id, const char *action,
                              const char *password, const char *source_ip,
                              uint32_t revision, char out_token[65],
                              char *err_code, size_t code_sz,
                              char *err_msg, size_t msg_sz);
bool auth_confirm_consume(const char *session_id, const char *action,
                          uint32_t revision, const char *token);

/* Restore the account record from the factory baseline (factory reset path)
 * and revoke all sessions. */
esp_err_t auth_factory_reset(void);

#ifdef __cplusplus
}
#endif
