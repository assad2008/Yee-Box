#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "esp_err.h"
#include "cJSON.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef bool (*ota_selfcheck_fn)(void *arg);

esp_err_t ota_manager_init(void);
typedef void (*ota_boot_confirmed_fn)(void *arg);
void ota_manager_set_boot_confirmed_cb(ota_boot_confirmed_fn fn, void *arg);
void ota_manager_set_pause_callbacks(void (*pause_fn)(void *), void (*resume_fn)(void *), void *arg);
void ota_manager_set_selfcheck_cb(ota_selfcheck_fn fn, void *arg);

cJSON *ota_manager_status_json(void);

/* Preflight checks the cached image header/descriptor without pausing the
 * tunnel. On success fills to_version (string) and returns ESP_OK. */
bool ota_manager_preflight(uint32_t content_length, const uint8_t *header, size_t header_len,
                           char *to_version, size_t to_ver_sz,
                           char *code, size_t code_sz, char *msg, size_t msg_sz);

/* Start upload after preflight: pauses services, sets maintenance lock,
 * begins OTA and writes the cached header bytes. */
esp_err_t ota_manager_begin(uint32_t content_length, const uint8_t *header, size_t header_len,
                            char *code, size_t code_sz, char *msg, size_t msg_sz);

esp_err_t ota_manager_write(const uint8_t *data, size_t len,
                            char *code, size_t code_sz, char *msg, size_t msg_sz);

/* Finalize verification & boot slot selection. On success caller must send
 * 202 then call ota_manager_reboot(). */
esp_err_t ota_manager_finish(uint32_t total_written,
                             char *code, size_t code_sz, char *msg, size_t msg_sz);

void ota_manager_abort(bool interrupted, const char *code, const char *msg);
void ota_manager_reboot(void);

/* Version helpers shared with web UI precheck */
bool ota_version_parse(const char *s, int *a, int *b, int *c);
int ota_version_compare(const char *x, const char *y);

#ifdef __cplusplus
}
#endif
