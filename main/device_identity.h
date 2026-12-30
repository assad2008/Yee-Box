#pragma once

#include <stddef.h>
#include "esp_err.h"

esp_err_t device_identity_init(void);

const char *device_identity_cert_pem(size_t *len);
const char *device_identity_key_pem(size_t *len);
void device_identity_release_pem(void);
const char *device_identity_hostname(void);
const char *device_identity_fingerprint(void);

/* Stable 16-character lowercase Base32 tunnel device id stored in the
 * factory namespace (nvs/yb_factory, key "tunnel_id"). Generated once with
 * esp_fill_random and written/read back before use. Returns an error instead of
 * regenerating when NVS cannot be read. Retained across reboot/OTA/factory
 * reset of the user configuration. */
esp_err_t device_identity_tunnel_id(char out[17]);
