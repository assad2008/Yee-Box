#pragma once

#include <stddef.h>
#include "esp_err.h"

esp_err_t device_identity_init(void);

const char *device_identity_cert_pem(size_t *len);
const char *device_identity_key_pem(size_t *len);
void device_identity_release_pem(void);
const char *device_identity_hostname(void);
const char *device_identity_fingerprint(void);
