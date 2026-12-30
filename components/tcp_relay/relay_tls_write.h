#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "esp_tls.h"

/* The header and ring storage remain pinned until the frame is committed.
 * A fresh loop budget must never resize an outstanding mbedTLS write. */
typedef struct {
    const uint8_t *buf;
    size_t len;
    bool want_read;
} relay_write_retry_t;

static inline bool relay_tls_write(esp_tls_t *tls, relay_write_retry_t *retry,
                                   const uint8_t *buf, size_t len, size_t *written)
{
    *written = 0;
    if (retry->buf) {
        if (buf != retry->buf || len < retry->len) return false;
        len = retry->len;
    }
    ssize_t ret = esp_tls_conn_write(tls, buf, len);
    if (ret == ESP_TLS_ERR_SSL_WANT_WRITE || ret == ESP_TLS_ERR_SSL_WANT_READ) {
        retry->buf = buf;
        retry->len = len;
        retry->want_read = ret == ESP_TLS_ERR_SSL_WANT_READ;
        return true;
    }
    if (ret <= 0 || (size_t)ret > len) return false;
    *retry = (relay_write_retry_t){0};
    *written = (size_t)ret;
    return true;
}
