#pragma once

#include <sys/types.h>

#define ESP_TLS_ERR_SSL_WANT_READ  (-0x6900)
#define ESP_TLS_ERR_SSL_WANT_WRITE (-0x6880)

typedef struct {
    const void *buf;
    size_t len;
    ssize_t ret;
} esp_tls_t;

static inline ssize_t esp_tls_conn_write(esp_tls_t *tls, const void *buf, size_t len)
{
    tls->buf = buf;
    tls->len = len;
    return tls->ret;
}
