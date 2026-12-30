#include "yb_protocol.h"

#include <ctype.h>
#include <stdio.h>
#include <string.h>

/* ------------------------------------------------------------------------- */
/* Frame helpers                                                             */
/* ------------------------------------------------------------------------- */

bool yb_type_is_known(uint8_t type)
{
    switch (type) {
    case YB_MSG_AUTH:
    case YB_MSG_AUTH_OK:
    case YB_MSG_PROBE:
    case YB_MSG_PROBE_OK:
    case YB_MSG_PING:
    case YB_MSG_PONG:
    case YB_MSG_RULE_SYNC:
    case YB_MSG_RULE_RESULT:
    case YB_MSG_OPEN:
    case YB_MSG_OPEN_ERROR:
    case YB_MSG_CANCEL:
    case YB_MSG_STATS:
    case YB_MSG_RULE_DOWN:
    case YB_MSG_BIND:
    case YB_MSG_READY:
    case YB_MSG_DATA:
    case YB_MSG_FIN:
    case YB_MSG_RST:
    case YB_MSG_ERROR:
        return true;
    default:
        return false;
    }
}

bool yb_type_is_json(uint8_t type)
{
    switch (type) {
    case YB_MSG_DATA:
    case YB_MSG_FIN:
        return false;
    default:
        return yb_type_is_known(type);
    }
}

uint32_t yb_type_max_body(uint8_t type)
{
    switch (type) {
    case YB_MSG_FIN:
        return 0;
    case YB_MSG_DATA:
        return YB_DATA_MAX;
    case YB_MSG_AUTH_OK:
    case YB_MSG_PROBE_OK:
    case YB_MSG_RULE_SYNC:
    case YB_MSG_RULE_RESULT:
    case YB_MSG_STATS:
        return YB_JSON_MAX;
    case YB_MSG_AUTH:
    case YB_MSG_PROBE:
    case YB_MSG_PING:
    case YB_MSG_PONG:
    case YB_MSG_OPEN:
    case YB_MSG_OPEN_ERROR:
    case YB_MSG_CANCEL:
    case YB_MSG_RULE_DOWN:
    case YB_MSG_BIND:
    case YB_MSG_READY:
    case YB_MSG_RST:
    case YB_MSG_ERROR:
        return YB_JSON_SMALL_MAX;
    default:
        return 0;
    }
}

static bool type_length_valid(uint8_t type, uint32_t length)
{
    if (!yb_type_is_known(type)) {
        return false;
    }
    if (type == YB_MSG_FIN) {
        return length == 0;
    }
    uint32_t max = yb_type_max_body(type);
    return length >= 1 && length <= max;
}

yb_frame_result_t yb_frame_decode_header(const uint8_t in[YB_HEADER_SIZE], yb_header_t *out)
{
    yb_header_t h;
    h.magic = (uint16_t)(((uint16_t)in[0] << 8) | in[1]);
    h.version = in[2];
    h.type = in[3];
    h.request_id = ((uint32_t)in[4] << 24) | ((uint32_t)in[5] << 16) |
                   ((uint32_t)in[6] << 8) | (uint32_t)in[7];
    h.length = ((uint32_t)in[8] << 24) | ((uint32_t)in[9] << 16) |
               ((uint32_t)in[10] << 8) | (uint32_t)in[11];

    if (h.magic != YB_MAGIC) {
        return YB_FRAME_BAD_MAGIC;
    }
    if (h.version != YB_VERSION) {
        return YB_FRAME_BAD_VERSION;
    }
    if (!yb_type_is_known(h.type)) {
        return YB_FRAME_BAD_TYPE;
    }
    if (!type_length_valid(h.type, h.length)) {
        return YB_FRAME_BAD_LENGTH;
    }
    if (out) {
        *out = h;
    }
    return YB_FRAME_OK;
}

esp_err_t yb_frame_encode_header(const yb_header_t *h, uint8_t out[YB_HEADER_SIZE])
{
    if (!h || !out) {
        return ESP_ERR_INVALID_ARG;
    }
    if (!type_length_valid(h->type, h->length)) {
        return ESP_ERR_INVALID_SIZE;
    }
    out[0] = (uint8_t)(YB_MAGIC >> 8);
    out[1] = (uint8_t)(YB_MAGIC & 0xFF);
    out[2] = YB_VERSION;
    out[3] = h->type;
    out[4] = (uint8_t)(h->request_id >> 24);
    out[5] = (uint8_t)(h->request_id >> 16);
    out[6] = (uint8_t)(h->request_id >> 8);
    out[7] = (uint8_t)(h->request_id);
    out[8] = (uint8_t)(h->length >> 24);
    out[9] = (uint8_t)(h->length >> 16);
    out[10] = (uint8_t)(h->length >> 8);
    out[11] = (uint8_t)(h->length);
    return ESP_OK;
}

bool yb_type_valid_from_device(uint8_t type)
{
    switch (type) {
    case YB_MSG_AUTH:
    case YB_MSG_PROBE:
    case YB_MSG_PING:
    case YB_MSG_RULE_SYNC:
    case YB_MSG_OPEN_ERROR:
    case YB_MSG_CANCEL:
    case YB_MSG_BIND:
    case YB_MSG_DATA:
    case YB_MSG_FIN:
    case YB_MSG_RST:
        return true;
    default:
        return false;
    }
}

bool yb_type_valid_from_server(uint8_t type)
{
    switch (type) {
    case YB_MSG_AUTH_OK:
    case YB_MSG_PROBE_OK:
    case YB_MSG_PONG:
    case YB_MSG_RULE_RESULT:
    case YB_MSG_OPEN:
    case YB_MSG_CANCEL:
    case YB_MSG_STATS:
    case YB_MSG_RULE_DOWN:
    case YB_MSG_READY:
    case YB_MSG_DATA:
    case YB_MSG_FIN:
    case YB_MSG_RST:
    case YB_MSG_ERROR:
        return true;
    default:
        return false;
    }
}

/* ------------------------------------------------------------------------- */
/* Validation helpers                                                        */
/* ------------------------------------------------------------------------- */

bool yb_valid_id(const char *s)
{
    if (!s) {
        return false;
    }
    size_t n = strlen(s);
    if (n < 1 || n > 32) {
        return false;
    }
    if (!((s[0] >= 'a' && s[0] <= 'z') || (s[0] >= '0' && s[0] <= '9'))) {
        return false;
    }
    for (size_t i = 1; i < n; i++) {
        char c = s[i];
        if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' || c == '-')) {
            return false;
        }
    }
    return true;
}

bool yb_valid_domain_device_id(const char *s)
{
    if (!s || strlen(s) != 16) {
        return false;
    }
    for (size_t i = 0; i < 16; i++) {
        char c = s[i];
        if (!((c >= 'a' && c <= 'z') || (c >= '2' && c <= '7'))) {
            return false;
        }
    }
    return true;
}

bool yb_valid_subdomain_label(const char *s)
{
    if (!s) {
        return false;
    }
    size_t n = strlen(s);
    if (n < 1 || n > 63) {
        return false;
    }
    if (!((s[0] >= 'a' && s[0] <= 'z') || (s[0] >= '0' && s[0] <= '9')) ||
        !((s[n - 1] >= 'a' && s[n - 1] <= 'z') || (s[n - 1] >= '0' && s[n - 1] <= '9'))) {
        return false;
    }
    for (size_t i = 0; i < n; i++) {
        char c = s[i];
        if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-')) {
            return false;
        }
    }
    return true;
}

static bool parse_ipv4_u32(const char *s, size_t len, uint32_t *out);

bool yb_valid_tls_name(const char *s)
{
    if (!s || s[0] == '\0') {
        return false;
    }
    if (yb_valid_ipv4(s)) {
        return true;
    }
    size_t n = strlen(s);
    if (n > 253) {
        return false;
    }
    size_t label = 0;
    char prev = '-';
    for (size_t i = 0; i < n; i++) {
        char c = s[i];
        if (c == '.') {
            if (label == 0 || prev == '-') {
                return false;
            }
            label = 0;
            prev = '.';
            continue;
        }
        if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-')) {
            return false;
        }
        if (c == '-' && label == 0) {
            return false;
        }
        label++;
        if (label > 63) {
            return false;
        }
        prev = c;
    }
    return label > 0 && prev != '-';
}

static bool parse_ipv4_u32(const char *s, size_t len, uint32_t *out)
{
    if (!s || len == 0 || len > 15) {
        return false;
    }
    uint32_t addr = 0;
    size_t i = 0;
    for (int oct = 0; oct < 4; oct++) {
        if (i >= len) {
            return false;
        }
        size_t start = i;
        unsigned v = 0;
        while (i < len && s[i] != '.') {
            if (s[i] < '0' || s[i] > '9') {
                return false;
            }
            v = v * 10u + (unsigned)(s[i] - '0');
            if (v > 255u) {
                return false;
            }
            i++;
        }
        size_t digits = i - start;
        if (digits == 0 || digits > 3) {
            return false;
        }
        if (digits > 1 && s[start] == '0') {
            return false; /* reject leading zeros */
        }
        addr = (addr << 8) | v;
        if (oct < 3) {
            if (i >= len || s[i] != '.') {
                return false;
            }
            i++;
        }
    }
    if (i != len) {
        return false;
    }
    if (out) {
        *out = addr;
    }
    return true;
}

bool yb_valid_ipv4(const char *s)
{
    if (!s) {
        return false;
    }
    return parse_ipv4_u32(s, strlen(s), NULL);
}

static bool parse_cidr_v4_u32(const char *s, uint32_t *addr_out, int *prefix_out)
{
    if (!s) {
        return false;
    }
    const char *slash = strchr(s, '/');
    if (!slash) {
        return false;
    }
    size_t ip_len = (size_t)(slash - s);
    uint32_t addr = 0;
    if (!parse_ipv4_u32(s, ip_len, &addr)) {
        return false;
    }
    const char *p = slash + 1;
    size_t plen = strlen(p);
    if (plen == 0 || plen > 2) {
        return false;
    }
    if (plen > 1 && p[0] == '0') {
        return false;
    }
    int prefix = 0;
    for (size_t i = 0; i < plen; i++) {
        if (p[i] < '0' || p[i] > '9') {
            return false;
        }
        prefix = prefix * 10 + (p[i] - '0');
    }
    if (prefix < 0 || prefix > 32) {
        return false;
    }
    uint32_t mask = prefix == 0 ? 0u : (0xFFFFFFFFu << (32 - prefix));
    if ((addr & ~mask) != 0) {
        return false; /* not a network address */
    }
    if (addr_out) {
        *addr_out = addr;
    }
    if (prefix_out) {
        *prefix_out = prefix;
    }
    return true;
}

bool yb_valid_cidr_v4(const char *s)
{
    return parse_cidr_v4_u32(s, NULL, NULL);
}

bool yb_valid_token(const char *s)
{
    if (!s) {
        return false;
    }
    size_t n = strlen(s);
    if (n != 43) {
        return false;
    }
    for (size_t i = 0; i < n; i++) {
        char c = s[i];
        if (!((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
              (c >= '0' && c <= '9') || c == '-' || c == '_')) {
            return false;
        }
    }
    return true;
}

bool yb_valid_hex32(const char *s)
{
    if (!s) {
        return false;
    }
    if (strlen(s) != 32) {
        return false;
    }
    for (size_t i = 0; i < 32; i++) {
        char c = s[i];
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) {
            return false;
        }
    }
    return true;
}

bool yb_valid_code(const char *s)
{
    if (!s) {
        return false;
    }
    size_t n = strlen(s);
    if (n < 1 || n > 31) {
        return false;
    }
    for (size_t i = 0; i < n; i++) {
        char c = s[i];
        if (!((c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_')) {
            return false;
        }
    }
    return true;
}

bool yb_cidr_subset(const char *sub, const char *parent)
{
    uint32_t sa = 0, pa = 0;
    int sp = 0, pp = 0;
    if (!parse_cidr_v4_u32(sub, &sa, &sp) || !parse_cidr_v4_u32(parent, &pa, &pp)) {
        return false;
    }
    if (sp < pp) {
        return false;
    }
    uint32_t pmask = pp == 0 ? 0u : (0xFFFFFFFFu << (32 - pp));
    return (sa & pmask) == pa;
}
