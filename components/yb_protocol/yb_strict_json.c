#include "yb_protocol.h"

#include <string.h>

#define YB_JSON_MAX_DEPTH         12
#define YB_JSON_MAX_KEYS_PER_OBJ  16
#define YB_JSON_KEY_BUF           64
#define YB_JSON_NEST_MAX          64

typedef struct {
    const char *p;
    const char *end;
    int depth;
} jp_t;

typedef struct {
    size_t n;
    char buf[YB_JSON_NEST_MAX];
} jbuf_t;

static bool jbuf_put(jbuf_t *b, const void *data, size_t len, size_t limit)
{
    if (b->n + len >= limit) {
        return false;
    }
    memcpy(b->buf + b->n, data, len);
    b->n += len;
    return true;
}

static void skip_ws(jp_t *j)
{
    while (j->p < j->end) {
        char c = *j->p;
        if (c == ' ' || c == '\t' || c == '\n' || c == '\r') {
            j->p++;
        } else {
            break;
        }
    }
}

static int hex_val(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static bool parse_hex4(jp_t *j, uint32_t *out)
{
    if (j->end - j->p < 4) {
        return false;
    }
    uint32_t v = 0;
    for (int i = 0; i < 4; i++) {
        int h = hex_val(j->p[i]);
        if (h < 0) {
            return false;
        }
        v = (v << 4) | (uint32_t)h;
    }
    j->p += 4;
    *out = v;
    return true;
}

static bool encode_utf8(uint32_t cp, jbuf_t *out, size_t limit)
{
    char tmp[4];
    size_t n = 0;
    if (cp < 0x80) {
        tmp[0] = (char)cp;
        n = 1;
    } else if (cp < 0x800) {
        tmp[0] = (char)(0xC0 | (cp >> 6));
        tmp[1] = (char)(0x80 | (cp & 0x3F));
        n = 2;
    } else if (cp < 0x10000) {
        tmp[0] = (char)(0xE0 | (cp >> 12));
        tmp[1] = (char)(0x80 | ((cp >> 6) & 0x3F));
        tmp[2] = (char)(0x80 | (cp & 0x3F));
        n = 3;
    } else {
        tmp[0] = (char)(0xF0 | (cp >> 18));
        tmp[1] = (char)(0x80 | ((cp >> 12) & 0x3F));
        tmp[2] = (char)(0x80 | ((cp >> 6) & 0x3F));
        tmp[3] = (char)(0x80 | (cp & 0x3F));
        n = 4;
    }
    return jbuf_put(out, tmp, n, limit);
}

/* decode != NULL: store decoded UTF-8.  limit is the max buffer usable
 * (including trailing NUL); pass 0 when the decoded value is not needed. */
static bool parse_string(jp_t *j, jbuf_t *decode, size_t limit)
{
    if (j->p >= j->end || *j->p != '"') {
        return false;
    }
    j->p++;
    if (decode) {
        decode->n = 0;
    }
    while (j->p < j->end) {
        unsigned char c = (unsigned char)*j->p++;
        if (c == '"') {
            if (decode) {
                if (decode->n >= limit) {
                    return false;
                }
                decode->buf[decode->n] = '\0';
            }
            return true;
        }
        if (c < 0x20) {
            return false;
        }
        if (c == '\\') {
            if (j->p >= j->end) {
                return false;
            }
            char e = *j->p++;
            if (e == 'u') {
                uint32_t cp = 0;
                if (!parse_hex4(j, &cp)) {
                    return false;
                }
                if (cp >= 0xD800 && cp <= 0xDBFF) {
                    if (j->end - j->p < 2 || j->p[0] != '\\' || j->p[1] != 'u') {
                        return false;
                    }
                    j->p += 2;
                    uint32_t low = 0;
                    if (!parse_hex4(j, &low) || low < 0xDC00 || low > 0xDFFF) {
                        return false;
                    }
                    cp = 0x10000 + ((cp - 0xD800) << 10) + (low - 0xDC00);
                } else if (cp >= 0xDC00 && cp <= 0xDFFF) {
                    return false;
                }
                if (cp == 0) {
                    return false; /* NUL would truncate C strings */
                }
                if (decode && !encode_utf8(cp, decode, limit)) {
                    return false;
                }
            } else {
                char out;
                switch (e) {
                case '"':  out = '"';  break;
                case '\\': out = '\\'; break;
                case '/':  out = '/';  break;
                case 'b':  out = '\b'; break;
                case 'f':  out = '\f'; break;
                case 'n':  out = '\n'; break;
                case 'r':  out = '\r'; break;
                case 't':  out = '\t'; break;
                default:   return false;
                }
                if (decode && !jbuf_put(decode, &out, 1, limit)) {
                    return false;
                }
            }
        } else if (c < 0x80) {
            if (decode && !jbuf_put(decode, &c, 1, limit)) {
                return false;
            }
        } else {
            int extra;
            uint32_t cp;
            if ((c & 0xE0) == 0xC0) {
                if (c < 0xC2) return false;
                extra = 1;
                cp = c & 0x1F;
            } else if ((c & 0xF0) == 0xE0) {
                extra = 2;
                cp = c & 0x0F;
            } else if ((c & 0xF8) == 0xF0) {
                if (c > 0xF4) return false;
                extra = 3;
                cp = c & 0x07;
            } else {
                return false;
            }
            if (j->end - j->p < extra) {
                return false;
            }
            const char *seq = j->p - 1;
            for (int i = 0; i < extra; i++) {
                unsigned char cc = (unsigned char)j->p[i];
                if ((cc & 0xC0) != 0x80) {
                    return false;
                }
                cp = (cp << 6) | (cc & 0x3F);
            }
            j->p += extra;
            if ((extra == 2 && cp < 0x800) ||
                (extra == 3 && cp < 0x10000) ||
                (cp >= 0xD800 && cp <= 0xDFFF) ||
                cp > 0x10FFFF) {
                return false;
            }
            if (decode && !jbuf_put(decode, seq, (size_t)extra + 1, limit)) {
                return false;
            }
        }
    }
    return false;
}

static bool parse_number(jp_t *j)
{
    const char *p = j->p;
    if (p < j->end && *p == '-') {
        p++;
    }
    if (p >= j->end) {
        return false;
    }
    if (*p == '0') {
        p++;
    } else if (*p >= '1' && *p <= '9') {
        while (p < j->end && *p >= '0' && *p <= '9') {
            p++;
        }
    } else {
        return false;
    }
    if (p < j->end && *p == '.') {
        p++;
        if (p >= j->end || *p < '0' || *p > '9') {
            return false;
        }
        while (p < j->end && *p >= '0' && *p <= '9') {
            p++;
        }
    }
    if (p < j->end && (*p == 'e' || *p == 'E')) {
        p++;
        if (p < j->end && (*p == '+' || *p == '-')) {
            p++;
        }
        if (p >= j->end || *p < '0' || *p > '9') {
            return false;
        }
        while (p < j->end && *p >= '0' && *p <= '9') {
            p++;
        }
    }
    j->p = p;
    return true;
}

static bool parse_value(jp_t *j);

static bool parse_array(jp_t *j)
{
    if (++j->depth > YB_JSON_MAX_DEPTH) {
        return false;
    }
    j->p++; /* '[' */
    skip_ws(j);
    if (j->p < j->end && *j->p == ']') {
        j->p++;
        j->depth--;
        return true;
    }
    for (;;) {
        if (!parse_value(j)) {
            return false;
        }
        skip_ws(j);
        if (j->p >= j->end) {
            return false;
        }
        if (*j->p == ',') {
            j->p++;
            continue;
        }
        if (*j->p == ']') {
            j->p++;
            j->depth--;
            return true;
        }
        return false;
    }
}

static uint64_t hash_key(const char *s, size_t n)
{
    uint64_t h = 1469598103934665603ull;
    for (size_t i = 0; i < n; i++) {
        h ^= (unsigned char)s[i];
        h *= 1099511628211ull;
    }
    return h;
}

static bool parse_object(jp_t *j)
{
    if (++j->depth > YB_JSON_MAX_DEPTH) {
        return false;
    }
    j->p++; /* '{' */
    skip_ws(j);
    if (j->p < j->end && *j->p == '}') {
        j->p++;
        j->depth--;
        return true;
    }
    uint64_t seen[YB_JSON_MAX_KEYS_PER_OBJ];
    int seen_count = 0;
    jbuf_t key;
    for (;;) {
        skip_ws(j);
        if (!parse_string(j, &key, YB_JSON_KEY_BUF)) {
            return false;
        }
        uint64_t h = hash_key(key.buf, key.n);
        for (int i = 0; i < seen_count; i++) {
            if (seen[i] == h) {
                return false; /* duplicate key */
            }
        }
        if (seen_count >= YB_JSON_MAX_KEYS_PER_OBJ) {
            return false;
        }
        seen[seen_count++] = h;

        skip_ws(j);
        if (j->p >= j->end || *j->p != ':') {
            return false;
        }
        j->p++;
        if (!parse_value(j)) {
            return false;
        }
        skip_ws(j);
        if (j->p >= j->end) {
            return false;
        }
        if (*j->p == ',') {
            j->p++;
            continue;
        }
        if (*j->p == '}') {
            j->p++;
            j->depth--;
            return true;
        }
        return false;
    }
}

static bool parse_value(jp_t *j)
{
    skip_ws(j);
    if (j->p >= j->end) {
        return false;
    }
    char c = *j->p;
    if (c == '{') {
        return parse_object(j);
    }
    if (c == '[') {
        return parse_array(j);
    }
    if (c == '"') {
        return parse_string(j, NULL, 0);
    }
    if (c == '-' || (c >= '0' && c <= '9')) {
        return parse_number(j);
    }
    if (j->end - j->p >= 4 && memcmp(j->p, "true", 4) == 0) {
        j->p += 4;
        return true;
    }
    if (j->end - j->p >= 5 && memcmp(j->p, "false", 5) == 0) {
        j->p += 5;
        return true;
    }
    if (j->end - j->p >= 4 && memcmp(j->p, "null", 4) == 0) {
        j->p += 4;
        return true;
    }
    return false;
}

bool yb_json_validate_object_limit(const char *buf, size_t len, size_t max_len)
{
    if (!buf || len == 0 || len > max_len) {
        return false;
    }
    jp_t j = { .p = buf, .end = buf + len, .depth = 0 };
    skip_ws(&j);
    if (j.p >= j.end || *j.p != '{') {
        return false;
    }
    if (!parse_object(&j)) {
        return false;
    }
    skip_ws(&j);
    return j.p == j.end;
}

bool yb_json_parse_object_limit(const char *buf, size_t len, size_t max_len, cJSON **out)
{
    if (!yb_json_validate_object_limit(buf, len, max_len)) {
        return false;
    }
    cJSON *root = cJSON_ParseWithLength(buf, len);
    if (!root || !cJSON_IsObject(root)) {
        if (root) {
            cJSON_Delete(root);
        }
        return false;
    }
    if (out) {
        *out = root;
    } else {
        cJSON_Delete(root);
    }
    return true;
}

bool yb_json_validate_object(const char *buf, size_t len)
{
    return yb_json_validate_object_limit(buf, len, YB_JSON_MAX);
}

bool yb_json_parse_object(const char *buf, size_t len, cJSON **out)
{
    return yb_json_parse_object_limit(buf, len, YB_JSON_MAX, out);
}
