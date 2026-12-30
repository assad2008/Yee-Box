#include "yb_protocol.h"

#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* ------------------------------------------------------------------------- */
/* JSON field helpers                                                        */
/* ------------------------------------------------------------------------- */

static bool only_fields(cJSON *o, const char *const *allowed, int n)
{
    if (!cJSON_IsObject(o)) {
        return false;
    }
    for (cJSON *c = o->child; c; c = c->next) {
        bool ok = false;
        for (int i = 0; i < n; i++) {
            if (strcmp(c->string, allowed[i]) == 0) {
                ok = true;
                break;
            }
        }
        if (!ok) {
            return false;
        }
    }
    return true;
}

static cJSON *field(cJSON *o, const char *name)
{
    return cJSON_GetObjectItemCaseSensitive(o, name);
}

static bool get_str(cJSON *o, const char *name, char *out, size_t cap)
{
    cJSON *it = field(o, name);
    if (!it || !cJSON_IsString(it) || !it->valuestring) {
        return false;
    }
    size_t n = strlen(it->valuestring);
    if (n >= cap) {
        return false;
    }
    memcpy(out, it->valuestring, n + 1);
    return true;
}

static bool get_str_validate(cJSON *o, const char *name, bool (*validate)(const char *))
{
    cJSON *it = field(o, name);
    if (!it || !cJSON_IsString(it) || !it->valuestring) {
        return false;
    }
    return validate ? validate(it->valuestring) : true;
}

static bool get_int(cJSON *o, const char *name, long long lo, long long hi, long long *out)
{
    cJSON *it = field(o, name);
    if (!it || !cJSON_IsNumber(it)) {
        return false;
    }
    double d = it->valuedouble;
    if (!(d >= (double)lo && d <= (double)hi)) {
        return false;
    }
    long long v = (long long)d;
    if ((double)v != d) {
        return false;
    }
    if (out) {
        *out = v;
    }
    return true;
}

static bool get_bool(cJSON *o, const char *name, bool *out)
{
    cJSON *it = field(o, name);
    if (!it || !cJSON_IsBool(it)) {
        return false;
    }
    *out = cJSON_IsTrue(it);
    return true;
}

static bool get_string_array(cJSON *o, const char *name, char out[][20], int max,
                             int *count_out, bool (*validate)(const char *))
{
    cJSON *arr = field(o, name);
    if (!arr || !cJSON_IsArray(arr)) {
        return false;
    }
    int n = cJSON_GetArraySize(arr);
    if (n < 0 || n > max) {
        return false;
    }
    int i = 0;
    for (cJSON *it = arr->child; it; it = it->next) {
        if (!cJSON_IsString(it) || !it->valuestring) {
            return false;
        }
        size_t len = strlen(it->valuestring);
        if (len >= 20 || (validate && !validate(it->valuestring))) {
            return false;
        }
        if (out) {
            memcpy(out[i], it->valuestring, len + 1);
        }
        i++;
    }
    if (count_out) {
        *count_out = n;
    }
    return true;
}

/* ------------------------------------------------------------------------- */
/* Schema parsers                                                            */
/* ------------------------------------------------------------------------- */

static bool parse_limits(cJSON *o, bool domain, yb_limits_t *out)
{
    static const char *const fields[] = {
        "portRanges", "sourceCidrs", "maxRules", "maxSessions", "maxPending",
        "bandwidthKbps", "queueTimeoutMs", "maxQueued",
    };
    if (!only_fields(o, fields, 8)) {
        return false;
    }
    yb_limits_t lim;
    memset(&lim, 0, sizeof(lim));
    lim.domain = domain;
    cJSON *ranges = field(o, "portRanges");
    cJSON *srcs = field(o, "sourceCidrs");
    if (domain) {
        if (ranges || srcs) {
            return false;
        }
    } else {
        if (!ranges || !cJSON_IsArray(ranges)) {
            return false;
        }
        int n = cJSON_GetArraySize(ranges);
        if (n < 1 || n > YB_MAX_RANGES) {
            return false;
        }
        int idx = 0;
        for (cJSON *r = ranges->child; r; r = r->next) {
            if (!cJSON_IsArray(r) || cJSON_GetArraySize(r) != 2) {
                return false;
            }
            cJSON *lo = cJSON_GetArrayItem(r, 0);
            cJSON *hi = cJSON_GetArrayItem(r, 1);
            if (!lo || !hi || !cJSON_IsNumber(lo) || !cJSON_IsNumber(hi)) {
                return false;
            }
            double dl = lo->valuedouble, dh = hi->valuedouble;
            if (dl < 1024 || dh > 65535 || dl > dh || (double)(long long)dl != dl ||
                (double)(long long)dh != dh) {
                return false;
            }
            lim.port_ranges[idx].lo = (uint16_t)(long long)dl;
            lim.port_ranges[idx].hi = (uint16_t)(long long)dh;
            for (int j = 0; j < idx; j++) {
                if (!(lim.port_ranges[idx].hi < lim.port_ranges[j].lo ||
                      lim.port_ranges[idx].lo > lim.port_ranges[j].hi)) {
                    return false;
                }
            }
            idx++;
        }
        lim.port_range_count = idx;

        char cidrs[YB_MAX_SOURCES][20];
        if (!get_string_array(o, "sourceCidrs", cidrs, YB_MAX_SOURCES,
                              &lim.source_cidr_count, yb_valid_cidr_v4) ||
            lim.source_cidr_count < 1) {
            return false;
        }
        memcpy(lim.source_cidrs, cidrs, sizeof(cidrs));
    }

    long long v = 0;
    if (!get_int(o, "maxRules", 1, 4096, &v)) return false;
    lim.max_rules = (int)v;
    if (!get_int(o, "maxSessions", 1, 1024, &v)) return false;
    lim.max_sessions = (int)v;
    if (!get_int(o, "maxPending", 1, lim.max_sessions, &v)) return false;
    lim.max_pending = (int)v;
    if (!get_int(o, "bandwidthKbps", 0, 100000, &v)) return false;
    if (v != 0 && v < 64) return false;
    lim.bandwidth_kbps = (int)v;
    if (!get_int(o, "queueTimeoutMs", 0, 2000, &v)) return false;
    lim.queue_timeout_ms = (int)v;
    if (!get_int(o, "maxQueued", 0, 1024, &v)) return false;
    lim.max_queued = (int)v;
    if (out) {
        *out = lim;
    }
    return true;
}

static bool parse_mode_field(cJSON *root, bool *domain)
{
    *domain = false;
    cJSON *m = field(root, "mode");
    if (!m) {
        return true;
    }
    if (!cJSON_IsString(m) || !m->valuestring || strcmp(m->valuestring, "domain") != 0) {
        return false;
    }
    *domain = true;
    return true;
}

bool yb_parse_auth_ok(const char *body, size_t len, yb_auth_ok_t *out)
{
    cJSON *root = NULL;
    if (!yb_json_parse_object(body, len, &root)) {
        return false;
    }
    static const char *const fields[] = { "controlId", "heartbeatSec", "deadSec", "limits", "mode" };
    yb_auth_ok_t res;
    memset(&res, 0, sizeof(res));
    long long hb = 0, dead = 0;
    bool domain = false;
    cJSON *lim = field(root, "limits");
    bool ok = only_fields(root, fields, 5) &&
              parse_mode_field(root, &domain) &&
              get_str(root, "controlId", res.control_id, sizeof(res.control_id)) &&
              yb_valid_hex32(res.control_id) &&
              get_int(root, "heartbeatSec", 1, 300, &hb) &&
              get_int(root, "deadSec", 1, 600, &dead) &&
              ((domain && hb == 30 && dead == 90) || (!domain && hb == 15 && dead == 45)) &&
              lim && parse_limits(lim, domain, &res.limits);
    cJSON_Delete(root);
    if (!ok) {
        return false;
    }
    res.heartbeat_sec = (int)hb;
    res.dead_sec = (int)dead;
    res.domain_mode = domain;
    if (out) {
        *out = res;
    }
    return true;
}

bool yb_parse_probe_ok(const char *body, size_t len, yb_limits_t *out)
{
    cJSON *root = NULL;
    if (!yb_json_parse_object(body, len, &root)) {
        return false;
    }
    static const char *const fields[] = { "limits", "mode" };
    cJSON *lim = field(root, "limits");
    yb_limits_t res;
    bool domain = false;
    bool ok = only_fields(root, fields, 2) && parse_mode_field(root, &domain) &&
              lim && parse_limits(lim, domain, &res);
    cJSON_Delete(root);
    if (!ok) {
        return false;
    }
    if (out) {
        *out = res;
    }
    return true;
}

bool yb_parse_pong(const char *body, size_t len)
{
    cJSON *root = NULL;
    if (!yb_json_parse_object(body, len, &root)) {
        return false;
    }
    static const char *const fields[1] = { "" };
    bool ok = only_fields(root, fields, 0);
    cJSON_Delete(root);
    return ok;
}

static bool rule_result_code_valid(const char *code)
{
    if (!code) return false;
    return strcmp(code, YB_CODE_OK) == 0 ||
           strcmp(code, YB_CODE_PORT_DENIED) == 0 ||
           strcmp(code, YB_CODE_ACL_DENIED) == 0 ||
           strcmp(code, YB_CODE_QUOTA_EXCEEDED) == 0 ||
           strcmp(code, YB_CODE_PORT_IN_USE) == 0 ||
           strcmp(code, YB_CODE_LISTENER_FAILED) == 0 ||
           strcmp(code, YB_CODE_DOMAIN_INVALID) == 0 ||
           strcmp(code, YB_CODE_DOMAIN_IN_USE) == 0 ||
           strcmp(code, YB_CODE_DOMAIN_ALLOC_FAILED) == 0;
}

bool yb_parse_rule_result(const char *body, size_t len, yb_rule_result_t *out)
{
    cJSON *root = NULL;
    if (!yb_json_parse_object(body, len, &root)) {
        return false;
    }
    /* Parse directly into the caller's object when provided; otherwise use a
     * heap temporary.  This keeps the (up to board-sized) result array off the
     * control task stack. */
    yb_rule_result_t *res = out;
    bool heap_tmp = false;
    if (!res) {
        res = calloc(1, sizeof(*res));
        if (!res) {
            cJSON_Delete(root);
            return false;
        }
        heap_tmp = true;
    }
    memset(res, 0, sizeof(*res));

    static const char *const fields[] = { "rev", "results" };
    static const char *const item_fields[] = {
        "id", "gen", "code", "boundPort", "publicHost",
    };
    long long rev = 0;
    bool ok = only_fields(root, fields, 2) &&
              get_int(root, "rev", 1, 0x7FFFFFFFLL, &rev);
    cJSON *arr = field(root, "results");
    if (!ok || !arr || !cJSON_IsArray(arr)) {
        cJSON_Delete(root);
        if (heap_tmp) free(res);
        return false;
    }
    int n = cJSON_GetArraySize(arr);
    if (n < 0 || n > YB_DEVICE_RULES_MAX) {
        cJSON_Delete(root);
        if (heap_tmp) free(res);
        return false;
    }
    res->rev = (uint32_t)rev;
    int i = 0;
    for (cJSON *it = arr->child; it && ok; it = it->next) {
        if (!only_fields(it, item_fields, 5)) {
            ok = false;
            break;
        }
        yb_rule_result_item_t *r = &res->results[i];
        long long gen = 0;
        if (!get_str(it, "id", r->id, sizeof(r->id)) || !yb_valid_id(r->id) ||
            !get_int(it, "gen", 1, 0x7FFFFFFFLL, &gen) ||
            !get_str(it, "code", r->code, sizeof(r->code)) || !yb_valid_code(r->code) ||
            !rule_result_code_valid(r->code)) {
            ok = false;
            break;
        }
        r->gen = (uint32_t)gen;
        cJSON *bp = field(it, "boundPort");
        cJSON *ph = field(it, "publicHost");
        if (!!bp == !!ph) {
            ok = false;
            break;
        }
        if (bp) {
            r->domain = false;
            if (cJSON_IsNull(bp)) {
                r->has_bound_port = false;
            } else if (cJSON_IsNumber(bp)) {
                double d = bp->valuedouble;
                if (d < 1024 || d > 65535 || (double)(long long)d != d) {
                    ok = false;
                    break;
                }
                r->has_bound_port = true;
                r->bound_port = (uint16_t)(long long)d;
            } else {
                ok = false;
                break;
            }
            if ((strcmp(r->code, YB_CODE_OK) == 0) != r->has_bound_port) {
                ok = false;
                break;
            }
        } else {
            r->domain = true;
            if (cJSON_IsNull(ph)) {
                r->has_public_host = false;
            } else if (cJSON_IsString(ph) && ph->valuestring) {
                const char *h = ph->valuestring;
                size_t hl = strlen(h);
                if (hl < 3 || hl > 253 || !strchr(h, '.')) {
                    ok = false;
                    break;
                }
                /* Validate each dot-separated label. */
                char tmp[254];
                memcpy(tmp, h, hl + 1);
                char *save = NULL;
                int labels = 0;
                for (char *lab = strtok_r(tmp, ".", &save); lab; lab = strtok_r(NULL, ".", &save)) {
                    if (!yb_valid_subdomain_label(lab)) {
                        ok = false;
                        break;
                    }
                    labels++;
                }
                if (!ok || labels < 2) {
                    ok = false;
                    break;
                }
                /* Domain mode is fixed to one label under link.pubapp.dev. */
                static const char suffix[] = ".link.pubapp.dev";
                size_t slen = sizeof(suffix) - 1;
                if (hl <= slen || strcmp(h + hl - slen, suffix) != 0) {
                    ok = false;
                    break;
                }
                if (hl - slen > 63) {
                    ok = false;
                    break;
                }
                char pref[64];
                memcpy(pref, h, hl - slen);
                pref[hl - slen] = '\0';
                if (!yb_valid_subdomain_label(pref)) {
                    ok = false;
                    break;
                }
                strlcpy(r->public_host, h, sizeof(r->public_host));
                r->has_public_host = true;
            } else {
                ok = false;
                break;
            }
            if ((strcmp(r->code, YB_CODE_OK) == 0) != r->has_public_host) {
                ok = false;
                break;
            }
        }
        i++;
    }
    cJSON_Delete(root);
    if (!ok) {
        if (out) memset(out, 0, sizeof(*out));
        if (heap_tmp) free(res);
        return false;
    }
    res->count = i;
    if (heap_tmp) free(res);
    return true;
}

bool yb_parse_open(const char *body, size_t len, yb_open_t *out)
{
    cJSON *root = NULL;
    if (!yb_json_parse_object(body, len, &root)) {
        return false;
    }
    static const char *const fields[] = {
        "controlId", "ruleId", "gen", "sessionId", "ticket", "peerIp", "peerPort",
    };
    yb_open_t res;
    memset(&res, 0, sizeof(res));
    long long gen = 0, port = 0;
    bool ok = only_fields(root, fields, 7) &&
              get_str(root, "controlId", res.control_id, sizeof(res.control_id)) &&
              yb_valid_hex32(res.control_id) &&
              get_str(root, "ruleId", res.rule_id, sizeof(res.rule_id)) &&
              yb_valid_id(res.rule_id) &&
              get_int(root, "gen", 1, 0x7FFFFFFFLL, &gen) &&
              get_str(root, "sessionId", res.session_id, sizeof(res.session_id)) &&
              yb_valid_hex32(res.session_id) &&
              get_str(root, "ticket", res.ticket, sizeof(res.ticket)) &&
              yb_valid_token(res.ticket) &&
              get_str(root, "peerIp", res.peer_ip, sizeof(res.peer_ip)) &&
              yb_valid_ipv4(res.peer_ip) &&
              get_int(root, "peerPort", 1, 65535, &port);
    cJSON_Delete(root);
    if (!ok) {
        return false;
    }
    res.gen = (uint32_t)gen;
    res.peer_port = (uint16_t)port;
    if (out) {
        *out = res;
    }
    return true;
}

bool yb_parse_open_error(const char *body, size_t len, yb_session_event_t *out)
{
    cJSON *root = NULL;
    if (!yb_json_parse_object(body, len, &root)) {
        return false;
    }
    static const char *const fields[] = { "sessionId", "code" };
    yb_session_event_t res;
    memset(&res, 0, sizeof(res));
    bool ok = only_fields(root, fields, 2) &&
              get_str(root, "sessionId", res.session_id, sizeof(res.session_id)) &&
              yb_valid_hex32(res.session_id) &&
              get_str(root, "code", res.code, sizeof(res.code)) &&
              yb_valid_code(res.code);
    cJSON_Delete(root);
    if (!ok) {
        return false;
    }
    if (out) {
        *out = res;
    }
    return true;
}

bool yb_parse_cancel(const char *body, size_t len, yb_session_event_t *out)
{
    return yb_parse_open_error(body, len, out); /* identical schema */
}

bool yb_parse_stats(const char *body, size_t len, yb_stats_t *out)
{
    cJSON *root = NULL;
    if (!yb_json_parse_object(body, len, &root)) {
        return false;
    }
    static const char *const fields[] = {
        "controlId", "seq", "queued", "pending", "active",
        "queueTimeouts", "quotaDrops", "aclDrops", "pairTimeouts",
    };
    yb_stats_t res;
    memset(&res, 0, sizeof(res));
    long long vals[8];
    bool ok = only_fields(root, fields, 9) &&
              get_str(root, "controlId", res.control_id, sizeof(res.control_id)) &&
              yb_valid_hex32(res.control_id);
    static const char *const names[] = {
        "seq", "queued", "pending", "active",
        "queueTimeouts", "quotaDrops", "aclDrops", "pairTimeouts",
    };
    for (int i = 0; ok && i < 8; i++) {
        long long lo = (i == 0) ? 1 : 0;
        ok = get_int(root, names[i], lo, 0x7FFFFFFFLL, &vals[i]);
    }
    cJSON_Delete(root);
    if (!ok) {
        return false;
    }
    res.seq = (uint32_t)vals[0];
    res.queued = (uint32_t)vals[1];
    res.pending = (uint32_t)vals[2];
    res.active = (uint32_t)vals[3];
    res.queue_timeouts = (uint32_t)vals[4];
    res.quota_drops = (uint32_t)vals[5];
    res.acl_drops = (uint32_t)vals[6];
    res.pair_timeouts = (uint32_t)vals[7];
    if (out) {
        *out = res;
    }
    return true;
}

bool yb_parse_rule_down(const char *body, size_t len, yb_rule_down_t *out)
{
    cJSON *root = NULL;
    if (!yb_json_parse_object(body, len, &root)) {
        return false;
    }
    static const char *const fields[] = { "controlId", "ruleId", "gen", "code" };
    yb_rule_down_t res;
    memset(&res, 0, sizeof(res));
    long long gen = 0;
    bool ok = only_fields(root, fields, 4) &&
              get_str(root, "controlId", res.control_id, sizeof(res.control_id)) &&
              yb_valid_hex32(res.control_id) &&
              get_str(root, "ruleId", res.rule_id, sizeof(res.rule_id)) &&
              yb_valid_id(res.rule_id) &&
              get_int(root, "gen", 1, 0x7FFFFFFFLL, &gen) &&
              get_str(root, "code", res.code, sizeof(res.code)) &&
              yb_valid_code(res.code);
    cJSON_Delete(root);
    if (!ok) {
        return false;
    }
    res.gen = (uint32_t)gen;
    if (out) {
        *out = res;
    }
    return true;
}

bool yb_parse_ready(const char *body, size_t len, char session_id_out[33])
{
    cJSON *root = NULL;
    if (!yb_json_parse_object(body, len, &root)) {
        return false;
    }
    static const char *const fields[] = { "sessionId" };
    char sid[33] = {0};
    bool ok = only_fields(root, fields, 1) &&
              get_str(root, "sessionId", sid, sizeof(sid)) &&
              yb_valid_hex32(sid);
    cJSON_Delete(root);
    if (!ok) {
        return false;
    }
    if (session_id_out) {
        memcpy(session_id_out, sid, 33);
    }
    return true;
}

bool yb_parse_bind(const char *body, size_t len, yb_bind_t *out)
{
    cJSON *root = NULL;
    if (!yb_json_parse_object(body, len, &root)) {
        return false;
    }
    static const char *const fields[] = {
        "controlId", "ruleId", "gen", "sessionId", "ticket",
    };
    yb_bind_t res;
    memset(&res, 0, sizeof(res));
    long long gen = 0;
    bool ok = only_fields(root, fields, 5) &&
              get_str(root, "controlId", res.control_id, sizeof(res.control_id)) &&
              yb_valid_hex32(res.control_id) &&
              get_str(root, "ruleId", res.rule_id, sizeof(res.rule_id)) &&
              yb_valid_id(res.rule_id) &&
              get_int(root, "gen", 1, 0x7FFFFFFFLL, &gen) &&
              get_str(root, "sessionId", res.session_id, sizeof(res.session_id)) &&
              yb_valid_hex32(res.session_id) &&
              get_str(root, "ticket", res.ticket, sizeof(res.ticket)) &&
              yb_valid_token(res.ticket);
    cJSON_Delete(root);
    if (!ok) {
        return false;
    }
    res.gen = (uint32_t)gen;
    if (out) {
        *out = res;
    }
    return true;
}

bool yb_parse_rst(const char *body, size_t len, char code_out[32])
{
    cJSON *root = NULL;
    if (!yb_json_parse_object(body, len, &root)) {
        return false;
    }
    static const char *const fields[] = { "code" };
    char code[32] = {0};
    bool ok = only_fields(root, fields, 1) &&
              get_str(root, "code", code, sizeof(code)) &&
              yb_valid_code(code);
    cJSON_Delete(root);
    if (!ok) {
        return false;
    }
    if (code_out) {
        memcpy(code_out, code, sizeof(code));
    }
    return true;
}

bool yb_parse_error(const char *body, size_t len, yb_error_t *out)
{
    cJSON *root = NULL;
    if (!yb_json_parse_object(body, len, &root)) {
        return false;
    }
    static const char *const fields[] = { "code", "retryable" };
    yb_error_t res;
    memset(&res, 0, sizeof(res));
    bool ok = only_fields(root, fields, 2) &&
              get_str(root, "code", res.code, sizeof(res.code)) &&
              yb_valid_code(res.code) &&
              get_bool(root, "retryable", &res.retryable);
    cJSON_Delete(root);
    if (!ok) {
        return false;
    }
    if (out) {
        *out = res;
    }
    return true;
}

/* ------------------------------------------------------------------------- */
/* Frame builders                                                            */
/* ------------------------------------------------------------------------- */

static esp_err_t finish_json_frame(uint8_t type, uint32_t request_id, cJSON *root,
                                   uint8_t *buf, size_t cap, size_t *out_len)
{
    if (!root) {
        return ESP_ERR_NO_MEM;
    }
    char *body = cJSON_PrintUnformatted(root);
    cJSON_Delete(root);
    if (!body) {
        return ESP_ERR_NO_MEM;
    }
    size_t len = strlen(body);
    uint32_t max = yb_type_max_body(type);
    if (len == 0 || len > max) {
        cJSON_free(body);
        return ESP_ERR_INVALID_SIZE;
    }
    size_t total = YB_HEADER_SIZE + len;
    if (!buf || total > cap) {
        cJSON_free(body);
        return ESP_ERR_INVALID_SIZE;
    }
    yb_header_t h = {
        .magic = YB_MAGIC,
        .version = YB_VERSION,
        .type = type,
        .request_id = request_id,
        .length = (uint32_t)len,
    };
    esp_err_t err = yb_frame_encode_header(&h, buf);
    if (err == ESP_OK) {
        memcpy(buf + YB_HEADER_SIZE, body, len);
        if (out_len) {
            *out_len = total;
        }
    }
    cJSON_free(body);
    return err;
}

static cJSON *build_auth_body(const char *device_id, const char *token, const char *firmware,
                              int max_rules, int max_sessions, int max_pending)
{
    if (!yb_valid_domain_device_id(device_id) || !yb_valid_token(token) || !firmware ||
        firmware[0] == '\0' || strlen(firmware) > 64 || max_rules < 1 || max_sessions < 1 ||
        max_pending < 1 || max_pending > max_sessions) {
        return NULL;
    }
    cJSON *o = cJSON_CreateObject();
    if (!o) return NULL;
    cJSON_AddStringToObject(o, "deviceId", device_id);
    cJSON_AddStringToObject(o, "deviceToken", token);
    cJSON_AddStringToObject(o, "firmware", firmware);
    cJSON *cap = cJSON_AddObjectToObject(o, "capacity");
    if (!cap) {
        cJSON_Delete(o);
        return NULL;
    }
    cJSON_AddNumberToObject(cap, "maxRules", max_rules);
    cJSON_AddNumberToObject(cap, "maxSessions", max_sessions);
    cJSON_AddNumberToObject(cap, "maxPending", max_pending);
    cJSON_AddStringToObject(o, "mode", "domain");
    return o;
}

static esp_err_t build_auth_common(uint8_t type, uint32_t request_id,
                                   const char *device_id, const char *token,
                                   const char *firmware, int max_rules, int max_sessions,
                                   int max_pending, uint8_t *buf, size_t cap, size_t *out_len)
{
    cJSON *o = build_auth_body(device_id, token, firmware, max_rules, max_sessions, max_pending);
    if (!o) {
        return ESP_ERR_INVALID_ARG;
    }
    return finish_json_frame(type, request_id, o, buf, cap, out_len);
}

esp_err_t yb_build_auth(uint32_t request_id, const char *device_id, const char *token,
                        const char *firmware, int max_rules, int max_sessions, int max_pending,
                        uint8_t *buf, size_t cap, size_t *out_len)
{
    return build_auth_common(YB_MSG_AUTH, request_id, device_id, token, firmware,
                             max_rules, max_sessions, max_pending, buf, cap, out_len);
}

esp_err_t yb_build_probe(uint32_t request_id, const char *device_id, const char *token,
                         const char *firmware, int max_rules, int max_sessions, int max_pending,
                         uint8_t *buf, size_t cap, size_t *out_len)
{
    return build_auth_common(YB_MSG_PROBE, request_id, device_id, token, firmware,
                             max_rules, max_sessions, max_pending, buf, cap, out_len);
}

esp_err_t yb_build_ping(uint32_t request_id, uint8_t *buf, size_t cap, size_t *out_len)
{
    if (!buf || cap < YB_HEADER_SIZE + 2) {
        return ESP_ERR_INVALID_SIZE;
    }
    yb_header_t h = {
        .magic = YB_MAGIC, .version = YB_VERSION, .type = YB_MSG_PING,
        .request_id = request_id, .length = 2,
    };
    esp_err_t err = yb_frame_encode_header(&h, buf);
    if (err == ESP_OK) {
        buf[12] = '{';
        buf[13] = '}';
        if (out_len) *out_len = 14;
    }
    return err;
}

esp_err_t yb_build_rule_sync(uint32_t request_id, uint32_t rev,
                             const yb_rule_wire_t *rules, int rule_count,
                             uint8_t *buf, size_t cap, size_t *out_len)
{
    if (!rules && rule_count > 0) {
        return ESP_ERR_INVALID_ARG;
    }
    if (rev == 0 || rule_count < 0 || rule_count > YB_DEVICE_RULES_MAX) {
        return ESP_ERR_INVALID_ARG;
    }
    cJSON *root = cJSON_CreateObject();
    if (!root) return ESP_ERR_NO_MEM;
    cJSON_AddNumberToObject(root, "rev", (double)rev);
    cJSON *arr = cJSON_AddArrayToObject(root, "rules");
    if (!arr) {
        cJSON_Delete(root);
        return ESP_ERR_NO_MEM;
    }
    for (int i = 0; i < rule_count; i++) {
        const yb_rule_wire_t *r = &rules[i];
        if (!yb_valid_id(r->id) || r->gen < 1 ||
            r->max_sessions < 1 || r->idle_timeout_sec < 30 || r->idle_timeout_sec > 86400 ||
            (r->bandwidth_kbps != 0 && r->bandwidth_kbps < 64) || r->bandwidth_kbps > 100000) {
            cJSON_Delete(root);
            return ESP_ERR_INVALID_ARG;
        }
        bool domain = r->domain || r->service_type[0] != '\0';
        if (domain) {
            if (strcmp(r->service_type, "http") != 0 && strcmp(r->service_type, "https") != 0 &&
                strcmp(r->service_type, "tcp") != 0) {
                cJSON_Delete(root);
                return ESP_ERR_INVALID_ARG;
            }
            if (r->subdomain[0] != '\0' && !yb_valid_subdomain_label(r->subdomain)) {
                cJSON_Delete(root);
                return ESP_ERR_INVALID_ARG;
            }
            if (r->tls_name[0] != '\0') {
                if (strcmp(r->service_type, "https") != 0 || !yb_valid_tls_name(r->tls_name)) {
                    cJSON_Delete(root);
                    return ESP_ERR_INVALID_ARG;
                }
            } else if (strcmp(r->service_type, "https") == 0) {
                cJSON_Delete(root);
                return ESP_ERR_INVALID_ARG;
            }
        } else if (r->remote_port < 1024 || r->allowed_source_count < 1 ||
                   r->allowed_source_count > YB_MAX_SOURCES) {
            cJSON_Delete(root);
            return ESP_ERR_INVALID_ARG;
        }
        cJSON *o = cJSON_CreateObject();
        if (!o) {
            cJSON_Delete(root);
            return ESP_ERR_NO_MEM;
        }
        cJSON_AddStringToObject(o, "id", r->id);
        cJSON_AddNumberToObject(o, "gen", (double)r->gen);
        if (domain) {
            cJSON_AddStringToObject(o, "serviceType", r->service_type);
            if (r->subdomain[0] != '\0') {
                cJSON_AddStringToObject(o, "subdomain", r->subdomain);
            }
            if (strcmp(r->service_type, "https") == 0) {
                cJSON_AddStringToObject(o, "tlsName", r->tls_name);
            }
        } else {
            cJSON_AddNumberToObject(o, "remotePort", r->remote_port);
            cJSON *src = cJSON_AddArrayToObject(o, "allowedSources");
            if (!src) {
                cJSON_Delete(o);
                cJSON_Delete(root);
                return ESP_ERR_NO_MEM;
            }
            for (int j = 0; j < r->allowed_source_count; j++) {
                if (!yb_valid_cidr_v4(r->allowed_sources[j])) {
                    cJSON_Delete(o);
                    cJSON_Delete(root);
                    return ESP_ERR_INVALID_ARG;
                }
                cJSON_AddItemToArray(src, cJSON_CreateString(r->allowed_sources[j]));
            }
        }
        cJSON_AddNumberToObject(o, "maxSessions", r->max_sessions);
        cJSON_AddNumberToObject(o, "idleTimeoutSec", r->idle_timeout_sec);
        cJSON_AddNumberToObject(o, "bandwidthKbps", r->bandwidth_kbps);
        cJSON_AddItemToArray(arr, o);
    }
    return finish_json_frame(YB_MSG_RULE_SYNC, request_id, root, buf, cap, out_len);
}

static esp_err_t build_session_event(uint8_t type, const char *session_id, const char *code,
                                     uint8_t *buf, size_t cap, size_t *out_len)
{
    if (!yb_valid_hex32(session_id) || !yb_valid_code(code)) {
        return ESP_ERR_INVALID_ARG;
    }
    cJSON *o = cJSON_CreateObject();
    if (!o) return ESP_ERR_NO_MEM;
    cJSON_AddStringToObject(o, "sessionId", session_id);
    cJSON_AddStringToObject(o, "code", code);
    return finish_json_frame(type, 0, o, buf, cap, out_len);
}

esp_err_t yb_build_open_error(const char *session_id, const char *code,
                              uint8_t *buf, size_t cap, size_t *out_len)
{
    return build_session_event(YB_MSG_OPEN_ERROR, session_id, code, buf, cap, out_len);
}

esp_err_t yb_build_cancel(const char *session_id, const char *code,
                          uint8_t *buf, size_t cap, size_t *out_len)
{
    return build_session_event(YB_MSG_CANCEL, session_id, code, buf, cap, out_len);
}

esp_err_t yb_build_bind(uint32_t request_id, const yb_bind_t *bind,
                        uint8_t *buf, size_t cap, size_t *out_len)
{
    if (!bind || !yb_valid_hex32(bind->control_id) || !yb_valid_id(bind->rule_id) ||
        bind->gen < 1 || !yb_valid_hex32(bind->session_id) || !yb_valid_token(bind->ticket)) {
        return ESP_ERR_INVALID_ARG;
    }
    cJSON *o = cJSON_CreateObject();
    if (!o) return ESP_ERR_NO_MEM;
    cJSON_AddStringToObject(o, "controlId", bind->control_id);
    cJSON_AddStringToObject(o, "ruleId", bind->rule_id);
    cJSON_AddNumberToObject(o, "gen", (double)bind->gen);
    cJSON_AddStringToObject(o, "sessionId", bind->session_id);
    cJSON_AddStringToObject(o, "ticket", bind->ticket);
    return finish_json_frame(YB_MSG_BIND, request_id, o, buf, cap, out_len);
}

esp_err_t yb_build_ready(uint32_t request_id, const char *session_id,
                         uint8_t *buf, size_t cap, size_t *out_len)
{
    if (!yb_valid_hex32(session_id)) {
        return ESP_ERR_INVALID_ARG;
    }
    cJSON *o = cJSON_CreateObject();
    if (!o) return ESP_ERR_NO_MEM;
    cJSON_AddStringToObject(o, "sessionId", session_id);
    return finish_json_frame(YB_MSG_READY, request_id, o, buf, cap, out_len);
}

esp_err_t yb_build_rst(const char *code, uint8_t *buf, size_t cap, size_t *out_len)
{
    if (!yb_valid_code(code)) {
        return ESP_ERR_INVALID_ARG;
    }
    cJSON *o = cJSON_CreateObject();
    if (!o) return ESP_ERR_NO_MEM;
    cJSON_AddStringToObject(o, "code", code);
    return finish_json_frame(YB_MSG_RST, 0, o, buf, cap, out_len);
}

esp_err_t yb_build_data(const uint8_t *data, size_t len,
                        uint8_t *buf, size_t cap, size_t *out_len)
{
    if (!data || len == 0 || len > YB_DATA_MAX || !buf || cap < YB_HEADER_SIZE + len) {
        return ESP_ERR_INVALID_SIZE;
    }
    yb_header_t h = {
        .magic = YB_MAGIC, .version = YB_VERSION, .type = YB_MSG_DATA,
        .request_id = 0, .length = (uint32_t)len,
    };
    esp_err_t err = yb_frame_encode_header(&h, buf);
    if (err == ESP_OK) {
        memcpy(buf + YB_HEADER_SIZE, data, len);
        if (out_len) *out_len = YB_HEADER_SIZE + len;
    }
    return err;
}

esp_err_t yb_build_fin(uint8_t *buf, size_t cap, size_t *out_len)
{
    if (!buf || cap < YB_HEADER_SIZE) {
        return ESP_ERR_INVALID_SIZE;
    }
    yb_header_t h = {
        .magic = YB_MAGIC, .version = YB_VERSION, .type = YB_MSG_FIN,
        .request_id = 0, .length = 0,
    };
    esp_err_t err = yb_frame_encode_header(&h, buf);
    if (err == ESP_OK && out_len) {
        *out_len = YB_HEADER_SIZE;
    }
    return err;
}
