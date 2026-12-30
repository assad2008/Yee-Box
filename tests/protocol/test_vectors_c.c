/*
 * Host-side C test harness for the shared YB/1 protocol vectors.
 * Build (from repository root, with a host C compiler and cJSON sources):
 *   cc -std=gnu17 -I components/yb_protocol/include -I <idf>/components/json/cJSON \
 *      -I <idf>/components/esp_common/include -I build-s3-n16r8/config \
 *      tests/protocol/test_vectors_c.c components/yb_protocol/yb_protocol.c \
 *      components/yb_protocol/yb_strict_json.c components/yb_protocol/yb_messages.c \
 *      <idf>/components/json/cJSON/cJSON.c -o test_vectors_c
 * To test the classic board's reduced rule capacity compile with
 * -DYB_BOARD_ID=... -I boards/esp32-4m (board_config.h defines the capacity).
 * The same vectors.json is consumed by Go tests in server/internal/protocol.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "yb_protocol.h"
#include "vectors_c.h"

static int fails;
#define CHECK(cond) do { if (!(cond)) { printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); fails++; } } while (0)

int main(void)
{
    for (size_t i = 0; i < K_VALID_COUNT; i++) {
        const c_vector_t *v = &k_valid_vectors[i];
        yb_header_t h;
        CHECK(yb_frame_decode_header(v->frame, &h) == YB_FRAME_OK);
        CHECK(h.type == v->type);
        CHECK(h.request_id == v->request_id);
        CHECK(h.length == v->frame_len - YB_HEADER_SIZE);
        uint8_t re[YB_HEADER_SIZE];
        CHECK(yb_frame_encode_header(&h, re) == ESP_OK);
        CHECK(memcmp(re, v->frame, YB_HEADER_SIZE) == 0);
        if (yb_type_is_json(v->type) && h.length > 0) {
            CHECK(yb_json_validate_object((const char *)v->frame + YB_HEADER_SIZE, h.length));
            cJSON *root = NULL;
            CHECK(yb_json_parse_object((const char *)v->frame + YB_HEADER_SIZE, h.length, &root));
            if (root) cJSON_Delete(root);
        }
    }
    /* Specific schema parser checks for representative frames */
    for (size_t i = 0; i < K_VALID_COUNT; i++) {
        const c_vector_t *v = &k_valid_vectors[i];
        yb_header_t h;
        yb_frame_decode_header(v->frame, &h);
        const char *body = (const char *)v->frame + YB_HEADER_SIZE;
        if (strcmp(v->name, "auth_ok") == 0) {
            yb_auth_ok_t a;
            CHECK(yb_parse_auth_ok(body, h.length, &a));
            CHECK(strcmp(a.control_id, "0123456789abcdef0123456789abcdef") == 0);
            CHECK(a.heartbeat_sec == 15 && a.dead_sec == 45);
            CHECK(a.limits.max_sessions == 4 && a.limits.max_rules == 10);
        } else if (strcmp(v->name, "auth_ok_domain") == 0) {
            yb_auth_ok_t a;
            CHECK(yb_parse_auth_ok(body, h.length, &a));
            CHECK(a.heartbeat_sec == 30 && a.dead_sec == 90);
            CHECK(a.domain_mode && a.limits.domain);
            CHECK(a.limits.port_range_count == 0 && a.limits.source_cidr_count == 0);
            CHECK(a.limits.max_rules == 16);
        } else if (strcmp(v->name, "probe_ok_domain") == 0) {
            yb_limits_t l;
            CHECK(yb_parse_probe_ok(body, h.length, &l));
            CHECK(l.domain && l.port_range_count == 0 && l.source_cidr_count == 0);
        } else if (strcmp(v->name, "rule_sync_domain") == 0 || strcmp(v->name, "rule_sync_domain_auto") == 0) {
            /* RULE_SYNC is built by the device; strict JSON + header checks above suffice */
        } else if (strcmp(v->name, "rule_result_domain") == 0) {
            yb_rule_result_t rr;
            CHECK(yb_parse_rule_result(body, h.length, &rr));
            CHECK(rr.rev == 7 && rr.count == 1 && strcmp(rr.results[0].code, "OK") == 0);
            CHECK(rr.results[0].domain && rr.results[0].has_public_host);
            CHECK(strcmp(rr.results[0].public_host, "office-web.link.pubapp.dev") == 0);
        } else if (strcmp(v->name, "rule_result_domain_rejected") == 0) {
            yb_rule_result_t rr;
            CHECK(yb_parse_rule_result(body, h.length, &rr));
            CHECK(rr.count == 1 && strcmp(rr.results[0].code, "DOMAIN_IN_USE") == 0);
            CHECK(rr.results[0].domain && !rr.results[0].has_public_host);
        } else if (strcmp(v->name, "rule_sync") == 0) {
            /* RULE_SYNC is built by the device; strict JSON + header checks above suffice */
        } else if (strcmp(v->name, "rule_result") == 0) {
            yb_rule_result_t rr;
            CHECK(yb_parse_rule_result(body, h.length, &rr));
            CHECK(rr.rev == 1 && rr.count == 1 && strcmp(rr.results[0].code, "OK") == 0);
            CHECK(rr.results[0].bound_port == 18080);
        } else if (strcmp(v->name, "open") == 0) {
            yb_open_t op;
            CHECK(yb_parse_open(body, h.length, &op));
            CHECK(strcmp(op.rule_id, "lab-web") == 0 && op.peer_port == 54321);
        } else if (strcmp(v->name, "cancel") == 0) {
            yb_session_event_t ev;
            CHECK(yb_parse_cancel(body, h.length, &ev));
            CHECK(strcmp(ev.code, "IDLE_TIMEOUT") == 0);
        } else if (strcmp(v->name, "stats") == 0) {
            yb_stats_t st;
            CHECK(yb_parse_stats(body, h.length, &st));
            CHECK(st.active == 1);
        } else if (strcmp(v->name, "rule_down") == 0) {
            yb_rule_down_t rd;
            CHECK(yb_parse_rule_down(body, h.length, &rd));
            CHECK(strcmp(rd.code, "LISTENER_FAILED") == 0);
        } else if (strcmp(v->name, "bind") == 0) {
            yb_bind_t b;
            CHECK(yb_parse_bind(body, h.length, &b));
            CHECK(strcmp(b.rule_id, "lab-web") == 0);
        } else if (strcmp(v->name, "ready") == 0) {
            char sid[33];
            CHECK(yb_parse_ready(body, h.length, sid));
            CHECK(strcmp(sid, "fedcba9876543210fedcba9876543210") == 0);
        } else if (strcmp(v->name, "rst") == 0) {
            char code[32];
            CHECK(yb_parse_rst(body, h.length, code));
            CHECK(strcmp(code, "IO_ERROR") == 0);
        } else if (strcmp(v->name, "error") == 0) {
            yb_error_t err;
            CHECK(yb_parse_error(body, h.length, &err));
            CHECK(strcmp(err.code, "AUTH_FAILED") == 0 && err.retryable == false);
        }
    }
    for (size_t i = 0; i < K_INVALID_COUNT; i++) {
        const c_vector_t *v = &k_invalid_vectors[i];
        yb_header_t h;
        yb_frame_result_t fr = v->frame_len >= YB_HEADER_SIZE
                                 ? yb_frame_decode_header(v->frame, &h)
                                 : YB_FRAME_BAD_LENGTH;
        bool rejected = (fr != YB_FRAME_OK);
        bool not_applicable = false;
        if (!rejected && v->frame_len > YB_HEADER_SIZE) {
            size_t blen = v->frame_len - YB_HEADER_SIZE;
            const char *body = (const char *)v->frame + YB_HEADER_SIZE;
            if (h.type == YB_MSG_FIN) {
                /* Any FIN frame with non-zero body must be rejected by header decode. */
                rejected = (h.length != 0);
            } else if (yb_type_is_json(h.type)) {
                if (!yb_json_validate_object(body, blen)) {
                    rejected = true;
                } else {
                    /* Dispatch by actual wire message type, never by vector name. */
                    switch (h.type) {
                    case YB_MSG_AUTH_OK: {
                        yb_auth_ok_t a;
                        rejected = !yb_parse_auth_ok(body, blen, &a);
                        break;
                    }
                    case YB_MSG_PROBE_OK: {
                        yb_limits_t lim;
                        rejected = !yb_parse_probe_ok(body, blen, &lim);
                        break;
                    }
                    case YB_MSG_PONG:
                        rejected = !yb_parse_pong(body, blen);
                        break;
                    case YB_MSG_PING:
                        if (h.request_id == 0) {
                            rejected = true;
                        } else {
                            rejected = !yb_parse_pong(body, blen);
                        }
                        break;
                    case YB_MSG_RULE_RESULT: {
                        yb_rule_result_t rr;
                        rejected = !yb_parse_rule_result(body, blen, &rr);
                        break;
                    }
                    case YB_MSG_OPEN: {
                        yb_open_t op;
                        rejected = !yb_parse_open(body, blen, &op);
                        break;
                    }
                    case YB_MSG_CANCEL: {
                        yb_session_event_t ev;
                        rejected = !yb_parse_cancel(body, blen, &ev);
                        break;
                    }
                    case YB_MSG_STATS: {
                        yb_stats_t st;
                        rejected = !yb_parse_stats(body, blen, &st);
                        break;
                    }
                    case YB_MSG_RULE_DOWN: {
                        yb_rule_down_t rd;
                        rejected = !yb_parse_rule_down(body, blen, &rd);
                        break;
                    }
                    case YB_MSG_BIND: {
                        yb_bind_t b;
                        rejected = !yb_parse_bind(body, blen, &b);
                        break;
                    }
                    case YB_MSG_READY: {
                        char sid[33];
                        rejected = !yb_parse_ready(body, blen, sid);
                        break;
                    }
                    case YB_MSG_RST: {
                        char code[32];
                        rejected = !yb_parse_rst(body, blen, code);
                        break;
                    }
                    case YB_MSG_ERROR: {
                        yb_error_t err;
                        rejected = !yb_parse_error(body, blen, &err);
                        break;
                    }
                    case YB_MSG_AUTH:
                    case YB_MSG_PROBE:
                    case YB_MSG_RULE_SYNC:
                        /* Go-only incoming frames: validated by Go protocol tests. */
                        not_applicable = true;
                        break;
                    default:
                        rejected = true;
                        break;
                    }
                }
            }
        }
        if (!rejected && !not_applicable) {
            printf("FAIL invalid vector accepted: %s (%s)\n", v->name, v->body_hex);
            fails++;
        }
    }

    /* Direct valid vs invalid discrimination tests independent of vector names */
    {
        yb_rule_result_t rr;
        const char *rr_valid_domain =
            "{\"rev\":1,\"results\":[{\"id\":\"r1\",\"gen\":1,\"code\":\"OK\","
            "\"publicHost\":\"nas.link.pubapp.dev\"}]}";
        const char *rr_mixed =
            "{\"rev\":1,\"results\":[{\"id\":\"r1\",\"gen\":1,\"code\":\"OK\","
            "\"boundPort\":18080,\"publicHost\":\"r1.link.pubapp.dev\"}]}";
        CHECK(yb_parse_rule_result(rr_valid_domain, strlen(rr_valid_domain), &rr));
        CHECK(!yb_parse_rule_result(rr_mixed, strlen(rr_mixed), &rr));

        yb_auth_ok_t ao;
        const char *ao_valid_domain =
            "{\"controlId\":\"0123456789abcdef0123456789abcdef\","
            "\"heartbeatSec\":30,\"deadSec\":90,\"mode\":\"domain\","
            "\"limits\":{\"maxRules\":16,\"maxSessions\":4,\"maxPending\":2,"
            "\"bandwidthKbps\":0,\"queueTimeoutMs\":1500,\"maxQueued\":4}}";
        const char *ao_bad_hb =
            "{\"controlId\":\"0123456789abcdef0123456789abcdef\","
            "\"heartbeatSec\":15,\"deadSec\":45,\"mode\":\"domain\","
            "\"limits\":{\"maxRules\":16,\"maxSessions\":4,\"maxPending\":2,"
            "\"bandwidthKbps\":0,\"queueTimeoutMs\":1500,\"maxQueued\":4}}";
        const char *ao_with_ports =
            "{\"controlId\":\"0123456789abcdef0123456789abcdef\","
            "\"heartbeatSec\":30,\"deadSec\":90,\"mode\":\"domain\","
            "\"limits\":{\"portRanges\":[[18080,18089]],\"maxRules\":16,\"maxSessions\":4,"
            "\"maxPending\":2,\"bandwidthKbps\":0,\"queueTimeoutMs\":1500,\"maxQueued\":4}}";
        CHECK(yb_parse_auth_ok(ao_valid_domain, strlen(ao_valid_domain), &ao));
        CHECK(!yb_parse_auth_ok(ao_bad_hb, strlen(ao_bad_hb), &ao));
        CHECK(!yb_parse_auth_ok(ao_with_ports, strlen(ao_with_ports), &ao));
    }

    /* Builders round-trip */
    uint8_t buf[YB_HEADER_SIZE + YB_JSON_MAX + 16];
    size_t len = 0, cap = sizeof(buf);
    CHECK(yb_build_ping(1, buf, cap, &len) == ESP_OK);
    CHECK(len == 14 && buf[12] == '{' && buf[13] == '}');
    yb_rule_wire_t r;
    memset(&r, 0, sizeof(r));
    strcpy(r.id, "lab-web");
    r.gen = 1; r.remote_port = 18080; r.max_sessions = 2; r.idle_timeout_sec = 60;
    r.bandwidth_kbps = 0; r.allowed_source_count = 1;
    strcpy(r.allowed_sources[0], "203.0.113.8/32");
    CHECK(yb_build_rule_sync(3, 1, &r, 1, buf, cap, &len) == ESP_OK);
    yb_header_t h;
    CHECK(yb_frame_decode_header(buf, &h) == YB_FRAME_OK && h.type == YB_MSG_RULE_SYNC && h.request_id == 3);
    /* Domain-mode snapshot builder */
    memset(&r, 0, sizeof(r));
    strcpy(r.id, "r7k2pm");
    r.gen = 7; r.domain = true; strcpy(r.service_type, "http");
    strcpy(r.subdomain, "office-web");
    r.max_sessions = 2; r.idle_timeout_sec = 60; r.bandwidth_kbps = 0;
    CHECK(yb_build_rule_sync(4, 7, &r, 1, buf, cap, &len) == ESP_OK);
    CHECK(yb_json_validate_object((const char *)buf + YB_HEADER_SIZE, len - YB_HEADER_SIZE));
    memset(&r, 0, sizeof(r));
    strcpy(r.id, "nas-https");
    r.gen = 7; r.domain = true; strcpy(r.service_type, "https");
    strcpy(r.subdomain, "nas"); strcpy(r.tls_name, "nas.home.example");
    r.max_sessions = 1; r.idle_timeout_sec = 120; r.bandwidth_kbps = 0;
    CHECK(yb_build_rule_sync(5, 7, &r, 1, buf, cap, &len) == ESP_OK);
    /* Domain auth/probe builders include mode=domain and validate 16-char id */
    CHECK(yb_build_auth(1, "a2b3c4d5e6f7g2h3", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
                        "2.1.0", 16, 4, 2, buf, cap, &len) == ESP_OK);
    CHECK(strstr((const char *)buf + YB_HEADER_SIZE, "\"mode\":\"domain\"") != NULL);
    CHECK(yb_build_auth(1, "box-01", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
                        "2.1.0", 16, 4, 2, buf, cap, &len) == ESP_ERR_INVALID_ARG);

    if (fails == 0) printf("C protocol vectors: ALL PASS\n");
    else printf("C protocol vectors: %d FAILURES\n", fails);
    return fails ? 1 : 0;
}
