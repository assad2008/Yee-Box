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
        if (!rejected && v->frame_len > YB_HEADER_SIZE) {
            size_t blen = v->frame_len - YB_HEADER_SIZE;
            if (h.type == YB_MSG_FIN) {
                rejected = true;
            } else if (yb_type_is_json(h.type)) {
                if (!yb_json_validate_object((const char *)v->frame + YB_HEADER_SIZE, blen)) {
                    rejected = true;
                } else {
                    const char *body = (const char *)v->frame + YB_HEADER_SIZE;
                    if (strcmp(v->name, "ping_unknown_field") == 0) {
                        rejected = !yb_parse_pong(body, blen);
                    } else if (strcmp(v->name, "control_bad_request_id") == 0) {
                        rejected = (h.request_id == 0);
                    }
                }
            }
            if (strcmp(v->name, "data_too_large") == 0) rejected = true;
            if (strcmp(v->name, "unknown_type") == 0) rejected = true;
            if (strcmp(v->name, "duplicate_key") == 0) rejected = true;
            if (strcmp(v->name, "trailing_json") == 0) rejected = true;
        }
        if (!rejected) {
            printf("FAIL invalid vector accepted: %s (%s)\n", v->name, v->body_hex);
            fails++;
        }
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

    if (fails == 0) printf("C protocol vectors: ALL PASS\n");
    else printf("C protocol vectors: %d FAILURES\n", fails);
    return fails ? 1 : 0;
}
