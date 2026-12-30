/* Host regression tests. Only the ESP-TLS transport is replaced by a stub.
 * From the repository root, with IDF_PATH set and either board configured:
 *   board=esp32-4m  # or s3-n16r8
 *   idf="$IDF_PATH/components"
 *   zig cc -std=gnu17 -I tests/tunnel/stubs -I components/tcp_relay \
 *     -I components/tunnel_client -I components/yb_protocol/include \
 *     -I "$idf/json/cJSON" -I "$idf/esp_common/include" -I "build-$board/config" \
 *     -include "boards/$board/board_config.h" -I "boards/$board" \
 *     tests/tunnel/test_tunnel_p0.c components/yb_protocol/yb_protocol.c \
 *     components/yb_protocol/yb_strict_json.c components/yb_protocol/yb_messages.c \
 *     "$idf/json/cJSON/cJSON.c" -o test_tunnel_p0 && ./test_tunnel_p0
 */
#include <assert.h>
#include <stdio.h>
#include <string.h>
#include "relay_tls_write.h"
#include "rule_ack.h"

static void check_tls_retry(void)
{
    uint8_t payload[YB_DATA_MAX] = {0};
    relay_write_retry_t retry = {0};
    esp_tls_t tls = {0};
    size_t n = 0;
    /* First turn spent 12 bytes on the header. The next turn gets 4096. */
    size_t first = sizeof(payload) - YB_HEADER_SIZE;
    tls.ret = ESP_TLS_ERR_SSL_WANT_WRITE;
    assert(relay_tls_write(&tls, &retry, payload, first, &n));
    assert(n == 0 && !retry.want_read && tls.len == 4084);
    tls.ret = ESP_TLS_ERR_SSL_WANT_READ;
    assert(relay_tls_write(&tls, &retry, payload, sizeof(payload), &n));
    assert(n == 0 && retry.want_read && tls.buf == payload && tls.len == first);
    assert(!relay_tls_write(&tls, &retry, payload + 1, sizeof(payload) - 1, &n));
    tls.ret = 100;
    assert(relay_tls_write(&tls, &retry, payload, sizeof(payload), &n));
    assert(tls.len == first && n == 100 && !retry.buf && !retry.want_read);
    tls.ret = sizeof(payload) - n;
    assert(relay_tls_write(&tls, &retry, payload + 100, sizeof(payload) - 100, &n));
    assert(tls.buf == payload + 100 && n + 100 == sizeof(payload));

    /* A header (including FIN) can also start at the end of a turn. */
    tls.ret = ESP_TLS_ERR_SSL_WANT_WRITE;
    assert(relay_tls_write(&tls, &retry, payload, 3, &n) && n == 0);
    tls.ret = 3;
    assert(relay_tls_write(&tls, &retry, payload, YB_HEADER_SIZE, &n));
    assert(tls.len == 3 && n == 3 && !retry.buf);
    tls.ret = -1;
    assert(!relay_tls_write(&tls, &retry, payload, 1, &n));
}

static void check_rule_results(void)
{
    const char ids[][33] = {"lab-web", "other"};
    const uint32_t gens[] = {1, 2};
    const char body[] = "{\"rev\":1,\"results\":[{\"id\":\"lab-web\",\"gen\":1,"
                        "\"code\":\"OK\",\"boundPort\":18080}]}";
    rule_ack_t last = {0};
    yb_rule_result_t first, reply;
    assert(yb_parse_rule_result(body, strlen(body), &first));
    assert(rule_ack_classify(&last, 3, &first, 3, 1, ids, gens, 1) == RULE_ACK_APPLY);
    last = (rule_ack_t){.request_id = 3, .result = &first};
    assert(yb_parse_rule_result(body, strlen(body), &reply));
    assert(rule_ack_classify(&last, 3, &reply, 0, 0, ids, gens, 0) == RULE_ACK_DUPLICATE);
    /* Late duplicate must not consume the in-flight rev 2. */
    assert(rule_ack_classify(&last, 3, &reply, 4, 2, ids, gens, 2) == RULE_ACK_DUPLICATE);
    assert(rule_ack_classify(&last, 5, &reply, 4, 2, ids, gens, 2) == RULE_ACK_INVALID);
    assert(rule_ack_classify(&last, 4, &reply, 4, 2, ids, gens, 1) == RULE_ACK_INVALID);
    reply.results[0].bound_port++;
    assert(rule_ack_classify(&last, 3, &reply, 0, 0, ids, gens, 0) == RULE_ACK_INVALID);
    reply.results[0].bound_port = 0;
    reply.results[0].has_bound_port = false;
    strcpy(reply.results[0].code, YB_CODE_LISTENER_FAILED);
    assert(rule_ack_classify(&last, 3, &reply, 0, 0, ids, gens, 0) == RULE_ACK_INVALID);
    yb_rule_down_t down = {.rule_id = "lab-web", .gen = 1, .code = YB_CODE_LISTENER_FAILED};
    rule_ack_note_down(&last, &down);
    assert(rule_ack_classify(&last, 3, &reply, 4, 2, ids, gens, 2) == RULE_ACK_DUPLICATE);
    assert(rule_ack_classify(&last, 3, &first, 4, 2, ids, gens, 2) == RULE_ACK_DUPLICATE);

    reply = first;
    reply.rev = 2;
    assert(rule_ack_classify(&last, 3, &reply, 4, 2, ids, gens, 1) == RULE_ACK_INVALID);
    assert(rule_ack_classify(&last, 4, &reply, 4, 2, ids, gens, 2) == RULE_ACK_INVALID);
    reply.count = 2;
    reply.results[1] = reply.results[0];
    assert(rule_ack_classify(&last, 4, &reply, 4, 2, ids, gens, 2) == RULE_ACK_INVALID);
    strcpy(reply.results[1].id, "other");
    assert(rule_ack_classify(&last, 4, &reply, 4, 2, ids, gens, 2) == RULE_ACK_INVALID);
    reply.results[1].gen = 2;
    assert(rule_ack_classify(&last, 4, &reply, 4, 2, ids, gens, 2) == RULE_ACK_APPLY);
    last = (rule_ack_t){0};
    assert(rule_ack_classify(&last, 3, &first, 0, 0, ids, gens, 0) == RULE_ACK_INVALID);
    reply.count = 0;
    assert(rule_ack_classify(&last, 4, &reply, 4, 2, ids, gens, 0) == RULE_ACK_APPLY);
}

int main(void)
{
    check_tls_retry();
    check_rule_results();
    puts("Tunnel P0: ALL PASS");
    return 0;
}
