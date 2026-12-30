#pragma once

#include <string.h>
#include "yb_protocol.h"

/* One ordered control stream, one outstanding snapshot. A replay can arrive
 * after the next snapshot was sent but before its result is received. */
typedef struct {
    uint32_t request_id;
    yb_rule_result_t *result;
    uint32_t listeners_down;
} rule_ack_t;

typedef enum { RULE_ACK_INVALID, RULE_ACK_DUPLICATE, RULE_ACK_APPLY } rule_ack_action_t;

/* The Go node updates its cached result after a listener fails. Remember
 * the corresponding RULE_DOWN without ever reapplying an old OK result. */
static inline bool rule_ack_down_code(const char *code)
{
    return code && (strcmp(code, YB_CODE_LISTENER_FAILED) == 0 ||
                    strcmp(code, YB_CODE_DOMAIN_INVALID) == 0 ||
                    strcmp(code, YB_CODE_DOMAIN_IN_USE) == 0 ||
                    strcmp(code, YB_CODE_DOMAIN_ALLOC_FAILED) == 0);
}

static inline void rule_ack_note_down(rule_ack_t *last, const yb_rule_down_t *down)
{
    _Static_assert(YB_DEVICE_RULES_MAX <= 32, "listener bitmap too small");
    if (!last->result || !rule_ack_down_code(down->code)) return;
    for (int i = 0; i < last->result->count; ++i) {
        const yb_rule_result_item_t *it = &last->result->results[i];
        if (it->gen == down->gen && strcmp(it->id, down->rule_id) == 0 &&
            (it->has_bound_port || it->has_public_host))
            last->listeners_down |= UINT32_C(1) << i;
    }
}

static inline rule_ack_action_t rule_ack_classify(
    const rule_ack_t *last, uint32_t request_id, const yb_rule_result_t *rr,
    uint32_t pending_id, uint32_t pending_rev, const char ids[][33],
    const uint32_t *gens, int count)
{
    if (!request_id || !rr->rev || rr->count < 0 || rr->count > YB_DEVICE_RULES_MAX)
        return RULE_ACK_INVALID;
    if (last->result && request_id == last->request_id) {
        if (rr->rev != last->result->rev || rr->count != last->result->count)
            return RULE_ACK_INVALID;
        for (int i = 0; i < rr->count; ++i) {
            const yb_rule_result_item_t *old = &last->result->results[i];
            const yb_rule_result_item_t *it = &rr->results[i];
            if (old->gen != it->gen || strcmp(old->id, it->id) != 0)
                return RULE_ACK_INVALID;
            if ((last->listeners_down & (UINT32_C(1) << i)) &&
                old->domain == it->domain && rule_ack_down_code(it->code) &&
                !it->has_bound_port && !it->has_public_host)
                continue;
            if (strcmp(old->code, it->code) != 0 || old->domain != it->domain ||
                old->has_bound_port != it->has_bound_port || old->bound_port != it->bound_port ||
                old->has_public_host != it->has_public_host ||
                (old->has_public_host && strcmp(old->public_host, it->public_host) != 0))
                return RULE_ACK_INVALID;
        }
        return RULE_ACK_DUPLICATE;
    }
    if (request_id != pending_id || rr->rev != pending_rev || rr->count != count)
        return RULE_ACK_INVALID;
    bool matched[YB_DEVICE_RULES_MAX] = {0};
    for (int i = 0; i < count; ++i) {
        int k;
        for (k = 0; k < count; ++k) {
            if (!matched[k] && gens[k] == rr->results[i].gen &&
                strcmp(ids[k], rr->results[i].id) == 0) {
                matched[k] = true;
                break;
            }
        }
        if (k == count) return RULE_ACK_INVALID;
    }
    return RULE_ACK_APPLY;
}
