#include "completion_policy.h"
#include <stddef.h>
#include <stdint.h>

static bool valid(const cp_context *c, uint8_t p) {
    return c != NULL && c->epoch != 0 && p < CP_PORTS;
}
static bool matches(const cp_context *c, const cp_token *t) {
    if (t == NULL || !valid(c,t->port) || t->epoch != c->epoch || t->generation == 0) return false;
    const cp_slot *s = &c->slots[t->port];
    return s->state != CP_EMPTY && s->generation == t->generation && s->tag == t->tag;
}
bool cp_init(cp_context *c, uint64_t epoch) {
    if (c == NULL || epoch == 0 || c->epoch != 0 || c->quiescing) return false;
    for (uint8_t p=0; p<CP_PORTS; ++p) {
        if (c->slots[p].state != CP_EMPTY || c->slots[p].generation != 0 || c->slots[p].tag != 0 || c->slots[p].reason != CP_UNKNOWN || c->slots[p].settled) return false;
    }
    c->epoch = epoch;
    return true;
}
bool cp_begin(cp_context *c, uint8_t port, uint32_t tag, cp_token *out) {
    if (!valid(c,port) || out == NULL || c->quiescing) return false;
    cp_slot *s = &c->slots[port];
    if (s->state != CP_EMPTY || s->generation > UINT32_MAX - 2u) return false;
    /* Odd generations for A, even for B; no cross-port alias on misrouting. */
    s->generation = s->generation == 0 ? (uint32_t)port + 1u : s->generation + 2u;
    s->tag = tag;
    s->state = CP_PENDING;
    s->reason = CP_UNKNOWN;
    s->settled = false;
    out->epoch=c->epoch;
    out->generation=s->generation;
    out->tag=tag;
    out->port=port;
    return true;
}
cp_state cp_query(const cp_context *c, const cp_token *t) {
    return matches(c,t) ? (cp_state)c->slots[t->port].state : CP_EMPTY;
}
bool cp_complete(cp_context *c, const cp_token *t, cp_event e) {
    if (!matches(c,t)) return false;
    cp_slot *s = &c->slots[t->port];
    if (e == CP_ERROR || e == CP_TIMEOUT) {
        if (s->state != CP_PENDING && s->state != CP_DURABLE && s->state != CP_CANCELLED) return false;
        /* Before acknowledgement, contradictory failure takes precedence.
         * Require a new settlement attestation after a changed outcome. */
        s->state=CP_FAILED;
        s->reason=(uint8_t)e;
        s->settled=false;
        return true;
    }
    if (s->state != CP_PENDING || e != CP_CONFIRMED_DURABLE) return false;
    s->state=CP_DURABLE;
    return true;
}
bool cp_cancel_port(cp_context *c, uint8_t port) {
    if (!valid(c,port)) return false;
    cp_slot *s = &c->slots[port];
    /* Do not deliver a staged success across a cancelled transport lifetime. */
    if (s->state != CP_PENDING && s->state != CP_DURABLE) return false;
    s->state=CP_CANCELLED;
    s->settled=false;
    return true;
}
static bool terminal(uint8_t state) {
    return state == CP_DURABLE || state == CP_FAILED || state == CP_CANCELLED;
}
bool cp_confirm_settled(cp_context *c, const cp_token *t, cp_state expected_outcome) {
    if (!matches(c,t)) return false;
    cp_slot *s = &c->slots[t->port];
    if (!terminal(s->state) || s->settled || s->state != expected_outcome) return false;
    s->settled=true;
    return true;
}
bool cp_ready_to_ack(const cp_context *c, const cp_token *t) {
    if (!matches(c,t)) return false;
    const cp_slot *s = &c->slots[t->port];
    return terminal(s->state) && s->settled;
}
cp_event cp_failure_reason(const cp_context *c, const cp_token *t) {
    if (!matches(c,t) || c->slots[t->port].state != CP_FAILED) return CP_UNKNOWN;
    return (cp_event)c->slots[t->port].reason;
}
bool cp_retire(cp_context *c, const cp_token *t, cp_state acknowledged) {
    if (!matches(c,t)) return false;
    cp_slot *s = &c->slots[t->port];
    if (s->state != acknowledged || !s->settled) return false;
    if (acknowledged != CP_DURABLE && acknowledged != CP_FAILED && acknowledged != CP_CANCELLED) return false;
    s->state = CP_EMPTY;
    s->tag = 0;
    s->reason = CP_UNKNOWN;
    s->settled = false;
    /* Generation deliberately survives retirement. Never wrap. */
    return true;
}

bool cp_quiesce(cp_context *c) {
    if (!valid(c,0)) return false;
    c->quiescing=true;
    for (uint8_t p=0; p<CP_PORTS; ++p) {
        (void)cp_cancel_port(c,p);
    }
    return true;
}
bool cp_rotate_epoch(cp_context *c, uint64_t epoch) {
    if (!valid(c,0) || !c->quiescing || epoch <= c->epoch) return false;
    for (uint8_t p=0; p<CP_PORTS; ++p) {
        if (c->slots[p].state != CP_EMPTY) return false;
    }
    for (uint8_t p=0; p<CP_PORTS; ++p) {
        c->slots[p].generation=0;
        c->slots[p].tag=0;
        c->slots[p].state=CP_EMPTY;
        c->slots[p].reason=CP_UNKNOWN;
        c->slots[p].settled=false;
    }
    c->epoch=epoch;
    c->quiescing=false;
    return true;
}
