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
        if (c->slots[p].state != CP_EMPTY || c->slots[p].generation != 0 || c->slots[p].tag != 0) return false;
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
    out->epoch=c->epoch;
    out->generation=s->generation;
    out->tag=tag;
    out->port=port;
    return true;
}
cp_state cp_query(const cp_context *c, const cp_token *t) {
    return matches(c,t) ? c->slots[t->port].state : CP_EMPTY;
}
bool cp_complete(cp_context *c, const cp_token *t, cp_event e) {
    if (!matches(c,t)) return false;
    cp_slot *s = &c->slots[t->port];
    if (s->state != CP_PENDING) return false;
    switch(e) {
    case CP_CONFIRMED_DURABLE: s->state=CP_DURABLE; return true;
    case CP_ERROR: case CP_TIMEOUT: s->state=CP_FAILED; return true;
    default: return false;
    }
}
bool cp_cancel_port(cp_context *c, uint8_t port) {
    if (!valid(c,port)) return false;
    cp_slot *s = &c->slots[port];
    /* Do not deliver a staged success across a cancelled transport lifetime. */
    if (s->state != CP_PENDING && s->state != CP_DURABLE) return false;
    s->state=CP_CANCELLED;
    return true;
}
bool cp_retire(cp_context *c, const cp_token *t, cp_state acknowledged) {
    if (!matches(c,t)) return false;
    cp_slot *s = &c->slots[t->port];
    if (s->state != acknowledged) return false;
    if (acknowledged != CP_DURABLE && acknowledged != CP_FAILED && acknowledged != CP_CANCELLED) return false;
    s->state = CP_EMPTY;
    s->tag = 0;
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
    }
    c->epoch=epoch;
    c->quiescing=false;
    return true;
}
