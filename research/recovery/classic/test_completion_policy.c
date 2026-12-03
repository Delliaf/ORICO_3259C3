#include "completion_policy.h"
#include <assert.h>
#include <stdio.h>
#include <stdint.h>
#include <stddef.h>

static void lifecycle(void) {
    cp_context c={0}, fresh={0};
    cp_token a,b,next,bad;
    assert(!cp_init(&c,0));
    assert(!cp_init(NULL,1));
    assert(cp_init(&c,1));
    assert(!cp_begin(&c,CP_PORTS,0,&a));
    assert(!cp_begin(&c,0,0,NULL));
    assert(cp_query(&c,NULL)==CP_EMPTY);
    assert(!cp_complete(&c,NULL,CP_CONFIRMED_DURABLE));
    assert(!cp_retire(&c,NULL,CP_DURABLE));
    assert(cp_begin(&c,0,7,&a) && cp_begin(&c,1,7,&b));
    assert(a.generation != b.generation);
    assert(!cp_begin(&c,0,8,&next));
    assert(!cp_retire(&c,&a,CP_PENDING));
    assert(!cp_complete(&c,&a,CP_UNKNOWN));
    assert(!cp_complete(&c,&a,(cp_event)999));
    assert(cp_query(&c,&a)==CP_PENDING);
    bad=a; bad.port=1;
    assert(!cp_complete(&c,&bad,CP_CONFIRMED_DURABLE));
    bad=a; bad.tag++;
    assert(!cp_complete(&c,&bad,CP_CONFIRMED_DURABLE));
    bad=a; bad.generation+=2;
    assert(!cp_complete(&c,&bad,CP_CONFIRMED_DURABLE));
    bad=a; bad.epoch++;
    assert(!cp_complete(&c,&bad,CP_CONFIRMED_DURABLE));
    assert(cp_query(&c,&b)==CP_PENDING);
    assert(cp_complete(&c,&a,CP_TIMEOUT));
    assert(!cp_complete(&c,&a,CP_CONFIRMED_DURABLE));
    assert(!cp_cancel_port(&c,0));
    assert(cp_query(&c,&a)==CP_FAILED);
    assert(!cp_retire(&c,&a,CP_DURABLE));
    assert(cp_retire(&c,&a,CP_FAILED));
    assert(!cp_retire(&c,&a,CP_FAILED));
    assert(cp_begin(&c,0,7,&next));
    assert(next.generation!=a.generation);
    assert(!cp_complete(&c,&a,CP_CONFIRMED_DURABLE));
    assert(cp_query(&c,&next)==CP_PENDING);
    assert(cp_cancel_port(&c,0));
    assert(!cp_complete(&c,&next,CP_CONFIRMED_DURABLE));
    assert(!cp_retire(&c,&next,CP_DURABLE));
    assert(cp_query(&c,&b)==CP_PENDING);
    assert(cp_retire(&c,&next,CP_CANCELLED));
    assert(cp_complete(&c,&b,CP_CONFIRMED_DURABLE));
    assert(cp_cancel_port(&c,1));
    assert(!cp_retire(&c,&b,CP_DURABLE));
    assert(cp_retire(&c,&b,CP_CANCELLED));
    assert(cp_begin(&c,0,9,&next));
    assert(cp_complete(&c,&next,CP_CONFIRMED_DURABLE));
    assert(cp_retire(&c,&next,CP_DURABLE));
    /* Explicit boundary fixture. No wrap, no forced discard, peer still usable. */
    c.slots[0].generation=UINT32_MAX-2u;
    assert(cp_begin(&c,0,7,&a) && a.generation==UINT32_MAX);
    assert(cp_complete(&c,&a,CP_ERROR));
    assert(cp_retire(&c,&a,CP_FAILED));
    assert(!cp_begin(&c,0,7,&next));
    c.slots[1].generation=UINT32_MAX-3u;
    assert(cp_begin(&c,1,7,&b) && b.generation==UINT32_MAX-1u);
    assert(cp_complete(&c,&b,CP_ERROR));
    assert(cp_retire(&c,&b,CP_FAILED));
    assert(!cp_begin(&c,1,7,&next));
    /* Separate context, explicit external fresh epoch. */
    assert(cp_init(&fresh,2));
    assert(cp_begin(&fresh,1,7,&next));
    assert(!cp_complete(&fresh,&b,CP_CONFIRMED_DURABLE));
    assert(cp_query(&fresh,&next)==CP_PENDING);
}
static void error_before_durable(void) {
    cp_context c={0};
    cp_token a,b;
    assert(cp_init(&c,3));
    assert(cp_begin(&c,0,0,&a));
    assert(cp_begin(&c,1,0,&b));
    assert(cp_complete(&c,&a,CP_ERROR));
    assert(cp_complete(&c,&b,CP_CONFIRMED_DURABLE));
    assert(!cp_complete(&c,&a,CP_CONFIRMED_DURABLE));
    assert(!cp_retire(&c,&a,CP_DURABLE));
    assert(cp_retire(&c,&b,CP_DURABLE));
    assert(cp_query(&c,&a)==CP_FAILED);
    assert(cp_retire(&c,&a,CP_FAILED));
}
static void reset_lifetime(void) {
    cp_context c={0}, invalid={0};
    cp_token a,b,next;
    invalid.slots[0].state=CP_PENDING;
    assert(!cp_init(&invalid,1));
    assert(cp_init(&c,10));
    assert(cp_begin(&c,0,9,&a) && cp_begin(&c,1,9,&b));
    assert(cp_complete(&c,&b,CP_ERROR));
    assert(!cp_init(&c,11));
    assert(!cp_rotate_epoch(&c,11));
    assert(cp_query(&c,&a)==CP_PENDING && cp_query(&c,&b)==CP_FAILED);
    assert(cp_quiesce(&c));
    assert(cp_quiesce(&c));
    assert(!cp_begin(&c,0,7,&next));
    assert(cp_query(&c,&a)==CP_CANCELLED && cp_query(&c,&b)==CP_FAILED);
    assert(!cp_complete(&c,&a,CP_CONFIRMED_DURABLE));
    assert(!cp_rotate_epoch(&c,11));
    assert(cp_retire(&c,&a,CP_CANCELLED));
    assert(!cp_begin(&c,0,7,&next));
    assert(!cp_rotate_epoch(&c,11));
    assert(cp_retire(&c,&b,CP_FAILED));
    assert(!cp_rotate_epoch(&c,10) && !cp_rotate_epoch(&c,9));
    assert(cp_rotate_epoch(&c,11));
    assert(cp_begin(&c,0,9,&next));
    assert(!cp_complete(&c,&a,CP_CONFIRMED_DURABLE));
    assert(cp_query(&c,&next)==CP_PENDING);
    assert(cp_complete(&c,&next,CP_CONFIRMED_DURABLE));
    assert(cp_quiesce(&c));
    assert(cp_query(&c,&next)==CP_CANCELLED);
    assert(!cp_retire(&c,&next,CP_DURABLE));
    assert(cp_retire(&c,&next,CP_CANCELLED));
    assert(cp_rotate_epoch(&c,UINT64_MAX));
    assert(cp_quiesce(&c));
    assert(!cp_rotate_epoch(&c,1));
}
int main(void) {
    lifecycle();
    error_before_durable();
    reset_lifetime();
    puts("PASS: admission, durability, error retention, cancellation, retirement, reuse, port separation, exhaustion, epoch, peer isolation, reset drain");
    return 0;
}
