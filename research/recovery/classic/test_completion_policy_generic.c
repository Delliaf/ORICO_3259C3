/* Generic simulator fixture, unrelated to device memory placement.
 * The fixed result area belongs only to this isolated test program.
 */
#include "completion_policy.h"
static __xdata cp_context c;
static __xdata cp_token a,b,next;
__xdata __at (0x7000) volatile uint8_t result[8];
#define CHECK(expr) do { if (!(expr)) { result[0]=0xff; return; } ++result[1]; } while(0)
static void run(void) {
    CHECK(cp_init(&c,1));
    CHECK(cp_begin(&c,0,9,&a));
    CHECK(cp_begin(&c,1,9,&b));
    CHECK(a.generation != b.generation);
    CHECK(!cp_confirm_settled(&c,&a,CP_DURABLE));
    CHECK(cp_complete(&c,&a,CP_CONFIRMED_DURABLE));
    CHECK(!cp_ready_to_ack(&c,&a));
    CHECK(cp_confirm_settled(&c,&a,CP_DURABLE));
    CHECK(cp_ready_to_ack(&c,&a));
    CHECK(cp_complete(&c,&a,CP_ERROR));
    CHECK(cp_failure_reason(&c,&a)==CP_ERROR);
    CHECK(!cp_confirm_settled(&c,&a,CP_DURABLE));
    CHECK(!cp_ready_to_ack(&c,&a));
    CHECK(!cp_retire(&c,&a,CP_FAILED));
    CHECK(cp_query(&c,&b)==CP_PENDING);
    CHECK(cp_quiesce(&c));
    CHECK(cp_query(&c,&b)==CP_CANCELLED);
    CHECK(!cp_confirm_settled(&c,&b,CP_DURABLE));
    CHECK(!cp_rotate_epoch(&c,2));
    CHECK(cp_confirm_settled(&c,&a,CP_FAILED));
    CHECK(cp_retire(&c,&a,CP_FAILED));
    CHECK(!cp_rotate_epoch(&c,2));
    CHECK(cp_confirm_settled(&c,&b,CP_CANCELLED));
    CHECK(cp_retire(&c,&b,CP_CANCELLED));
    CHECK(cp_rotate_epoch(&c,2));
    CHECK(cp_begin(&c,0,9,&next));
    CHECK(!cp_confirm_settled(&c,&a,CP_FAILED));
    CHECK(cp_query(&c,&next)==CP_PENDING);
    result[0]=0xa5;
}
void main(void) {
    result[0]=0;
    result[1]=0;
    result[2]=sizeof(cp_context);
    result[3]=sizeof(cp_token);
    result[4]=sizeof(cp_slot);
    result[5]=0;
    result[6]=0;
    result[7]=0;
    run();
    for (;;) {}
}
