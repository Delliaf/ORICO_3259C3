/* Logical W2 callback dispatch, external UART events; no target ABI. */
#include <stdint.h>
extern uint8_t jm_xread(uint16_t);
extern void jm_xwrite(uint16_t,uint8_t);
extern void jm_tx(uint8_t); /* caller supplies blocking/ready transport */
typedef struct { uint16_t next; uint8_t depth; } jm_dispatch;
#define R jm_xread
#define W jm_xwrite
static void clear(jm_dispatch *s){uint8_t i;s->depth=0;for(i=0;i<6;i++)W(0x3424+i,0);}
static void push(jm_dispatch *s,uint16_t target){
    uint8_t a,b;a=R(0x3426);b=R(0x3427);W(0x3428,a);W(0x3429,b);
    a=R(0x3424);b=R(0x3425);W(0x3426,a);W(0x3427,b);
    W(0x3424,(uint8_t)(target>>8));W(0x3425,(uint8_t)target);
    if(++s->depth>=3)s->depth=3;
}
void jm_dispatch_body(jm_dispatch *s,uint16_t entry,uint8_t bit7e){
    uint16_t target;uint8_t change;
    if(entry==0x5d06 || entry==0x5d97){
        clear(s);push(s,0xc452);push(s,0xc922);push(s,0xd042);
        s->next=entry==0x5d06?0xd0a7:0xce0f;return;
    }
    if(entry==0x5d25){W(0x3414,R(0x3414)|0x10);s->next=0xcbad;return;}
    if(entry==0x5d33){s->next=0xcbad;return;}
    /* Validated-parser continuation at 5D3A only. */
    change=(!R(0x345d) && R(0x345e)!=0xff);
    if(change){jm_tx(0x73);jm_tx(0x66);clear(s);}
    target=!bit7e?0x4b5d:(R(0x3514)==0x10?0xa332:0xd333);
    if(change){push(s,target);s->next=0xc8fe;}else s->next=target;
}
