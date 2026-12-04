/* W2 original logical continuations, not a target ABI or hardware model. */
#include <stdint.h>
extern uint8_t jm_xread(uint16_t);
extern void jm_xwrite(uint16_t,uint8_t);
typedef struct { uint16_t next; uint8_t depth,scon,sbuf,flags; } jm_cont;
#define R jm_xread
#define W jm_xwrite
/* DCD9: the original spins until TI; the adapter exposes that boundary. */
static uint8_t tx(jm_cont *s,uint8_t ch){
    if(!(s->scon&2))return 1;
    s->scon&=(uint8_t)~2u;s->sbuf=ch;return 0;
}
uint8_t jm_identify_finish(jm_cont *s){
    if(!(R(0x6387)&1)){
        if(R(0x3464)){s->next=0xba82;return 0;}
        if(tx(s,0x64))return 1;
        s->next=0xd883;return 0;
    }
    if(R(0x7e19))return 0;
    W(0x3414,R(0x3414)|8);W(0x6387,0x80);
    W(0x632c,0x0c);W(0x632f,0);W(0x632c,0);W(0x632f,0);
    W(0x6387,0);s->next=0xcbad;return 0;
}
uint8_t jm_identify_pop(jm_cont *s){
    uint8_t hi,lo;
    if(!s->depth){s->flags&=(uint8_t)~1u;s->next=0xdf5c;return 0;}
    hi=R(0x3424);lo=R(0x3425);s->next=(uint16_t)((uint16_t)hi<<8)|lo;
    hi=R(0x3426);lo=R(0x3427);W(0x3424,hi);W(0x3425,lo);
    hi=R(0x3428);lo=R(0x3429);W(0x3426,hi);W(0x3427,lo);
    W(0x3428,0);W(0x3429,0);--s->depth;
    return tx(s,0x7c);
}
static uint16_t word2(void){uint8_t hi=R(0x3605);return (uint16_t)((uint16_t)hi<<8)|R(0x3604);}
/* 5CCB dispatch boundary; targets have not been executed by this function. */
uint16_t jm_identify_callback_route(uint8_t state){
    if(state!=1)return 0x5d2e;
    if(R(0x3600)&4)return 0x5d97;
    switch(word2()){
    case 0x37c8:case 0x738c:return 0x5d97;
    case 0x8c73:case 0xc837:return 0x5d06;
    default:return 0x5d25;
    }
}
/* 18CF: return 0 for continue at 190B, 1 for original error RET/CY=1. */
uint8_t jm_identify_validate_prefix(void){
    uint16_t w;
    if(R(0x3600)&4){W(0x3415,R(0x3415)|1);return 1;}
    w=word2();
    if(w==0x738c||w==0xc837)return 0;
    W(0x3415,R(0x3415)|2);return 1;
}
