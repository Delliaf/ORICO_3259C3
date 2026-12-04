/* Logical response completion; separate success and timeout continuations. */
#include <stdint.h>
extern uint8_t jm_xread(uint16_t);
extern void jm_xwrite(uint16_t,uint8_t);
#define R jm_xread
#define W jm_xwrite
typedef struct {uint16_t next;uint8_t state,f22,f20,ie,e8,f21,s6e,s6f;} jm_poll;
extern void jm_guard(jm_poll*,uint8_t,uint8_t);
void jm_response_complete(jm_poll*s,uint16_t entry){
    uint8_t hi,lo;
    if(entry==0xda1c){s->state=0;W(0x3456,0);W(0x3508,0);s->f22&=(uint8_t)~0x12;s->next=0xdf5f;return;}
    if(!(R(entry==0xbd50?0x5050:0x008a)&(entry==0xbd50?0x10:0x80))){
        jm_guard(s,0,0);
        if(s->f22&0x40){s->f22&=(uint8_t)~0x40;hi=R(0x342a);lo=R(0x342b);s->next=((uint16_t)hi<<8)|lo;s->state=0;W(0x3456,0);}
        else s->next=0xdf45;
        return;
    }
    if(R(0x7e1b))return;
    W(0x350c,R(0x350c)|0x80);
    if(entry==0xbd50){W(0x5050,0xe0);W(0x5054,0xe0);W(0x5051,0x80);}
    else{W(0x008a,1);W(0x008a,0);W(0x007a,1);W(0x007a,0);}
    jm_guard(s,0,0);s->next=0xda1c;
}
