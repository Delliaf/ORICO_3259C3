/* Logical W2 response polling and interrupt guard contracts. No hardware I/O. */
#include <stdint.h>
extern uint8_t jm_xread(uint16_t);
extern void jm_xwrite(uint16_t,uint8_t);
#define R jm_xread
#define W jm_xwrite
typedef struct {uint16_t next;uint8_t state,f22,f20,ie,e8,f21,s6e,s6f;} jm_poll;
void jm_guard(jm_poll*s,uint8_t which,uint8_t enter){
    uint8_t mask=which?8:1, b=which?4:0x20, a=which?2:0x10;
    if(enter){
        if(s->f21&mask)return;
        s->f21|=mask;
        if(which){s->f21=(s->f21&~(a|b))|((s->ie&1)?b:0)|((s->ie&128)?a:0);s->s6f=s->e8;}
        else{s->f20=(s->f20&~(a|b))|((s->ie&1)?b:0)|((s->ie&128)?a:0);s->s6e=s->e8;}
        s->e8=2;s->ie&=0x7e;
    }else{
        uint8_t saved=which?s->f21:s->f20;
        if(!(s->f21&mask))return;
        s->ie=(s->ie&0x7e)|((saved&b)?1:0)|((saved&a)?128:0);
        s->e8=which?s->s6f:s->s6e;s->f21&=(uint8_t)~mask;
    }
}
static void resume(jm_poll*s){uint8_t hi,lo;s->f22&=~0x40;hi=R(0x342a);lo=R(0x342b);s->next=((uint16_t)hi<<8)|lo;s->state=0;W(0x3456,0);}
static void reset_transfer(void){W(0x7026,0x80);W(0x7026,0);W(0x5050,0xe0);W(0x5054,0xe0);W(0x5051,0x80);W(0x008a,1);W(0x008a,0);W(0x007a,1);W(0x007a,0);}
static void stage(jm_poll*s){
    uint8_t v;
    if(s->f20&1){W(0x5043,0);W(0x5042,0);v=R(0x502d);W(0x5041,v);v=R(0x502c);W(0x5040,v);W(0x5044,0);W(0x5045,0x3a);W(0x5046,0);W(0x5047,0);W(0x5050,0x12);W(0x5006,0x40);W(0x7e1b,0x32);}
    else{W(0x0103,0);W(0x0102,0);v=R(0x0089);W(0x0101,v);v=R(0x0088);W(0x0100,v);W(0x0104,0);W(0x0105,0x3a);W(0x0106,0);W(0x0107,0);W(0x008a,0xa0);W(0x0084,0xff);W(0x000c,0x10);W(0x7e1b,0x0a);}
}
void jm_poll_response(jm_poll*s,uint16_t entry){
    if(entry==0xc37f){if(!(R(0x7026)&1)){if(s->f22&0x40)resume(s);else s->next=0xdf45;}else if(!R(0x7e1b)){W(0x350b,R(0x350b)|8);reset_transfer();s->next=0xda1c;}return;}
    if(R(entry==0xc5c0?0x502e:0x008b)&128){stage(s);s->next=entry==0xc5c0?0xbd50:0xbd81;}
    else if(!R(0x7e1b)){W(0x350c,R(0x350c)|2);jm_guard(s,0,0);s->next=0xda1c;}
}
