/* Logical W2 response dispatcher. IRQ guard and delegated 8E1F not implemented. */
#include <stdint.h>
extern uint8_t jm_xread(uint16_t);
extern void jm_xwrite(uint16_t,uint8_t);
#define R jm_xread
#define W jm_xwrite
typedef struct {uint16_t next; uint8_t state, mode, owner, flag22, flag20, flag21, flag2e, status;} jm_response;
static void resume(jm_response *s){
    uint8_t hi=R(0x342a),lo=R(0x342b);
    s->next=((uint16_t)hi<<8)|lo;s->state=0;s->flag22&=(uint8_t)~0x40;W(0x3456,0);
}
static void finish(jm_response *s){if(s->flag22&0x40)resume(s);else s->next=0xdf45;}
static uint8_t reject(jm_response *s){return !(R(2)&0x10)||(s->flag2e&9)||(s->flag20&0x40)||(s->flag2e&0x10);}
void jm_response_stage1(jm_response *s){
    uint8_t hi,lo;
    W(0x7020,0);W(0x7021,0x3a);hi=R(0x341c);lo=R(0x341d);W(0x7025,hi);W(0x7024,lo);
    if(s->flag20&1){W(0x5043,0);W(0x5042,0);W(0x5041,hi);W(0x5040,lo);W(0x7022,0);W(0x7023,0x58);W(0x5051,0x15);}
    else{W(0x0103,0);W(0x0102,0);hi=R(0x341c);lo=R(0x341d);W(0x0101,hi);W(0x0100,lo);W(0x7022,0);W(0x7023,0x11);W(0x007a,0x80);}
    W(0x7026,1);W(0x7e1b,10);
}
static void delay(jm_response*s){W(0x7e21,0x32);s->next=0x81b0;}
/* Return 1 when execution is delegated to 8E1F; otherwise return 0. */
uint8_t jm_response_dispatch(jm_response*s){
    switch(s->state){
    case 1:case 2:
        if(reject(s)){W(0x350b,R(0x350b)|(s->state==1?0x20:0x40));s->status=2;s->next=0xdf45;return 0;}
        if(!(s->flag22&0x10)){delay(s);return 0;}
        if(s->state==1){jm_response_stage1(s);s->next=0xc37f;}
        else if(s->flag20&1){W(0x7e1b,0xfa);s->next=0xc5c0;}
        else{W(0x7e1b,0x96);s->next=0xc5e8;}return 0;
    case 3:W(0x7e21,0x14);s->next=0xc354;return 0;
    case 4:W(0x7c20,0);W(0x7c0d,0x0d);W(0x7c0f,0x0c);finish(s);return 0;
    case 5:case 6:if(s->flag22&0x10)resume(s);else delay(s);return 0;
    case 7:case 8:if(s->flag22&0x10)return 1;delay(s);return 0;
    case 10:W(0x7e21,(s->flag21&0x80)?0x64:0x50);s->next=0xceed;return 0;
    case 11:s->next=0xdda4;return 0;
    default:finish(s);return 0;
    }
}
void jm_response_finalize(jm_response*s){
    if(!s->mode && s->owner<15)W(0x3488+s->owner,0);
    s->state=0;W(0x3456,0);W(0x3508,0);s->flag22&=(uint8_t)~0x52;s->next=0xdf5e;
}
