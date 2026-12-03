/* Original W2 B974 status follow-up, not final status delivery. */
#include <stdint.h>
extern uint8_t jm_xread(uint16_t);
extern void jm_xwrite(uint16_t,uint8_t);
extern uint8_t jm_foreground_ready(uint8_t);
#define R jm_xread
#define W jm_xwrite
typedef struct {uint16_t foreground;uint8_t logical,error,flag20,flag24;} jm_status;
uint8_t jm_status_followup(jm_status*s){
    uint8_t a;
    if(!jm_foreground_ready(s->flag20&1u))return 0;
    s->foreground=0x551c;
    s->flag24&=0xa7u;
    W(0x3fcf,0xff);W(0x4b0d,0);W(0x4b0e,0xff);
    if(R(0x78e0))s->flag24|=1u;else s->flag24&=0xfeu;
    if(s->flag20&4u)return 1;
    if(s->flag20&1u){while(R(0x50e2)){a=R(0x502f);W(0x502f,a|0x80);}}
    else{W(0x008b,0);W(0x008b,0);}
    return 1;
}
