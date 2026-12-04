/* W2 original 190B..1992, host logical XDATA adapter; no target ABI claim. */
#include <stdint.h>
extern uint8_t jm_xread(uint16_t);
extern void jm_xwrite(uint16_t,uint8_t);
#define R jm_xread
#define W jm_xwrite
static uint16_t slot16(uint8_t context){return 0x3f18u+((context&15u)<<4);}
/* Original MUL B high byte is discarded; only low product and base carry. */
static uint16_t slot24(uint8_t context){return 0x3e38u+(uint8_t)(context*24u);}
static void copy(uint16_t dst,uint16_t src,uint8_t size){
    uint8_t i;for(i=0;i<size;++i){uint8_t v=R(src+i);W(dst+i,v);}
}
static void swap_pairs(uint8_t size,uint16_t (*slot)(uint8_t)){
    uint8_t i,a,b,c;
    for(i=0;i<size;i+=2){
        c=R(0x3513);b=R(slot(c)+i+1);a=R(slot(c)+i);
        c=R(0x3513);W(slot(c)+i+1,a);W(slot(c)+i,b);
    }
}
void jm_identify_context(void){
    uint8_t c;
    copy(slot16(R(0x3513)),0x3614,16);swap_pairs(16,slot16);
    if(!R(0x34f7)){copy(slot24(R(0x3513)),0x3636,24);swap_pairs(24,slot24);}
    c=R(0x3513);W(0x3fa6u+c,0);
    if(R(0x3699)&1){
        W(0x3fa6u+c,1);
        if((R(0x7cff)&3)==2 && R(0x34a0)>=3){c=R(0x3513);W(0x3fa6u+c,0);}
    }
}
