/* Offline W2 normal data preparation semantics, stable fixture observations.
 * These callbacks address isolated model memory only, not a physical device.
 * Stops at the next scheduled callback; no transfer completion claim. */
#include <stdint.h>
extern uint8_t jm_xread(uint16_t);
extern void jm_xwrite(uint16_t,uint8_t);
#define R jm_xread
#define W jm_xwrite
typedef struct {uint16_t foreground;uint8_t status,error,logical,flag20,flag22,flag24,ie,e8;} jm_data_prepare;
static void pack_length(jm_data_prepare*s){
    uint8_t a,i,b=0;uint16_t dst=(s->flag20&1u)?0x5040:0x0100;
    if(s->flag20&4u){
        for(i=0;i<4;i++)W(0x341eu+i,0);
        a=R(0x341c);b=R(0x341d);W(0x341e,0);W(0x341f,0);W(0x3420,a);W(0x3421,b);
    }
    a=R(0x3421);W(dst,a);
    for(i=0;i<4;i++){a=R(0x341eu+i);if(i==2)b=a;}
    W(dst+1,b);W(dst+2,0);W(dst+3,0);
    a=R(0x3421);W(0x349b,a);
    for(i=0;i<4;i++){a=R(0x341eu+i);if(i==2)b=a;}
    W(0x349a,b);W(0x3499,0);W(0x3498,0);
}
static void pack_count(jm_data_prepare*s){
    uint8_t i,a;uint16_t dst=(s->flag20&1u)?0x5040:0x0100;
    for(i=0;i<4;i++){a=R(0x4c07u+i);W(dst+i,a);}
    for(i=0;i<4;i++){a=R(0x4c07u+i);W(0x349bu-i,a);}
}
static void tag(jm_data_prepare*s){
    uint8_t hi=R(0x35d1),lo=R(0x35d2),a;
    W(0x50ec,0);
    if(s->flag20&4u){W(0x5078,lo);W(0x5079,hi);s->flag24&=0xbf;W(0x4b0d,0);W(0x4b0e,255);a=R(0x4b0c);W(0x4b0c,a&0xfd);}
    else{W(0x5070,lo);W(0x5071,hi);s->flag24|=0x40;W(0x4b0d,hi);W(0x4b0e,lo);a=R(0x4b0c);W(0x4b0c,a&0xfb);}
}
void jm_data_prepare_turn(jm_data_prepare*s){
    uint8_t hi,lo,a;uint16_t target;
    if(s->foreground==0xcc0f){
        if(!(R(0x006b)&0x80u))return;
        hi=R(0x35d1);lo=R(0x35d2);
        W(0x351e,(s->flag20&4u)?6:7);W(0x351f,hi);W(0x3520,lo);
        a=R(0x0082);W(0x0082,a&0x3f);W(0x0068,4);
        s->e8=2;s->ie&=0x7e;
        a=R(0x351e);W(0x1480,a);W(0x1481,0);hi=R(0x351f);lo=R(0x3520);W(0x1482,hi);W(0x1483,lo);
        s->ie|=0x81;W(0x006b,0);s->foreground=0x9530;return;
    }
    if(s->foreground==0x9530){if(!(R(0x006b)&0x80u))return;}
    else if(s->foreground==0x7ff5){if(!(R(0x50e5)&1u))return;}
    else return;
    switch(s->status){
    case 4:pack_length(s);target=0x9b39;break;
    case 5:case 10:pack_length(s);target=0xd228;break;
    case 6:case 7:case 8:case 9:pack_count(s);target=0xd228;break;
    case 14:case 15:pack_count(s);target=0x673b;break;
    default:if(s->logical<15)W(0x3488u+s->logical,0x37);s->status=3;s->error=1;s->foreground=0xa58d;return;
    }
    if(s->foreground==0x7ff5)tag(s);
    if(target==0xd228)s->flag22|=0x10;
    s->foreground=target;
}
