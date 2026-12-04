/* Original W2 foreground selection after response callback, and read-only gates.
 * Caller owns callback execution; this module does not perform USB transfers.
 */
#include <stdint.h>
extern uint8_t jm_xread(uint16_t);
extern void jm_xwrite(uint16_t,uint8_t);
#define R jm_xread
#define W jm_xwrite
typedef struct {uint16_t foreground;uint8_t status,error,logical,flag20,flag22;} jm_foreground;
static void reject(jm_foreground*s,uint8_t code){
    if(s->logical<15)W(0x3488u+s->logical,code);
    s->status=3;s->error=1;s->flag20&=0xfbu;s->foreground=0xa58d;
}
void jm_foreground_select(jm_foreground*s){
    uint8_t i,a,nonzero=0;
    if((s->flag22&2u)&&R(0x3456)==0)return;
    switch(s->status){
    case 3:s->flag20&=0xfbu;s->foreground=0xa58d;return;
    case 4:
        s->flag20|=4u;
        if(!R(0x341c)&&!R(0x341d)){s->foreground=0xa58d;return;}
        break;
    case 5:case 6:case 8:s->flag20|=4u;break;
    case 7:case 9:break;
    case 10:s->flag20&=0xfbu;break;
    case 14:case 15:
        for(i=0;i<2;i++){a=R(0x343eu+i);W(0x705cu+i,a);}
        for(i=0;i<4;i++){a=R(0x7060u+i);W(0x4c07u+i,a);}
        for(i=0;i<4;i++){if(R(0x4c07u+i)){nonzero=1;break;}}
        if(!nonzero){reject(s,4);return;}
        break;
    default:reject(s,0x37);return;
    }
    s->foreground=(s->flag20&1u)?0x7ff5:0xcc0f;
}
uint8_t jm_foreground_ready(uint8_t direction){
    return direction?(R(0x50e5)&1u)!=0:(R(0x006b)&0x80u)!=0;
}
uint8_t jm_status_ready(uint8_t direction){
    return direction?R(0x50e6)==8:(R(0x007b)&1u)!=0;
}
uint8_t jm_engine_busy(void){
    return (R(0x7026)&1u)||(R(0x6387)&1u)||(R(0x714c)&1u);
}
