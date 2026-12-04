/* Original W2 command ingress from 55D1, not physical USB ingress. */
#include <stdint.h>
extern uint8_t jm_xread(uint16_t);
extern void jm_xwrite(uint16_t,uint8_t);
#define R jm_xread
#define W jm_xwrite
typedef struct {uint16_t foreground,response;uint8_t logical,mapped,status,error,flag20,flag21,flag22,flag23,flag24,table[8];} jm_ingress;
void jm_ingress_select(jm_ingress*s){
    uint8_t a,i;
    s->logical=R(0x780d)>>5;s->mapped=s->table[s->logical];
    if(R(0x780c)&0x10){a=R(0x41f2);W(0x41f2,a|((uint8_t)(1u<<s->logical)));}
    a=R(0x7019);W(0x7019,a&0x7f);
    a=R(0x5056);W(0x5056,a|2);
    s->flag24|=0x10;
    for(i=0;i<6;i++)W(0x341c+i,0);
    s->status=3;s->error=0;s->flag23&=0xfd;s->flag20&=0xfb;
    for(i=0;i<4;i++)W(0x3498+i,0);
    s->flag22&=0xef;s->flag23&=0xfe;
    a=R(0x5082);W(0x5082,a&0xf9);
    if(!(s->flag21&0x80))s->flag22|=0x10;
    s->flag22|=2;s->flag21&=0xef;
    s->response=0x7b0d;s->foreground=0x7710;
}
