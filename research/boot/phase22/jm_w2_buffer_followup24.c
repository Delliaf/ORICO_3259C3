/* Offline logical model of the normal buffered response follow-up.
 * Requires a finite explicit simulated busy/ready observation sequence.
 * No claim of external delivery or physical DMA completion. */
#include <stdint.h>
extern uint8_t jm_xread(uint16_t);
extern void jm_xwrite(uint16_t,uint8_t);
#define R jm_xread
#define W jm_xwrite
typedef struct {uint16_t foreground;uint8_t status,error,logical,flag20,flag22,flag24,ie,e8;} jm_data_prepare;
void jm_buffer_followup(jm_data_prepare*s){
    uint8_t hi,lo;
    if((R(0x7026)&1u)||(R(0x6387)&1u)||(R(0x714c)&1u))return;
    W(0x7020,0);W(0x7021,0x3a);
    hi=R(0x341c);lo=R(0x341d);W(0x7024,lo);W(0x7025,hi);
    if(s->flag20&1u){
        W(0x5040,lo);W(0x5041,hi);W(0x5042,0);W(0x5043,0);
        W(0x7022,0);W(0x7023,0x58);W(0x5051,0x15);
    }else{
        hi=R(0x341c);lo=R(0x341d);W(0x0100,lo);W(0x0101,hi);W(0x0102,0);W(0x0103,0);
        W(0x7022,0);W(0x7023,0x11);W(0x007a,0x80);
    }
    W(0x7026,1);while(R(0x7026)&1u){}s->foreground=0xa58d;
}
