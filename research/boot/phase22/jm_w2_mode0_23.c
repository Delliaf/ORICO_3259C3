/* Bounded received-record prefix 6595..65E4 (mode bit00 clear).
 * No claim of wire transport or slot-population effects. Adapter contract
 * identical to jm_w1_raid_ingress.h; return 0=prefix completed, 1=busy,
 * 2=no ready input, 3=fatal boundary (not original return code). */
#include <stdint.h>
extern uint8_t jm_xread(uint16_t);
extern void jm_xwrite(uint16_t,uint8_t);
extern uint8_t jm_sread(uint8_t);
extern void jm_swrite(uint8_t,uint8_t);
#define X(a) jm_xread((uint16_t)(a))
#define W(a,v) jm_xwrite((uint16_t)(a),(uint8_t)(v))
#define S(a) jm_sread((uint8_t)(a))
#define T(a,v) jm_swrite((uint8_t)(a),(uint8_t)(v))
uint8_t jm_w2_mode0_receive(void){
    uint8_t i;
    if(S(0x20)&1)return 3; /* outside contract */
    W(0x4233,0);W(0x4b0b,0);
    if(X(0x7026)&1)return 1;
    if(!(X(0x005b)&0x80))return 2;
    W(0x7804,0x80);
    if(X(0x7804)&0x40)return 3;
    W(0x3518,X(0x0058));T(0xe8,2);T(0xa8,S(0xa8)&0x7e);
    W(0x7800,X(0x7800)|0x50);W(0x791f,X(0x1f00));
    for(i=0;i<31;++i)W(0x7900+i,X(0x1f01+i));
    W(0x7800,X(0x7800)&0xaf);W(0x005b,0);
    T(0xa8,S(0xa8)|0x81);W(0x4b0b,X(0x3518));
    return 0;
}
