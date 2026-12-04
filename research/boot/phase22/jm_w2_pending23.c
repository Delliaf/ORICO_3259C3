/* W2 deferred pending-record selection, bounded original 5215 path.
 * No assumed physical effects of selector registers. Mode with A8C3
 * carry clear (47 != 0E), bit20 set, slot selector in 0..31 only.
 * Caller must not interpret a nonzero boundary code as successful I/O. */
#include "jm_w1_raid_ingress.h"
#define X(a) jm_xread((uint16_t)(a))
#define W(a,v) jm_xwrite((uint16_t)(a),(uint8_t)(v))
#define S(a) jm_sread((uint8_t)(a))
#define T(a,v) jm_swrite((uint8_t)(a),(uint8_t)(v))
static uint8_t bit(uint8_t b){return (S(0x20+(b>>3))>>(b&7))&1;}
static void set(uint8_t b,uint8_t v){
    uint8_t a=0x20+(b>>3),m=1u<<(b&7);
    T(a,(S(a)&~m)|(v?m:0));
}
uint8_t jm_w2_pending_select(void){
    uint8_t lane;
    if(bit(0x23)||bit(0x24)||(X(0x7026)&1))return 1;
    W(0x3518,0);W(0x3519,0);
    if(bit(0x20)){
        if(bit(0x21)){W(0x7806,X(0x4234));W(0x7819,X(0x780d)&31);}
        else W(0x7819,0);
        if(X(0x7819)>=32)return 2;
        W(0x7818,4);
        while(X(0x7818)&1){}
        lane=X(0x780d)>>5;
        W(0x351a,lane);W(0x351b,S(0x4a+lane));
        if(S(0x47)==14)return 2;
        W(0x780c,X(0x780c)&0xf7);W(0x780c,X(0x780c));
        W(0x3519,0);set(0x21,0);set(0x23,1);W(0x3fcf,X(0x7806));
        W(0x3518,X(0x3518)+1);
        set(0x20,0);
        if(X(0x78e1)==X(0x78e0))W(0x3519,0);
    }
    if(bit(0x21))set(0x20,1);
    T(0x58,0xc0);T(0x59,0x41);
    return 0;
}
