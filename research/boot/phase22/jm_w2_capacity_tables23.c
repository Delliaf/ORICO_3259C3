/* W2 capacity table propagation. Logical XDATA adapter only.
 * Arithmetic comparison result is an observed byte, not computed here.
 * Mode 0E and contexts 0..2 are bounded; outside that domain no call. */
#include "jm_w1_raid_ingress.h"
#define X(a) jm_xread((uint16_t)(a))
#define W(a,v) jm_xwrite((uint16_t)(a),(uint8_t)(v))
#define S(a) jm_sread((uint8_t)(a))
#define T(a,v) jm_swrite((uint8_t)(a),(uint8_t)(v))
static void copy(uint16_t src,uint16_t dst,uint8_t n){
    uint8_t i;for(i=0;i<n;++i)W(dst+i,X(src+i));
}
static uint16_t cap(uint8_t ctx){return 0x4cfeu+120u*ctx;}
static uint16_t expaddr(uint8_t ctx){return 0x4c9au+120u*ctx;}
void jm_capacity_export(uint8_t ctx){ /* 666A */
    uint16_t a;
    if(ctx>=3)return;
    a=0x7a00u+8u*ctx;
    copy(cap(ctx),a,6);
    W(a+7,X(a+7)&31);
    W(a+7,X(a+7)|(uint8_t)(X(expaddr(ctx))<<5));
    copy(cap(ctx),0x4c79u+7u*ctx,6);
    W(0x4c7fu+7u*ctx,X(expaddr(ctx)));
}
void jm_capacity_snapshot(void){ /* AF77 */
    copy(cap(0),0x4c5f,6);copy(cap(1),0x4c66,6);
    W(0x4c65,X(expaddr(0)));W(0x4c6c,X(expaddr(1)));
    copy(0x4c5f,0x4c79,7);copy(0x4c66,0x4c80,7);
}
void jm_capacity_compare_select(uint8_t ctx){ /* 98B4 */
    W(0x3520,ctx);
    copy(cap(ctx),0x70b0,6);
    copy(S(0x47)==14?0x3e08u+6u*ctx:0x3f98,0x70b8,6);
    W(0x70b6,2);
    if(X(0x70c0)==1)copy(0x70b8,cap(ctx),6);
}
/* 7868, bounded count <=3 and initial35<=2 in non-0E mode. */
void jm_capacity_sources(void){
    uint8_t i;
    if(S(0x47)==14){
        T(0x35,0);
        for(i=0;i<X(0x3450);++i){
            if(X(0x4c13u+i)&&i<2)jm_capacity_compare_select(i);
            else{copy(0x3e08u+6u*i,cap(i),6);W(expaddr(i),X(0x3f10u+i));}
            T(0x35,i+1);
        }
    }else if(X(0x4c13))jm_capacity_compare_select(0);
    else{copy(0x3f98,cap(0),6);W(expaddr(S(0x35)),X(0x3f10));}
}
/* 4C67..4C84, actual source initialization plus export loop. */
void jm_capacity_init(void){
    uint8_t i;
    jm_capacity_sources();jm_capacity_snapshot();T(0x35,0);
    for(i=0;i<X(0x3450);++i){jm_capacity_export(i);T(0x35,i+1);}
}
/* 3FED..403B: apply selected seven-byte record and export it.
 * Stop before CC6F and further response construction. */
void jm_capacity_apply(uint8_t ctx){
    W(expaddr(ctx),X(0x4c7fu+7u*ctx));
    copy(0x4c79u+7u*ctx,cap(ctx),6);
    jm_capacity_export(ctx);
}
