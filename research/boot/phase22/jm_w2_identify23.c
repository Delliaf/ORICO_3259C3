/* W2 staged ATA IDENTIFY geometry projection, original 1992..1BAF.
 * Input buffer XDATA3600..37FF already populated; no physical ATA command.
 * Bounded internal index XDATA3513=0..2, mode IRAM47 observed separately. */
#include "jm_w1_raid_ingress.h"
#define X(a) jm_xread((uint16_t)(a))
#define W(a,v) jm_xwrite((uint16_t)(a),(uint8_t)(v))
#define S(a) jm_sread((uint8_t)(a))
static void copy(uint16_t src,uint16_t dst,uint8_t n){
    uint8_t i;for(i=0;i<n;++i)W(dst+i,X(src+i));
}
void jm_identify_geometry(void){
    uint8_t ctx=X(0x3513),mode=S(0x47),v,i;
    uint16_t dst=(mode==14||(mode==1&&ctx))?0x3e08u+6u*ctx:0x3f98u;
    W(0x3ef8u+ctx,0);
    if((X(0x36af)&0xc0)==0x40&&(X(0x36ad)&4))W(0x3ef8u+ctx,1);
    W(0x345d,0);W(0x345e,255);
    v=X(0x36b0)&127;
    if(v){
        for(i=6;i>0&&!(v&(1u<<i));--i){}
        W(0x345e,i);
        if(X(0x36b1)&127)W(0x345d,1);
    }
    if(X(0x3ef8u+ctx))copy(0x36c8,dst,6);
    else{copy(0x3678,dst,4);W(dst+4,0);W(dst+5,0);}
    W(0x3f00u+ctx,0);W(0x3f08u+ctx,0);W(0x3f10u+ctx,0);
    v=X(0x36d5);
    if((v&0xc0)==0x40){
        if(v&16){
            W(0x3f00u+ctx,1);v=X(0x36eb);
            if(v==2||v==4||v==8)W(0x3f10u+ctx,v==2?1:v==4?2:3);
        }else if(v&32)W(0x3f08u+ctx,1);
    }
    W(0x3fa9u+ctx,mode==14?(X(0x3752)&1):0);
}
/* 1BB4 first three selector cases: publish parsed capacity and flags.
 * Does not replace 3..7; caller must restrict index. */
void jm_identify_publish(void){
    uint8_t ctx=X(0x3513),mode=S(0x47),v;
    uint16_t dst=0x7a00u+8u*ctx;
    if(ctx==0||(ctx==1&&(mode==14||mode==1))||(ctx==2&&mode==14)){
        copy(mode==14||ctx?0x3e08u+6u*ctx:0x3f98,dst,6);
        copy(dst,0x4cfeu+120u*ctx,6);
    }
    W(dst+7,(X(dst+7)&254)|(X(0x3ef8u+ctx)!=0));
    if(X(0x3f00u+ctx)){
        v=X(0x3f10u+ctx);
        if(v>=1&&v<=3)W(dst+7,X(dst+7)|(0x22u*v));
    }
}
