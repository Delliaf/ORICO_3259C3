/* W2 original IDENTIFY command staging and observed completion boundaries.
 * Logical XDATA only; callbacks returned to caller; no hardware completion.
 * C452, A11D (EC only), B70E, BA82, 20A1 (mode0E branch only). */
#include <stdint.h>
extern uint8_t jm_xread(uint16_t);
extern void jm_xwrite(uint16_t,uint8_t);
#define X(a) jm_xread((uint16_t)(a))
#define W(a,v) jm_xwrite((uint16_t)(a),(uint8_t)(v))
static void zero(uint16_t a,uint16_t n){while(n--)W(a++,0);}
static void copy(uint16_t src,uint16_t dst,uint8_t n){while(n--){W(dst,X(src));src++;dst++;}}
uint16_t jm_identify_prepare(void){
    uint8_t a,b;
    zero(0x3600,1024);W(0x637c,0);W(0x637d,0x36);W(0x637e,0);W(0x637f,0);
    zero(0x342c,18);W(0x342c,1);W(0x342e,0xec);zero(0x3424,6);
    a=X(0x3426);b=X(0x3427);W(0x3428,a);W(0x3429,b);
    a=X(0x3424);b=X(0x3425);W(0x3426,a);W(0x3427,b);
    W(0x3424,0x5c);W(0x3425,0xcb);return 0xa11d;
}
uint16_t jm_identify_submit(void){
    if(X(0x342e)!=0xec)return 0; /* bounded domain; not original rejection */
    W(0x3464,X(0x342c));W(0x638f,0);W(0x638e,0);W(0x638d,2);W(0x638c,0);
    W(0x7018,0x21);copy(0x342c,0x6300,12);W(0x6310,8);W(0x6311,0);
    W(0x6312,X(0x3513));W(0x6313,0x27);W(0x7e2d,5);return 0xb70e;
}
uint16_t jm_identify_poll(uint16_t current){
    if(X(0x7098)&0x20){
        if(!(X(0x632c)&2)){
            copy(0x6300,0x342c,16);W(0x343c,X(0x6312));zero(0x6300,19);
            W(0x7018,0x21);return 0xba82;
        }
        if(X(0x7e2d))return current;
        W(0x3417,X(0x3417)|1);
    }else{
        if(X(0x7e2d))return current;
        W(0x3414,X(0x3414)|2);
    }
    return 0xcbad;
}
uint16_t jm_identify_account(void){
    W(0x3464,X(0x3464)-1);
    if(X(0x3464)==0 && (X(0x343b)&0xe1)!=0x40){W(0x3414,X(0x3414)|4);return 0xcbad;}
    W(0x6387,1);W(0x7e19,0x64);return 0xb907;
}
void jm_identify_b1_mode0e(uint8_t idx){
    if(X(0x3fa9u+idx)){W(0x3a05,1);return;}
    {uint8_t a=X(0x4c00u+2u*idx),b=X(0x4c01u+2u*idx);W(0x3a04,a);W(0x3a05,b);}
}
