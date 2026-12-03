/* Logical W2 READ CAPACITY(10/16) response construction. No physical
 * capacity or arithmetic-peripheral semantics assumed. 8051 adapter required.
 * Entry: original 48EA for op25/9E; DPS0, bank-local context43,
 * IRAM46=0, previously staged CDB. No actual data transmission here. */
#include <stdint.h>
extern uint8_t jm_xread(uint16_t a);
extern void jm_xwrite(uint16_t a,uint8_t v);
extern uint8_t jm_sread(uint8_t a);
extern void jm_swrite(uint8_t a,uint8_t v);
#define X(a) jm_xread((uint16_t)(a))
#define W(a,v) jm_xwrite((uint16_t)(a),(uint8_t)(v))
#define S(a) jm_sread((uint8_t)(a))
#define T(a,v) jm_swrite((uint8_t)(a),(uint8_t)(v))
static void zero(uint16_t a,uint8_t n){uint8_t i;for(i=0;i<n;++i)W(a+i,0);}
static uint8_t any(uint16_t a,uint8_t n){uint8_t i,v=0;for(i=0;i<n;++i)v|=X(a+i);return v;}
static void bad(void){if(S(0x40)<15)W(0x3488+S(0x40),4);T(0x41,3);T(0x42,1);}
static uint8_t block_middle(uint16_t a){uint8_t e=X(a);return e<7?(uint8_t)(2u<<e):0;}
static void arithmetic(uint16_t src){uint8_t i;W(0x70b6,0xc0);for(i=0;i<6;++i)W(0x70b0+i,X(src+i));W(0x70b8,1);W(0x70b6,1);}
uint8_t jm_w2_capacity_response(void){
    uint8_t op=X(0x35df),i,pmi;uint16_t offset=120u*S(0x43),src=0x4cfeu+offset;
    if((op!=0x25&&op!=0x9e)||S(0x46)!=0)return 1;
    if(op==0x9e&&(X(0x35e0)&31)!=16){bad();goto done;}
    if(X(op==0x25?0x35e8:0x35ee)){bad();goto done;}
    zero(0x3a00,op==0x25?8:32);
    pmi=X(op==0x25?0x35e7:0x35ed);
    if(pmi>1||(!pmi&&any(0x35e1,4)&&(op==0x25||any(0x35e5,4)))){bad();goto done;}
    if(op==0x25){
        if(S(0x47)==1&&S(0x43))for(i=0;i<6;++i)W(src+i,X(0x7a08+i));
        if(X(src+4)||X(src+5))for(i=0;i<4;++i)W(0x3a00+i,255);
        else{arithmetic(src);for(i=0;i<4;++i)W(0x3a03-i,X(0x70c0+i));}
        zero(0x3a04,2);W(0x3a06,block_middle(0x4c9au+offset));W(0x3a07,0);
        W(0x341c,0);W(0x341d,8);
    }else{
        arithmetic(src);for(i=0;i<6;++i)W(0x3a02+i,X(0x70c5-i));
        zero(0x3a08,2);W(0x3a0a,block_middle(0x4c9au+offset));W(0x3a0b,0);
        W(0x341c,0);W(0x341d,32);
        if(!X(0x35e9)&&!X(0x35ea)&&!X(0x35eb)&&X(0x35ec)<32){W(0x341c,X(0x35eb));W(0x341d,X(0x35ec));}
    }
    T(0x41,4);
done:
    T(0x54,0x5d);T(0x55,0xb6);return 0;
}
