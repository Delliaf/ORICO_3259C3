/* W2 received-record registration and response retirement, bounded logical
 * adapter contracts. Not a wire transport or a target ABI replacement. */
#include "jm_w1_raid_ingress.h"
#define X(a) jm_xread((uint16_t)(a))
#define W(a,v) jm_xwrite((uint16_t)(a),(uint8_t)(v))
#define S(a) jm_sread((uint8_t)(a))
#define T(a,v) jm_swrite((uint8_t)(a),(uint8_t)(v))
extern uint8_t jm_w2_queue_publish(uint8_t slot);
static uint8_t bit(uint8_t b){return (S(0x20+(b>>3))>>(b&7))&1;}
static void set(uint8_t b,uint8_t v){
    uint8_t a=0x20+(b>>3),m=1u<<(b&7);
    T(a,(S(a)&~m)|(v?m:0));
}
static uint8_t reject(uint8_t kind,uint8_t detail){
    W(0x4233,kind);W(0x3fe2,detail);return kind;
}
/* 6595 from C041, verified bit00=1, 5029 low bits zero, 502A ready,
 * 7804 logical write/read, 7037.bit6 clear, 47!=0E. Alternative
 * records/abort paths are outside this module; return FF at boundary. */
uint8_t jm_w2_register_record(void){
    uint8_t i,n,lane,slot,kind;
    W(0x4233,0);W(0x4b0b,0);
    if(X(0x7026)&1)return 0;
    if(!bit(0)||!(X(0x502a)&0x80)||(X(0x5029)&3))return 255;
    W(0x4c44,0);W(0x7804,0x80);
    if(X(0x7804)&0x40)return 255;
    W(0x3518,X(0x5028));T(0xe8,2);T(0xa8,S(0xa8)&0x7e);
    W(0x7800,X(0x7800)|0x50);W(0x791f,X(0x5340));
    for(i=0;i<31;++i)W(0x7900+i,X(0x5341+i));
    W(0x7800,X(0x7800)&0xaf);W(0x502b,0x80);
    T(0xe8,3);T(0xa8,S(0xa8)|0x80);
    n=X(0x3518);W(0x4b0b,n);
    if(n<4)return 0;
    if((X(0x7901)==0&&X(0x7902)==0)||(X(0x7901)==255&&(X(0x7902)&0xf0)==0xf0))return 0;
    if(X(0x791f)!=1)return 255;
    if(X(0x7037)&0x40)return 255;
    if(n!=32)return reject(3,2);
    if(X(0x7905)&0xfc)return reject(2,0x35);
    lane=X(0x7908);
    if(X(0x7907)||lane>X(0x3487)||X(0x7909)||X(0x790a)||X(0x790b)||X(0x790c)||X(0x790d)||X(0x790e)){
        W(0x780d,X(0x780d)&31);lane=X(0x3487)+1;
        W(0x780d,X(0x780d)|((lane<<5)&0xe0));
    }
    W(0x3518,lane);
    kind=X(0x7903)&7;
    if(kind>=3)return reject(2,0x36);
    n=X(0x78e0);
    if(n>32||(n==31&&!(X(0x50e5)&1)))return reject(1,0x28);
    W(0x78e0,0x40);W(0x41e3+lane,X(0x41e3+lane)+1);
    W(0x4b0c,X(0x4b0c)&0x7f);W(0x5082,X(0x5082)&0xf9);W(0x780c,1);
    slot=X(0x7806);
    W(0x41f3+2u*slot,X(0x7036));W(0x41f4+2u*slot,X(0x7037));
    if(kind==1){W(0x780c,X(0x780c)|32);if(jm_w2_queue_publish(slot))return 255;}
    if(bit(0x20)||bit(0x21)||bit(0x23)||bit(0x24))return 0;
    W(0x351a,lane);W(0x351b,S(0x4a+lane));
    if(S(0x47)==14)return 255;
    W(0x780c,X(0x780c));set(0x23,1);W(0x3fcf,X(0x7806));
    return 0;
}
/* B974: 0 retired, 1 not ready, 2 original polling continuation.
 * Return 2 is a prefix boundary, not a successful retirement return. */
uint8_t jm_w2_response_retire_prefix(void){
    if(bit(0)?!(X(0x50e5)&1):!(X(0x006b)&0x80))return 1;
    T(0x5c,0x55);T(0x5d,0x1c);
    set(0x24,0);set(0x23,0);W(0x3fcf,255);
    set(0x26,0);W(0x4b0d,0);W(0x4b0e,255);
    set(0x20,X(0x78e0)!=0);
    if(!bit(2)){
        if(bit(0)){
            if(X(0x50e2)){W(0x502f,X(0x502f)|0x80);return 2;}
        }else{W(0x008b,0);W(0x008b,0);}
    }
    return 0;
}
