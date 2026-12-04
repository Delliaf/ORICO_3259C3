/* W2 logical queued command transport, bounded to validated records.
 * Bus reads/writes must be provided by a separately verified adapter.
 * Return codes are research boundaries, not SCSI wire status. */
#include "jm_w1_raid_ingress.h"
#define X(a) jm_xread((uint16_t)(a))
#define W(a,v) jm_xwrite((uint16_t)(a),(uint8_t)(v))
#define S(a) jm_sread((uint8_t)(a))
#define T(a,v) jm_swrite((uint8_t)(a),(uint8_t)(v))
static void tok(uint8_t a,uint16_t v){T(a,v>>8);T(a+1,v);}
static void zero(uint16_t a,uint8_t n){uint8_t i;for(i=0;i<n;++i)W(a+i,0);}
static uint8_t bit(uint8_t b){return (S(0x20+(b>>3))>>(b&7))&1;}
static void setbit(uint8_t b,uint8_t v){
    uint8_t a=0x20+(b>>3),m=1u<<(b&7);T(a,(S(a)&~m)|(v?m:0));
}
/* B7BA; nonzero result stops before fatal D6A7, not a successful return. */
uint8_t jm_w2_queue_publish(uint8_t slot){
    uint8_t p;W(0x3542,slot);
    if(X(0x78e2)>=32)return 1;
    p=X(0x3fae);W(0x3faf+p,X(0x3542));W(0x78e2,0x40);
    W(0x3fae,p+1);W(0x3fae,X(0x3fae)&31);return 0;
}
/* 551C valid queued path: 0=prepared,1=busy callback,2=no bit23,
 * 3=invalid record -> original fatal boundary (do not resume). */
uint8_t jm_w2_queue_stage(void){
    uint8_t slot,p,i,lane;
    if(X(0x78e5)){tok(0x5c,0xc7b7);return 1;}
    W(0x4235,255);
    if(!bit(0x23))return 2;
    slot=X(0x78e2)?X(0x3faf+X(0x3fad)):255;
    W(0x4b0a,slot);
    if(slot!=255)W(0x3fcf,X(0x4b0a));
    if(!X(0x78e0)||X(0x3fcf)>=32)return 3;
    slot=X(0x3fcf);
    for(i=0;i<32;++i)W(0x35d0+i,X(0x3000+32u*slot+i));
    T(0x48,X(0x41f3+2u*slot));T(0x49,X(0x41f4+2u*slot));
    W(0x7806,slot);
    if(!(X(0x780c)&1))return 3;
    if(X(0x4b0a)!=255&&!(X(0x780c)&32))return 3;
    W(0x780c,X(0x780c)|12);
    if((X(0x780c)&32)&&X(0x78e2)){
        W(0x78e2,128);p=X(0x3fad);W(0x3faf+p,255);W(0x3fad,p+1);W(0x3fad,X(0x3fad)&31);
    }
    lane=X(0x780d)>>5;T(0x40,lane);T(0x43,S(0x4a+lane));
    if(X(0x780c)&16)W(0x41f2,X(0x41f2)|(1u<<lane));
    W(0x7019,X(0x7019)&127);W(0x5056,X(0x5056)|2);
    setbit(0x24,1);zero(0x341c,2);zero(0x341e,4);T(0x41,3);T(0x42,0);
    setbit(0x19,0);setbit(2,0);zero(0x3498,4);setbit(0x14,0);setbit(0x18,0);
    W(0x5082,X(0x5082)&0xf9);if(!bit(0x0f))setbit(0x14,1);
    setbit(0x11,1);setbit(0x0c,0);tok(0x54,0x7b0d);tok(0x5c,0x7710);return 0;
}
/* Tested 7B0D/8AAE branch: bit0F set and no top bits in metadata.
 * TUR, INQUIRY, MODE SENSE(6), REPORT LUNS, and 9E routing is not
 * a universal shortcut: only TUR with bit10 clear is implemented here. */
uint8_t jm_w2_tur_step(void){
    uint16_t t=((uint16_t)S(0x54)<<8)|S(0x55);
    if(t==0x7b0d){
        if(!bit(0x0f)||(S(0x48)&0xc0))return 1;
        setbit(0x18,0);T(0x46,0);W(0x3456,0);W(0x3508,0);
        zero(0x341c,2);zero(0x341e,4);tok(0x54,0x8aae);
    }else if(t==0x8aae){
        if(X(0x35df)||bit(0x10))return 1;
        tok(0x54,0x48ea);
    }else if(t==0x48ea){
        if(X(0x35df))return 1;
        if(X(0x35e4)){W(0x3488+S(0x40),4);T(0x41,3);T(0x42,1);}
        else if(S(0x34)!=3){W(0x3488+S(0x40),S(0x34)<3?11:38);T(0x41,3);T(0x42,1);}
        tok(0x54,0x5db6);
    }else if(t==0x5db6){
        if(S(0x46)||bit(0x16))return 1;
        tok(0x54,0xdf45);
    }else if(t==0xdf45){
        if(!S(0x42))W(0x3488+S(0x40),0);
        T(0x46,0);W(0x3456,0);W(0x3508,0);
        setbit(0x14,0);setbit(0x11,0);setbit(0x16,0);tok(0x54,0xdf5e);
        setbit(2,0);tok(0x5c,0xa58d);
    }else return 1;
    return 0;
}

/* 531A, restricted R7=0 scan; status 780C/780D must be selector-dependent.
 * Return 1 stops before fatal count mismatch or producer overflow.
 * No general 351E recovery mode implemented. */
uint8_t jm_w2_queue_rescan(void){
    uint8_t i,n=0,slot;
    W(0x351e,0);W(0x3540,0);W(0x3541,255);zero(0x351f,32);
    W(0x78e2,0);W(0x3fae,0);W(0x3fad,0);zero(0x3faf,32);
    W(0x353f,0);
    for(i=0;i<32;++i){
        W(0x7806,i);
        if(X(0x780c)&1){W(0x3540,++n);W(0x351f+(X(0x780d)&31),i);}
        W(0x353f,i+1);
    }
    if(X(0x78e0)!=n)return 1;
    W(0x353f,0);
    for(i=0;i<n;++i){
        slot=X(0x351f+i);W(0x7806,slot);
        if((X(0x780c)&0x25)==0x21&&jm_w2_queue_publish(slot))return 1;
        if(X(0x3541)==255&&(X(0x780c)&5)==1)W(0x3541,slot);
        W(0x353f,i+1);
    }
    return 0;
}
/* 7B0D -> BE9F -> CFC0 -> D16B; bounded READ/WRITE6/10/16.
 * 48=40/80,49=0, no metadata errors, bit0F=1, bit10=0, bit1A=0,
 * context ready flag 3F9E+43=0. Real arithmetic peripheral observations
 * required; 70B7.bit0 polls have no software timeout.
 * Stops before subsequent 7779 validation/transfer scheduler. */
uint8_t jm_w2_rw_prepare(void){
    uint8_t op=X(0x35df),i,m=S(0x48);
    if(!bit(0x0f)||bit(0x10)||bit(0x1a)||(m!=0x40&&m!=0x80)||S(0x49)||X(0x3f9e + S(0x43)))return 1;
    if(op!=8&&op!=10&&op!=0x28&&op!=0x2a&&op!=0x88&&op!=0x8a)return 1;
    if(op!=8&&op!=10&&(X(0x35e0)&1))return 1;
    setbit(0x18,0);
    if(m==0x40&&op!=8&&op!=10){setbit(2,0);if(X(0x35e0)&8)setbit(0x19,1);}
    else if(m==0x80&&op!=8&&op!=10)setbit(2,1);
    setbit(0x18,1);
    if(op==8||op==10){
        W(0x35ee,X(0x35e4));W(0x35ed,0);W(0x35e9,0);W(0x35ea,0);
        W(0x35eb,!X(0x35e3));W(0x35ec,X(0x35e3));W(0x35e8,X(0x35e2));
        W(0x35e7,X(0x35e1));W(0x35e6,X(0x35e0)&31);zero(0x35e0,6);
    }else if(op==0x28||op==0x2a){
        W(0x35ee,X(0x35e8));W(0x35ed,X(0x35e5));W(0x35e9,0);W(0x35ea,0);
        W(0x35eb,X(0x35e6));W(0x35ec,X(0x35e7));
        for(i=0;i<4;++i){W(0x35e5+i,X(0x35e1+i));}zero(0x35e1,4);
    }
    zero(0x343e,18);W(0x70b6,0xc0);
    for(i=0;i<4;++i)W(0x70b3-i,X(0x35e9+i));
    W(0x70b8,X(0x4c9a+120u*S(0x40)));W(0x70b6,4);while(!(X(0x70b7)&1)){}
    W(0x343f,X(0x70c1));W(0x343e,X(0x70c0));W(0x70b6,0xc0);
    for(i=0;i<6;++i)W(0x70b5-i,X(0x35e3+i));
    W(0x70b8,X(0x4c9a+120u*S(0x40)));W(0x70b6,4);while(!(X(0x70b7)&1)){}
    W(0x3448,X(0x70c5));W(0x3447,X(0x70c4));W(0x3446,X(0x70c3));W(0x3444,X(0x70c2));W(0x3443,X(0x70c1));W(0x3442,X(0x70c0));W(0x3445,0x40);
    W(0x3440,bit(2)?0x25:0x35);T(0x41,bit(2)?14:15);
    if(!S(0x42))W(0x3488+S(0x40),0);
    T(0x46,0);W(0x3456,0);W(0x3508,0);setbit(0x14,0);setbit(0x11,0);setbit(0x16,0);tok(0x54,0xdf5e);
    return 0;
}

/* 7779: post-normalization validation. Count is an observed four-byte
 * peripheral result, not a computed length. */
uint8_t jm_w2_rw_validate(void){
    uint8_t i,n=0;
    for(i=0;i<2;++i)W(0x705c+i,X(0x343e + i));
    for(i=0;i<4;++i)W(0x4c07+i,X(0x7060+i));
    for(i=0;i<4;++i)n|=X(0x4c07+i);
    if(!n){
        if(S(0x40)<15)W(0x3488+S(0x40),4);
        T(0x41,3);T(0x42,1);setbit(2,0);tok(0x5c,0xa58d);
    }else tok(0x5c,bit(0)?0x7ff5:0xcc0f);
    return 0;
}
/* 673B, bounded with bit0B initially clear. Logical E8/IE save/restore,
 * not a physical interrupt exclusion guarantee. */
uint8_t jm_w2_rw_descriptor(void){
    uint8_t i,dir=bit(2),mode=bit(0),ie=S(0xa8),e8=S(0xe8);
    if(bit(0x0b))return 1;
    if(dir){
        for(i=0;i<4;++i)W(0x638c+i,X(0x4c07+i));
        for(i=0;i<4;++i)W(0x6318+i,X(0x4c07+i));
        W(0x637c,0);W(0x637d,mode?0x58:0x11);W(0x637e,0);W(0x637f,0);
        W(mode?0x5051:0x007a,mode?0x75:0x80);W(0x6387,mode?3:1);
    }else{
        uint16_t p=mode?0x5044:0x0104;
        for(i=0;i<4;++i)W(0x6318+i,X(0x4c07+i));
        W(p,0);W(p+1,0x64);W(p+2,0);W(p+3,0);
    }
    setbit(0x0b,1);setbit(0x0a,ie&1);setbit(9,ie>>7);T(0x6f,e8);
    T(0xe8,2);T(0xa8,ie&0x7e);
    W(0x7094,0);W(0x7018,0x21);
    for(i=0;i<12;++i)W(0x6300+i,X(0x343e + i));
    W(0x6310,8);W(0x6311,0);W(0x6312,S(0x43));W(0x6313,0x27);
    T(0xa8,ie);T(0xe8,e8);setbit(0x0b,0);
    if(!dir){if(mode)W(0x5050,0x52);else{W(0x008a,0xa0);W(0x0084,255);}}
    tok(0x5c,0xabd3);return 0;
}
/* ABD3, observed completion gate. Error recovery intentionally stops
 * before B085/DCC3 nonzero path; never converts error to success. */
uint8_t jm_w2_rw_finish(void){
    if(!bit(0x7b))return 2;
    if(!(X(0x7098)&1))return 1;
    if((X(0x7096)&0xe1)!=0x40)return 2;
    W(0x632c,12);W(0x632f,0);W(0x632c,0);W(0x632f,0);
    tok(0x5c,0xa58d);return 0;
}
