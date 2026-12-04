/* Offline logical-register oracle; not a target patch or an MMIO map. */
#include <stdint.h>
uint8_t x[65536], d[256];
uint16_t wa[512]; uint8_t wv[512]; unsigned wn;
static void w(uint16_t a,uint8_t v){x[a]=v;wa[wn]=a;wv[wn++]=v;}
static unsigned bit(unsigned b){return (d[0x20+b/8]>>(b%8))&1;}
static void set(unsigned b){d[0x20+b/8]|=(uint8_t)(1u<<(b%8));}
static void error(uint8_t n){if(d[0x40]<15)w(0x3488+d[0x40],n);if(n){d[0x41]=3;d[0x42]=1;}}
static void pulse(void){w(0x6920,1);w(0x6920,0);}
static void recover(void){
    unsigned ctx=d[0x40],active=x[0x6387]&1;
    w(0x351e,ctx);w(0x351f,0);
    if(active){w(0x6387,0x80);w(0x351f,1);}
    w(0x5050,0xe0);w(0x5054,0xe0);w(0x5051,0x80);
    w(0x8a,1);w(0x8a,0);w(0x7a,1);w(0x7a,0);
    if(active){pulse();w(0x6387,0);w(0x7019,x[0x7019]&0x7f);w(0x5056,x[0x5056]|2);
        if(ctx==16||d[0x47]!=14){w(0x3513,0);w(0x3514,16);}
        else if(ctx<15){w(0x3513,d[0x4a+ctx]);w(0x3514,0);}
        else w(0x3514,255);
        set(0x7e);d[0x34]=0;set(0x10);d[0x6c]=0xdb;d[0x6d]=0x3a;
    }
}
static void cleanup(unsigned bad){if(bad)recover();w(0x632c,12);w(0x632f,0);w(0x632c,0);w(0x632f,0);}
static unsigned translate(unsigned s,unsigned e){
    if(s&128)return 0x2c;
    if(s&32)return 0x26;
    if(!(s&1))return 0;
    if(e&128)return 0x2b;
    if(e&64)return bit(2)?0x15:0x23;
    if(e&32)return 0x20;
    if(e&16)return 3;
    if(e&8)return 0x27;
    if(e&4)return 0x28;
    if(e&2)return 1;
    return 0x2e;
}
void complete(void){
    if(!bit(0x7b)){recover();cleanup(1);error(0x2b);}
    else if(!(x[0x7098]&1))return;
    else if((x[0x7096]&0xe1)==0x40)cleanup(0);
    else {pulse();cleanup(1);unsigned n=translate(x[0x7096],x[0x7097]);if(n)error(n);}
    d[0x5c]=0xa5;d[0x5d]=0x8d;
}
