/* Phase22 A6j: independent metadata restoration from D8xx/DBxx.
 * Offline ordinary-RAM projection, no physical DMA or register access. */
#include <stdint.h>
typedef struct {uint16_t a;uint8_t v;} wr;
typedef struct {wr w[128];unsigned n;uint16_t src,dst,stop;uint8_t ctx,slot,c9,ca,e5,mode;} trace;
static void emit(trace*t,uint8_t*x,uint16_t a,uint8_t v){t->w[t->n++]=(wr){a,v};x[a]=v;}
static void copy(trace*t,uint8_t*x,uint16_t d,uint16_t s){emit(t,x,d,x[s]);}
static void length(trace*t,uint8_t*x,uint16_t n){emit(t,x,0xfc84,n&255);emit(t,x,0xfc85,n>>8);}
/* 25F0 -> 28EE or RET 29AD. F739 supplies the logical allocation
 * index; no claim that hardware allocation behaves as fixed RAM. */
trace jm_metadata_restore(uint8_t*x,uint8_t ctx,uint8_t slot,uint8_t c9,uint8_t ca,uint8_t e5,uint8_t b6,uint8_t a6){
    trace t={0};t.ctx=ctx;t.slot=slot;t.c9=c9;t.ca=ca;t.e5=e5;
    copy(&t,x,0xfd82,0xf739);
    if(x[0xfd82]>=3){emit(&t,x,0xfd81,6);emit(&t,x,0xe788,x[0xe788]|a6);t.stop=0x29ad;return t;}
    unsigned k=x[0xf739];t.ctx=k;
    emit(&t,x,0xf738,1);t.c9=x[0xd810];t.ca=x[0xd811];emit(&t,x,0xf740,x[0xd812]|128);
    t.src=0xd840;t.e5=64;length(&t,x,60);
    emit(&t,x,0xf745,2);
    copy(&t,x,0xea44+2*k,0xd816);copy(&t,x,0xea43+2*k,0xd817);copy(&t,x,0xea8a+k,0xd818);
    if(x[0xd820]||x[0xd821]){emit(&t,x,0xf790,5);copy(&t,x,0xf794,0xd820);copy(&t,x,0xf795,0xd821);}
    const uint16_t a[]={0xeb21,0xeb20,0xeb00,0xeaff,0xeacd,0xeacc,0xea73,0xea72};
    for(unsigned j=0;j<8;++j)copy(&t,x,a[j]+2*k,0xd822+j);
    if(x[0xd82a]||x[0xd82b]){emit(&t,x,0xf790,4);copy(&t,x,0xf794,0xd82a);copy(&t,x,0xf795,0xd82b);}
    copy(&t,x,0xea4a+2*k,0xd82e);
    for(unsigned j=0;j<4;++j)copy(&t,x,0xeabb+4*k-j,0xd830+j);
    for(unsigned j=0;j<4;++j)copy(&t,x,0xea3a+4*k-j,0xd834+j);
    for(unsigned j=0;j<8;++j)copy(&t,x,0xeb05+8*k+j,0xd838+j);
    const uint16_t b[]={0xea53,0xea52,0xea67,0xea66,0xea65,0xea64,0xea2f,0xea2e,0xeb45,0xeb44,0xeb43,0xeb42,0xeb2d,0xeb2c,0xeb2b,0xeb2a};
    for(unsigned j=0;j<16;++j)copy(&t,x,b[j]+((j<2||(j>=6&&j<8))?2*k:4*k),0xdbf0+j);
    t.src=0xd880;t.dst=(uint16_t)(0xde00+512u*k);length(&t,x,512);
    for(unsigned j=0;j<x[0xf7df];++j){
        t.src=(uint16_t)(t.dst+64u*j)|1;length(&t,x,64);
        emit(&t,x,0xf781,1);
    }
    t.slot=x[0xf7df];emit(&t,x,0xe78c,x[0xe78c]|b6);
    if(x[0xd816]&8){
        emit(&t,x,0xea5b,k|128);t.src=0xd800;t.dst=0xd200;length(&t,x,1024);
        emit(&t,x,0xfd81,5);emit(&t,x,0xe788,x[0xe788]|a6);t.stop=0x29ad;
    }else t.stop=0x28ee;
    return t;
}
/* 28EE: scan 64-byte records. FC87 is an explicitly supplied fixed
 * observation, not an implemented comparison engine. */
trace jm_metadata_member_find(uint8_t*x,uint8_t port,uint8_t sub,uint8_t b6,uint8_t a6){
    trace t={0};t.src=0xd880;t.dst=0xd880;t.e5=0x10;
    emit(&t,x,0xfd83,0);
    for(unsigned s=0;s<x[0xf7df];++s){
        t.src=(uint16_t)(0xd880+64u*s);length(&t,x,62);
        if(!x[0xfc87]){emit(&t,x,0xfd83,s+1);continue;}
        t.slot=s;
        if(x[0xf75b])emit(&t,x,0xf7a1,1);
        if((x[0xd816]&32)&&x[0xd819]==s){
            emit(&t,x,0xf781,1);emit(&t,x,0xf743,8);emit(&t,x,0xf7bd,1);emit(&t,x,0xf77b,1);
        }
        emit(&t,x,0xf780,1);copy(&t,x,0xf784,0xfdd6);copy(&t,x,0xf785,0xfdd7);
        emit(&t,x,0xf787,port);emit(&t,x,0xf786,sub);
        emit(&t,x,0xe78c,x[0xe78c]|b6);t.stop=0xad6c;return t;
    }
    if(!x[0xf73c]){emit(&t,x,0xf738,0);emit(&t,x,0xe78c,x[0xe78c]|b6);}
    emit(&t,x,0xfd81,0);emit(&t,x,0xe788,x[0xe788]|a6);t.stop=0x29ad;return t;
}
