/* Phase22 A6h: independent CPU projections of metadata serializers/parser.
 * Only synthetic ordinary RAM. No physical I/O, integrity engine or DMA. */
#include <stdint.h>
typedef struct {uint16_t a;uint8_t v;} wr;
typedef struct {wr w[512];unsigned n;uint16_t src,dst;uint8_t selector,ctx,slot,sub;} trace;
static void emit(trace*t,uint8_t*x,uint16_t a,uint8_t v){t->w[t->n++]=(wr){a,v};x[a]=v;}
static void copy(trace*t,uint8_t*x,uint16_t d,uint16_t s){emit(t,x,d,x[s]);}
static void desc_pointer(trace*t,uint8_t*x,uint8_t k){
    uint16_t p=(uint16_t)(0xe5a4+60u*k);
    emit(t,x,0xec18,0xe5);emit(t,x,0xec19,0xa4);emit(t,x,0xec19,p&255);emit(t,x,0xec18,p>>8);
    t->selector=k;t->src=p;
}
static void length(trace*t,uint8_t*x,uint16_t n){emit(t,x,0xfc84,n&255);emit(t,x,0xfc85,n>>8);}
static void prefix(trace*t,uint8_t*x){t->dst=0xd801;length(t,x,1024);}
static void common_pair(trace*t,uint8_t*x,unsigned i){
    copy(t,x,0xd806,0xeaa0+2*i);copy(t,x,0xd807,0xea9f+2*i);
    for(unsigned j=0;j<4;++j)copy(t,x,0xd80c+j,0xea0f+4*i-j);
}
static void common_lba(trace*t,uint8_t*x,unsigned i){
    for(unsigned j=0;j<4;++j)copy(t,x,0xd834+j,0xebaa+4*i-j);
}
/* 2A22..2D22 with descriptor bit2 set. Bounded logical indices:
 * i<6, context<3, descriptor selector<8, member slot<6, port<4.
 * Data transfer not simulated; only CPU-observable writes. */
trace jm_metadata_config(uint8_t*x,uint8_t i,uint8_t port,uint8_t sub){
    trace t={0};t.sub=sub;prefix(&t,x);
    unsigned ctx=x[0xeb4f+i];t.ctx=ctx;
    emit(&t,x,0xd804,0x50);uint8_t typ=x[0xeae4+ctx];
    emit(&t,x,0xd810,typ);copy(&t,x,0xd811,0xea2b+ctx);
    emit(&t,x,0xd812,typ==3||typ==5||typ==6);
    copy(&t,x,0xd816,0xeafa+2*ctx);copy(&t,x,0xd817,0xeaf9+2*ctx);
    uint8_t k=x[0xeb3d+ctx];desc_pointer(&t,x,k);
    t.dst=0xd840;length(&t,x,60);emit(&t,x,0xec10+k,0);
    for(unsigned j=0;j<4;++j)copy(&t,x,0xd87c+j,0xea03+4*ctx-j);
    if(x[0xd816]&1){copy(&t,x,0xd82c,0xeb86+2*ctx);copy(&t,x,0xd82d,0xeb85+2*ctx);}
    common_pair(&t,x,i);
    if(x[0xd806]&2){common_lba(&t,x,i);return t;}
    if(x[0xd816]&1)copy(&t,x,0xd819,0xeb26+ctx);
    emit(&t,x,0xd821,16);copy(&t,x,0xd822,0xe7d8);copy(&t,x,0xd823,0xe7d7);
    emit(&t,x,0xd82a,0xd0);emit(&t,x,0xd82b,7);emit(&t,x,0xd830,1);
    for(unsigned j=0;j<4;++j)copy(&t,x,0xd834+j,0xeaf0+4*ctx-j);
    for(unsigned j=0;j<8;++j)copy(&t,x,0xd838+j,0xeb8b+8*ctx+j);
    emit(&t,x,0xdbf6,0xfe);emit(&t,x,0xdbf7,0xff);
    for(unsigned j=0;j<x[0xeb61];++j){
        if(!(x[0xebc0+j]&4)||x[0xeb4f+j]!=ctx)continue;
        unsigned s=x[0xea98+j];
        if(x[0xeac6+j])emit(&t,x,0xd82e,x[0xd82e]|(1u<<s));
        t.src=(uint16_t)(0xe4b4+60u*x[0xeb37+j]);
        uint16_t d=(uint16_t)(0xd880+64u*s);t.dst=d;length(&t,x,60);
        for(unsigned b=0;b<4;++b)copy(&t,x,d+60+b,0xebaa+4*j-b);
        uint16_t m=(uint16_t)(0xdb00+16u*s);
        copy(&t,x,m+6,0xeaa0+2*j);copy(&t,x,m+7,0xea9f+2*j);
        for(unsigned b=0;b<4;++b)copy(&t,x,m+12+b,0xea0f+4*j-b);
    }
    (void)port;return t;
}
/* 2A22 -> 2D23..308D with descriptor bit1 set, bit2 clear.
 * CD, CB and CE are synthetic FIFO snapshots with constant reads.
 * Transfer completion is not simulated. */
trace jm_metadata_live(uint8_t*x,uint8_t i,uint8_t port,uint8_t sub,uint8_t c9,uint8_t ca,uint8_t cd,uint8_t cb,uint8_t ce){
    trace t={0};t.sub=sub;prefix(&t,x);
    t.selector=(uint8_t)(2*port)|sub;
    unsigned ctx=x[0xeb4f+i],slot=x[0xea98+i];t.ctx=ctx;t.slot=slot;
    emit(&t,x,0xd804,0x50);emit(&t,x,0xd810,c9);emit(&t,x,0xd811,ca);
    emit(&t,x,0xd812,x[0xf740]&15);
    copy(&t,x,0xd816,0xea44+2*ctx);copy(&t,x,0xd817,0xea43+2*ctx);
    t.dst=0xd840;length(&t,x,60);
    for(unsigned j=0;j<4;++j)copy(&t,x,0xd87c+j,0xf74c+j);
    emit(&t,x,0xd82c,cd);emit(&t,x,0xd82d,cd);
    if(x[0xeaa0+2*i]&2){
        copy(&t,x,0xd806,0xeaa0+2*i);copy(&t,x,0xd807,0xea9f+2*i);
        common_lba(&t,x,i);
        for(unsigned j=0;j<4;++j)copy(&t,x,0xd80c+j,0xea0f+4*i-j);
        return t;
    }
    const unsigned k=t.selector;
    const uint16_t a[]={0xebcf,0xebce,0xec72,0xec71,0xec00,0xebff};
    for(unsigned j=0;j<6;++j)copy(&t,x,0xd806+j,a[j]+2*k);
    for(unsigned j=0;j<4;++j)emit(&t,x,0xd80c+j,ce);
    copy(&t,x,0xd818,0xea8a+ctx);
    if(x[0xea44+2*ctx]&0x70){
        emit(&t,x,0xd819,x[0xf7dc]&15);
        for(unsigned j=0;j<6;++j)emit(&t,x,0xd81a+j,cb);
    }
    emit(&t,x,0xf790,5);copy(&t,x,0xd820,0xf794);copy(&t,x,0xd821,0xf795);
    const uint16_t b[]={0xeb21,0xeb20,0xeb00,0xeaff,0xeacd,0xeacc,0xea73,0xea72};
    for(unsigned j=0;j<8;++j)copy(&t,x,0xd822+j,b[j]+2*ctx);
    emit(&t,x,0xf790,4);copy(&t,x,0xd82a,0xf794);copy(&t,x,0xd82b,0xf795);
    copy(&t,x,0xd82e,0xea4a+2*ctx);
    for(unsigned j=0;j<4;++j)copy(&t,x,0xd830+j,0xeabb+4*ctx-j);
    for(unsigned j=0;j<4;++j)copy(&t,x,0xd834+j,0xea3a+4*ctx-j);
    for(unsigned j=0;j<8;++j)copy(&t,x,0xd838+j,0xeb05+8*ctx+j);
    const uint16_t d[]={0xea53,0xea52,0xea67,0xea66,0xea65,0xea64,0xea2f,0xea2e,0xeb45,0xeb44,0xeb43,0xeb42,0xeb2d,0xeb2c,0xeb2b,0xeb2a};
    for(unsigned j=0;j<16;++j)copy(&t,x,0xdbf0+j,d[j]+((j<2||(j>=6&&j<8))?2*ctx:4*ctx));
    t.src=(uint16_t)(0xde00+512u*ctx);t.dst=0xd880;length(&t,x,512);
    for(unsigned s=0;s<x[0xf7df];++s){
        if(!x[0xf780])continue;
        emit(&t,x,0xfc16,x[0xf787]);t.sub=x[0xf786];unsigned h=(2*port)|t.sub;t.selector=h;
        uint16_t m=(uint16_t)(0xdb00+16u*s);
        for(unsigned j=0;j<6;++j)copy(&t,x,m+6+j,a[j]+2*h);
        for(unsigned j=0;j<4;++j)emit(&t,x,m+12+j,ce);
    }
    t.slot=x[0xf7df];return t;
}
/* 22C7..2375: inverse field projection, entered after external
 * nonzero FE observation. Stop before deeper parsing/validation. */
trace jm_metadata_unpack_prefix(uint8_t*x,uint8_t port,uint8_t sub,uint8_t a6){
    trace t={0};t.selector=(uint8_t)(2*port)|sub;
    emit(&t,x,0xfd81,1);emit(&t,x,0xfd80,15);
    if(!sub)copy(&t,x,0xfda9,0xeb55);
    emit(&t,x,0xe788,x[0xe788]|a6);unsigned k=t.selector;
    emit(&t,x,0xec10+k,0);
    const uint16_t a[]={0xebcf,0xebce,0xec72,0xec71,0xec00,0xebff};
    for(unsigned j=0;j<6;++j)copy(&t,x,a[j]+2*k,0xd806+j);
    for(unsigned j=0;j<4;++j)copy(&t,x,0xec2a+4*k-j,0xd80c+j);
    return t;
}
