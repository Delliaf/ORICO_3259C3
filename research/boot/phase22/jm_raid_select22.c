/* Phase22 A6k: independent bounded metadata selection projections.
 * Observations are supplied by fixtures; no real peripheral or I/O. */
#include <stdint.h>
typedef struct {uint16_t a;uint8_t v;} wr;
typedef struct {wr w[128];unsigned n;uint16_t stop,ptr,src,dst;uint8_t ctx,idx,sub,e5,used87,used738,usedf8,usedfc;uint8_t stream[24];unsigned ns;} trace;
static void emit(trace*t,uint8_t*x,uint16_t a,uint8_t v){t->w[t->n++]=(wr){a,v};x[a]=v;}
static void length(trace*t,uint8_t*x,uint16_t n){emit(t,x,0xfc84,n&255);emit(t,x,0xfc85,n>>8);}
static uint8_t obs87(trace*t,const uint8_t*obs){return obs[t->used87++];}
static uint8_t obs738(trace*t,const uint8_t*obs){return obs[t->used738++];}
/* 23D5..24BC, stop at branch requiring additional handling. */
trace jm_select_existing(uint8_t*x,const uint8_t*fc87,const uint8_t*f738,uint8_t ctx,uint8_t e5,uint16_t dst){
    trace t={0};t.ctx=ctx;t.e5=e5;t.dst=dst;t.ptr=0xd880;
    for(t.idx=0;t.idx<x[0xd811];++t.idx){
        t.src=t.ptr;t.e5=16;length(&t,x,62);
        if(obs87(&t,fc87))break;
        t.ptr+=64;
    }
    if(t.idx==x[0xd811]){t.stop=0x2406;return t;}
    for(t.ctx=0;t.ctx<3;++t.ctx){
        if(!obs738(&t,f738))continue;
        t.ptr=(uint16_t)(0xde00+512u*t.ctx);t.src=t.ptr;t.dst=0xd880;length(&t,x,514);
        if(obs87(&t,fc87))break;
    }
    if(t.ctx<3){
        if(x[0xd816]&8){t.stop=x[0xf75b]?0x248b:0x2463;return t;}
        emit(&t,x,0xfd82,t.ctx);t.stop=0x28ee;return t;
    }
    emit(&t,x,0xfd82,3);
    t.stop=(x[0xd816]&8)?0x25f0:0x24b9;return t;
}
/* 24BC..25F0, independent matching path through descriptor probe and
 * the ordered two four-byte operand streams. Stop before replacement
 * or member-record processing. */
trace jm_select_compare(uint8_t*x,const uint8_t*fc87,const uint8_t*f738,const uint8_t*fcf8,const uint8_t*fcfc,uint8_t e5){
    trace t={0};t.e5=e5;
    for(t.ctx=0;t.ctx<3;++t.ctx){
        if(!obs738(&t,f738))continue;
        t.src=0xd840;t.e5=64;length(&t,x,62);
        if(!obs87(&t,fc87))continue;
        for(unsigned j=0;j<4;++j)t.stream[t.ns++]=x[0xeabb+4*t.ctx-j];
        for(unsigned j=0;j<4;++j)t.stream[t.ns++]=x[0xd830+j];
        emit(&t,x,0xfcf7,64);
        if(fcf8[t.usedf8++]){t.stop=0x2525;return t;}
        if(fcfc[t.usedfc++]&&!x[0xf75b]){t.stop=0x2592;return t;}
    }
    t.stop=0x25f0;return t;
}
