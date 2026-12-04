/* Phase22 A6l: independent bounded metadata continuation projections.
 * All memory synthetic, no device I/O; no claimed peripheral semantics. */
#include <stdint.h>
typedef struct {uint16_t a;uint8_t v;} wr;
typedef struct {wr w[256];unsigned n;uint16_t ptr,src,dst;uint8_t selector,ctx,slot,sub,e5,used87;uint16_t stop;} trace;
static void emit(trace*t,uint8_t*x,uint16_t a,uint8_t v){t->w[t->n++]=(wr){a,v};x[a]=v;}
static void length(trace*t,uint8_t*x,uint16_t n){emit(t,x,0xfc84,n&255);emit(t,x,0xfc85,n>>8);}
static void descriptor(trace*t,uint8_t*x,uint8_t port,uint8_t sub){
    t->selector=(uint8_t)(2*port)|sub;
    uint16_t p=(uint16_t)(0xe5a4+60u*t->selector);
    emit(t,x,0xec18,0xe5);emit(t,x,0xec19,0xa4);emit(t,x,0xec19,p&255);emit(t,x,0xec18,p>>8);
    t->src=0xd840;t->dst=p;length(t,x,60);
}
static void finish(trace*t,uint8_t*x,uint8_t v,uint8_t a6){
    emit(t,x,0xfd81,v);emit(t,x,0xe788,x[0xe788]|a6);t->stop=0x29ad;
}
static void fields(trace*t,uint8_t*x,uint16_t from){
    for(unsigned j=0;j<4;++j)emit(t,x,0xebe1+4*t->selector-j,x[from+j]);
}
/* 2375..23D5 with original accumulator (last unpacked field) carried in. */
trace jm_metadata_route(uint8_t*x,uint8_t acc,uint8_t port,uint8_t sub,uint8_t a6,uint8_t sel){
    trace t={0};t.selector=sel;
    if(acc&2){descriptor(&t,x,port,sub);fields(&t,x,0xd834);finish(&t,x,3,a6);}
    else if(x[0xebcf+2*sel]&4)t.stop=0x23ac;
    else if(x[0xea5b]&&(x[0xd816]&8))t.stop=0x248b;
    else t.stop=0x23d5;
    return t;
}
/* 2525..2585: descriptor copy and member record search after FCF8!=0. */
trace jm_metadata_match_continue(uint8_t*x,const uint8_t*obs,uint8_t port,uint8_t sub,uint8_t a6){
    trace t={0};descriptor(&t,x,port,sub);t.ptr=0xd880;
    for(t.slot=0;t.slot<x[0xf7df];++t.slot){
        t.src=t.ptr;t.e5=16;length(&t,x,62);
        if(obs[t.used87++]){fields(&t,x,t.ptr+60);finish(&t,x,3,a6);return t;}
        t.ptr+=64;
    }
    finish(&t,x,0,a6);return t;
}
/* 2592..25ED, FCFC!=0 and F75B==0. Bounded static F780 aperture,
 * CF snapshots supplied by caller, original loop returns to 24BC. */
trace jm_metadata_replace_prepare(uint8_t*x,uint8_t ctx,uint8_t port,uint8_t sub,uint8_t cf,uint8_t a6,uint8_t b6){
    trace t={0};t.ctx=ctx;t.sub=sub;
    for(t.slot=0;t.slot<x[0xf7df];++t.slot){
        if(!x[0xf780])continue;
        emit(&t,x,0xfc16,x[0xf787]);t.sub=x[0xf786];
        descriptor(&t,x,port,t.sub);
        for(unsigned j=0;j<4;++j)emit(&t,x,0xebe1+4*t.selector-j,cf);
        emit(&t,x,0xfd81,3);emit(&t,x,0xe788,x[0xe788]|a6);
    }
    emit(&t,x,0xf738,0);emit(&t,x,0xe78c,x[0xe78c]|b6);
    ++t.ctx;t.stop=0x24bc;return t;
}
/* 2463..249D: old context cleanup before restoring a new one. */
trace jm_metadata_old_context(uint8_t*x,uint8_t ctx,uint8_t sub,uint8_t a6,uint8_t b6){
    trace t={0};t.ctx=ctx;t.sub=sub;
    for(t.slot=0;t.slot<x[0xf7df];++t.slot){
        if(!x[0xf780])continue;
        emit(&t,x,0xfc16,x[0xf787]);t.sub=x[0xf786];
        emit(&t,x,0xfd81,5);emit(&t,x,0xfd82,3);emit(&t,x,0xe788,x[0xe788]|a6);
    }
    emit(&t,x,0xf738,0);emit(&t,x,0xe78c,x[0xe78c]|b6);t.stop=0x249d;return t;
}
/* Local rejection and special existing-context exit. Logger gated in
 * fixtures; no diagnostic output or physical GPIO mapping implied. */
trace jm_metadata_reject(uint8_t*x,uint8_t missing,uint8_t port,uint8_t sub,uint8_t a6){
    trace t={0};
    emit(&t,x,0xebc6+port,missing?11:4);
    emit(&t,x,0xfa00+x[0xec86+port],9);
    emit(&t,x,0xfa00+x[0xeca4+port],9);
    emit(&t,x,(missing?0xfdba:0xfdbc)+sub,1);
    emit(&t,x,0xfd81,4);emit(&t,x,0xfd82,3);
    emit(&t,x,0xe788,x[0xe788]|a6);t.stop=0x9d21;return t;
}
trace jm_metadata_special_exit(uint8_t*x,uint8_t a6){
    trace t={0};emit(&t,x,0xfd81,5);emit(&t,x,0xfd82,3);
    emit(&t,x,0xe788,x[0xe788]|a6);t.stop=0x29ad;return t;
}
