/* Phase22A6f: host-only CPU state projections, no real device access. */
#include <stdint.h>
typedef struct {uint16_t a;uint8_t v;} wr;
typedef struct {wr w[128];unsigned n;uint16_t next,dst,root,token;uint8_t ctx,slot,port,sub,aa,ea,fb;} trace;
static void emit(trace*t,uint8_t*x,uint16_t a,uint8_t v){t->w[t->n++]=(wr){a,v};x[a]=v;}
static uint16_t be(const uint8_t*x,uint16_t a){return (uint16_t)(x[a]*256u+x[a+1]);}
static void putbe(trace*t,uint8_t*x,uint16_t a,uint16_t v){emit(t,x,a,v>>8);emit(t,x,a+1,v);}
static void insert(trace*t,uint8_t*x,uint16_t node){
    uint16_t next=be(x,t->root+4);
    putbe(t,x,node+2,t->root);putbe(t,x,node+4,next);
    putbe(t,x,next+2,node);putbe(t,x,t->root+4,node);
}
/* 857A, including nested A1E5/921A with original diagnostic gate disabled.
 * Fixed ordinary-RAM aperture; no physical selector or GPIO semantics. */
trace jm_detach_prepare(uint8_t*x,uint8_t ctx,uint8_t slot,uint8_t port,uint8_t b6,uint8_t mode,uint16_t dst,uint8_t fb){
    trace t={0};t.ctx=ctx;t.slot=slot;t.port=port;t.dst=dst;t.fb=fb;
    if(!(x[0xfd59]||x[0xfd5a]||x[0xfd5f])||x[0xfd82]>=3)return t;
    t.ctx=x[0xfd82];t.slot=x[0xfd83];
    if(t.slot<x[0xf7df]){
        if(x[0xf75b])emit(&t,x,0xf7a1,1);
        if(x[0xf781]&&(x[0xf7dc]&15)==t.slot){
            emit(&t,x,0xf7bd,0);emit(&t,x,0xf73f,16);emit(&t,x,0xfc16,0);
            for(;t.port<4;++t.port){
                if(x[0xfd56])continue;
                if(x[0xfd57]){
                    if(mode==2||mode==3){uint8_t v=mode==2?12:14;emit(&t,x,0xfb0f,v);emit(&t,x,mode==2?0xec88:0xec89,v);emit(&t,x,0xfa00+v,9);}
                    emit(&t,x,0xfb0d,13);
                }else{
                    emit(&t,x,0xfa00+x[0xec86+t.port],x[0xebc6+t.port]==1?8:9);
                    emit(&t,x,0xfa00+x[0xeca4+t.port],9);
                }
            }
            emit(&t,x,0xfa13,8);
        }
        emit(&t,x,0xf780,0);emit(&t,x,0xf781,0);emit(&t,x,0xe78c,x[0xe78c]|b6);
    }
    if(x[0xf73c])return t;
    if(x[0xfd5a]){
        emit(&t,x,0xf750,0);emit(&t,x,0xf751,0);emit(&t,x,0xf75e,1);
        t.dst=(uint16_t)(0xde00+512u*t.ctx)|1;t.fb=255;
        emit(&t,x,0xfc84,0);emit(&t,x,0xfc85,2);emit(&t,x,0xf79d,0x96);
    }else{emit(&t,x,0xf738,0);emit(&t,x,0xe78c,x[0xe78c]|b6);}
    return t;
}
/* 7F25 local taskfile projection. Names do not assert physical operation. */
static void taskfile(trace*t,uint8_t*x){
    uint8_t flag=x[0xeac5];
    if(x[0xeb55]&&!(flag&1)){
        emit(t,x,0xfd24,2);emit(t,x,0xfd28,0x4f);emit(t,x,0xfd2a,0xc2);emit(t,x,0xfd2c,0);t->aa=0xb0;
        emit(t,x,0xfd26,0x80);
        if(flag&128)emit(t,x,0xfd26,0x90);
        emit(t,x,0xfd22,x[0xebbf]?0xd6:0xd5);
    }else{
        emit(t,x,0xfd24,2);emit(t,x,0xfd26,0);emit(t,x,0xfd28,flag);
        emit(t,x,0xfd2a,x[0xfdd0]);emit(t,x,0xfd25,0);
        emit(t,x,0xfd27,x[0xfdd1]);emit(t,x,0xfd29,x[0xfdd2]);emit(t,x,0xfd2b,x[0xfdd3]);
        if(x[0xfdd6]){emit(t,x,0xfd2c,0x40);t->aa=x[0xebbf]?0x34:0x24;}
        else{emit(t,x,0xfd2c,x[0xfdd1]|0x40);t->aa=x[0xebbf]?0x30:0x20;}
    }
    emit(t,x,0xec83,x[0xebbf]?3:2);
}
trace jm_taskfile_prepare(uint8_t*x,uint8_t aa,uint8_t sub){
    trace t={0};t.aa=aa;t.sub=sub;taskfile(&t,x);return t;
}
/* 8F5B/98DF local entry. next=7FD2 means tail transfer to earlier model,
 * no advance executed here. */
trace jm_scan_entry(uint8_t*x,uint8_t stage,uint8_t index,uint8_t port,uint8_t sub,uint8_t aa,uint8_t a6,uint16_t root,uint8_t ea,uint16_t token){
    trace t={0};t.next=stage?0x98df:0x8f5b;t.root=root;t.port=port;t.sub=sub;t.aa=aa;t.ea=ea;t.token=token;
    uint8_t f=x[0xebc0+index];
    if(stage?!(f&128):(!(f&14)||(!(f&32)&&x[0xeb77]))){t.next=0x7fd2;return t;}
    if(x[0xf69e]){t.next=0xada7;return t;}
    if(!stage){
        if((f&16)&&(x[0xfda7]||x[0xfd5a]))return t;
        if(!x[0xfd51]&&!x[0xfd52]){t.next=0xada7;return t;}
    }
    if(x[0xec84])return t;
    if(stage){emit(&t,x,0xfd81,0);emit(&t,x,0xfd80,15);emit(&t,x,0xe788,x[0xe788]|a6);}
    emit(&t,x,0xeb55,f&1);emit(&t,x,0xebbf,0);
    emit(&t,x,0xeac5,stage?sub:(x[0xeb77]|sub));taskfile(&t,x);
    emit(&t,x,0xea63,1);emit(&t,x,0xec26,0);emit(&t,x,0xfda5,0);emit(&t,x,0xec85,port);emit(&t,x,0xec84,1);
    insert(&t,x,0xec20);t.ea=1;t.token=0xabe1;t.next=stage?0x7782:0x29e3;return t;
}
/* A4CE: only classify original path up to reset/log entry. */
uint8_t jm_reset_gate(uint8_t f69e,uint8_t fcf3,uint8_t fc32,uint8_t fc33,uint8_t e7ae){
    return f69e||!fcf3||!(fc32||fc33||e7ae);
}
