/* Phase22A6e: independent host-only RAID state projections.
 * No device commands; all addresses refer to synthetic RAM. */
#include <stdint.h>
typedef struct {uint16_t a;uint8_t v;} wr;
typedef struct {wr w[160];unsigned n;uint16_t next,dst,root;uint8_t index,flags,c4,a1,ea;} trace;
static void emit(trace*t,uint8_t*x,uint16_t a,uint8_t v){t->w[t->n++]=(wr){a,v};x[a]=v;}
static uint16_t be(const uint8_t*x,uint16_t a){return (uint16_t)(x[a]*256u+x[a+1]);}
static void putbe(trace*t,uint8_t*x,uint16_t a,uint16_t v){emit(t,x,a,v>>8);emit(t,x,a+1,v);}
static void insert(trace*t,uint8_t*x,uint16_t node){
    uint16_t next=be(x,t->root+4);
    putbe(t,x,node+2,t->root);putbe(t,x,node+4,next);
    putbe(t,x,next+2,node);putbe(t,x,t->root+4,node);
}
static void remove_node(trace*t,uint8_t*x,uint16_t node){
    uint16_t prev=be(x,node+2),next=be(x,node+4);
    putbe(t,x,next+2,prev);putbe(t,x,prev+4,next);
    if(t->root==node)t->root=next;
}
static void schedule_aux(trace*t,uint8_t*x){
    if(x[0xe7c9])return;
    emit(t,x,0xe7c9,1);insert(t,x,0xe7c2);t->ea=1;
    emit(t,x,0xf99f,0x3f);
}
/* 72C6..72F5; entry already selected a context/index.
 * 19AA reads a big-endian 32-bit field and increments modulo 2^32. */
trace jm_raid_transfer_setup(uint8_t*x,uint8_t ctx,uint8_t slot,uint8_t b6){
    trace t={0};
    emit(&t,x,0xf781,1);emit(&t,x,0xe78c,x[0xe78c]|b6);
    t.dst=(uint16_t)(0xde00+512u*ctx+64u*slot)|1;
    emit(&t,x,0xfc84,64);emit(&t,x,0xfc85,0);
    uint16_t p=0xeab8+4*ctx;
    uint32_t v=((uint32_t)be(x,p)<<16)|be(x,p+2);
    ++v;putbe(&t,x,p,(uint16_t)(v>>16));putbe(&t,x,p+2,(uint16_t)v);
    return t;
}
/* 8311 with bit4, fixed aperture. 857A is restricted to either
 * FD59/5A/5F all zero or FD82>=3, avoiding deeper reconfiguration. */
trace jm_raid_scan_bit4(uint8_t*x,uint8_t a1,uint8_t a6,uint16_t root,uint8_t ea){
    trace t={0};t.root=root;t.ea=ea;t.a1=a1;t.next=0x9c3f;
    emit(&t,x,0xea60,1);emit(&t,x,0xeb62,0);
    for(unsigned i=0;i<x[0xeb61];++i){
        uint8_t f=x[0xebc0+i];
        if(f&14)emit(&t,x,0xeb62,x[0xeb62]|a6);
        if(!(f&16))continue;
        if(a1==1){
            if(x[0xfd5a]){emit(&t,x,0xfda7,1);emit(&t,x,0xfdf0,0x81);emit(&t,x,0xfddd,0x81);}
        }else if(a1==2){
            emit(&t,x,0xfd84,0);
            if(x[0xfd5a]){emit(&t,x,0xfd85,1);schedule_aux(&t,x);}
        }else{t.next=0xada7;return t;}
    }
    return t;
}
/* A4A7 complete local queue cleanup, consistent synthetic list supplied. */
trace jm_raid_cleanup(uint8_t*x,uint16_t root,uint8_t c4){
    trace t={0};t.root=root;t.c4=c4;t.ea=1;
    if(x[0xea60])t.c4=1;
    if(x[0xea63]){
        emit(&t,x,0xea63,0);emit(&t,x,0xfda5,0);emit(&t,x,0xec84,0);remove_node(&t,x,0xec20);
    }
    emit(&t,x,0xeb60,0);remove_node(&t,x,0xeae7);return t;
}
/* 7FD2..807D; fixed synthetic aperture. No actual task execution. */
trace jm_raid_advance(uint8_t*x,uint8_t index,uint8_t a1,uint8_t a6,uint16_t root,uint8_t ea){
    trace t={0};t.root=root;t.ea=ea;t.index=(uint8_t)(index+1);t.a1=a1;
    if(t.index==x[0xeb61]){
        if(!x[0xeb4e]){
            if(!x[0xeb77]){emit(&t,x,0xeb77,128);t.index=0;t.next=0x8f5b;}
            else if(x[0xeba6])t.next=0xa4ce;
            else{emit(&t,x,0xeb4e,1);emit(&t,x,0xeb77,0);t.index=0;t.next=0x98df;}
        }else{
            for(unsigned i=0;i<x[0xeb61];++i){
                if(!x[0xfd58]||x[0xfd8d])continue;
                t.a1=(x[0xebc0+i]&128)?1:5;
                if(t.a1==1){emit(&t,x,0xfd81,1);emit(&t,x,0xfd80,0x81);}
                emit(&t,x,0xe788,x[0xe788]|a6);
                if(t.a1==1)schedule_aux(&t,x);
            }
            t.next=0xada6;
        }
    }else t.next=x[0xeb4e]?0x98df:0x8f5b;
    emit(&t,x,0xf69e,0xfa);return t;
}
