/* Phase22A6b: host-only W1 RAID parameter and linked-list projections.
 * All memory here is synthetic ordinary RAM. No device I/O. */
#include <stdint.h>
#include <stddef.h>
typedef struct { uint16_t a; uint8_t v; } wr;
typedef struct { wr w[128]; unsigned n; uint8_t ok, count; } trace;
static void emit(trace *t,uint8_t *x,uint16_t a,uint8_t v) {
    t->w[t->n++]=(wr){a,v}; x[a]=v;
}
static uint16_t be(const uint8_t*x,uint16_t a) {
    return (uint16_t)((uint16_t)x[a]<<8)|x[(uint16_t)(a+1)];
}
static void putbe(trace*t,uint8_t*x,uint16_t a,uint16_t v) {
    emit(t,x,a,(uint8_t)(v>>8));emit(t,x,(uint16_t)(a+1),(uint8_t)v);
}
/* 97D7 / 9483; caller supplies a consistent circular doubly linked list.
 * Links at +2 and +4, big endian. Removal does not erase the node. */
trace jm_queue_insert(uint8_t*x,uint16_t root,uint16_t node) {
    trace t={0};uint16_t next=be(x,root+4);
    putbe(&t,x,node+2,root);putbe(&t,x,node+4,next);
    putbe(&t,x,next+2,node);putbe(&t,x,root+4,node);return t;
}
trace jm_queue_remove(uint8_t*x,uint16_t *root,uint16_t node) {
    trace t={0};uint16_t prev=be(x,node+2),next=be(x,node+4);
    putbe(&t,x,next+2,prev);putbe(&t,x,prev+4,next);
    if (*root==node)*root=next;
    return t;
}
/* 7218..7305 bounded static-aperture projection. Caller restricts
 * F7DF <= 4, context <= 2. F780==0,F781==0,F7A3!=0 is excluded
 * because it starts an unresolved hardware-backed transfer. */
trace jm_raid_validate(uint8_t*x,uint8_t ctx,uint8_t be_mask,uint8_t c9) {
    trace t={0};t.ok=1;
    putbe(&t,x,0xea49+2*ctx,0);
    for(unsigned i=0;i<x[0xf7df];++i) {
        if(x[0xf786])emit(&t,x,0xea4a+2*ctx,x[0xea4a+2*ctx]|be_mask);
        if(x[0xf780]) {
            if(x[0xf781] && (x[0xf7dc]&15)!=i)t.ok=0;
            unsigned n=t.count;
            emit(&t,x,0xebc0+n,x[0xfda9]|0x22);
            emit(&t,x,0xeb37+n,x[0xf787]);
            emit(&t,x,0xeac6+n,x[0xf786]);
            putbe(&t,x,0xea9f+2*n,0);
            emit(&t,x,0xeb4f+n,ctx);
            emit(&t,x,0xea98+n,(uint8_t)i);
            if(c9==2)emit(&t,x,0xebc0+n,x[0xebc0+n]&0xdf);
            ++t.count;
        } else if(!x[0xf781]) t.ok=0;
    }
    emit(&t,x,0xeb61,t.count);return t;
}
/* 7073..7118 parameter mask, CPU writes only. Mode40 transfer not modeled. */
trace jm_raid_mask(uint8_t*x,uint16_t base,uint8_t ctx) {
    trace t={0};uint8_t mask=x[base+13];
    if(mask&1){emit(&t,x,0xfc84,60);emit(&t,x,0xfc85,0);}
    if(mask&2)for(unsigned j=0;j<8;++j)
        emit(&t,x,0xeb05+8*ctx+j,x[base+0x50+j]);
    if(mask&4) {
        emit(&t,x,0xf790,5);emit(&t,x,0xf794,x[base+0x58]);emit(&t,x,0xf795,x[base+0x59]);
    }
    if(mask&8) {
        emit(&t,x,0xeb21+2*ctx,x[base+0x5a]);emit(&t,x,0xeb20+2*ctx,x[base+0x5b]);
    }
    emit(&t,x,0xeba6,0);return t;
}
/* 9DC7: terminal token decision, reset path not executed. */
uint8_t jm_raid_terminal(uint16_t token) {
    return token==0xada7?1:token==0xada6?2:0;
}
