/* Offline 7857 descriptor assembly and 8311/8AB9 local state projections. */
#include <stdint.h>
typedef struct {uint16_t a;uint8_t v;} wr;
typedef struct {wr w[160];unsigned n;uint16_t next;uint8_t result;} trace;
static void emit(trace*t,uint8_t*x,uint16_t a,uint8_t v){t->w[t->n++]=(wr){a,v};x[a]=v;}
/* 7857..7929: independent bounded text packing. Source is synthetic RAM. */
trace jm_descriptor_text(uint8_t*x,uint16_t source,uint16_t tail,uint8_t fill,uint8_t copy_tail){
    trace t={0};unsigned i=x[0xec81],k=x[0xeb3d+i],sel=x[0xeae4+i];
    uint16_t dest=(uint16_t)(0xe5a4+60*k);
    emit(&t,x,0xec18,0xe5);emit(&t,x,0xec19,0xa4);emit(&t,x,0xec19,(uint8_t)dest);emit(&t,x,0xec18,(uint8_t)(dest>>8));
    for(unsigned j=0;j<60;++j)emit(&t,x,dest+j,j<40?32:fill);
    unsigned used=0,pos=0;
    while(used<40){
        uint8_t v=x[source+pos++];
        if(!v){if(pos>1)emit(&t,x,dest+(used++^1u),32);break;}
        emit(&t,x,dest+(used++^1u),v);
    }
    for(unsigned field=0;field<3;++field){
        while(pos<123){
            uint8_t v=x[source+pos++];
            if(!v)break;
            if(field==sel&&used<40)emit(&t,x,dest+(used++^1u),v);
        }
        if(field==sel)break;
    }
    if(copy_tail)for(unsigned j=0;j<20;++j)emit(&t,x,dest+40+j,x[tail+j]);
    return t;
}
/* 8311 first scheduler stage, restricted to descriptor flags without
 * bit4 (bit4 launches deeper hardware path). Constant synthetic aperture. */
trace jm_raid_scan_start(uint8_t*x,uint8_t c4,uint8_t a6,uint16_t current){
    trace t={0};t.next=current;
    if(!x[0xeb61]){t.next=0xada6;return t;}
    if(c4)return t;
    emit(&t,x,0xea60,1);emit(&t,x,0xeb62,0);
    for(unsigned i=0;i<x[0xeb61];++i)
        if(x[0xebc0+i]&0x0e)emit(&t,x,0xeb62,x[0xeb62]|a6);
    t.next=0x9c3f;return t;
}
/* 8AB9 status aggregator: synthetic fixed register aperture across selectors.
 * result 0 pending, 1 failure, 2 follow-up, 3 no-mask follow-up.
 * 1F6D/21EC side effects not modeled by this classifier. */
trace jm_raid_scan_status(uint8_t*x,uint8_t a6,uint16_t current){
    trace t={0};t.next=current;unsigned pending=0,failed=0;
    for(unsigned i=0;i<4;++i){
        if(!(x[0xeb62]&a6))continue;
        if(x[0xfd38])failed=1;
        else if(x[0xfdcb])pending=1;
        else if(x[0xfdc3]&&!x[0xfdca]&&!x[0xfdc9]&&!x[0xfd24])
            emit(&t,x,0xea8d,x[0xea8d]|a6);
    }
    if(pending)return t;
    if(failed){t.result=1;t.next=0xada7;}
    else if(x[0xea8d]){t.result=2;t.next=0x9fa5;}
    else {t.result=3;t.next=0x8f5b;}
    return t;
}
