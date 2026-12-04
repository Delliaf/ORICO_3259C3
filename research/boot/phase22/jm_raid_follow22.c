/* Host-only RAID scan continuation, synthetic register observations. */
#include <stdint.h>
typedef struct {uint16_t a;uint8_t v;} wr;
typedef struct {wr w[32];unsigned n;uint16_t next;uint8_t fired;} trace;
static void emit(trace*t,uint8_t*x,uint16_t a,uint8_t v){t->w[t->n++]=(wr){a,v};x[a]=v;}
/* 9C3F (stage0) and 9FA5 (stage1). No ATA operation is executed by C. */
trace jm_raid_issue_scan(uint8_t*x,uint8_t stage,uint8_t busy,const uint8_t masks[4]){
    trace t={0};t.next=stage?0x9fa5:0x9c3f;
    if(busy)return t;
    uint8_t mask=x[stage?0xea8d:0xeb62];
    for(unsigned i=0;i<4;++i)if(mask&masks[i]){
        t.fired|=(uint8_t)(1u<<i);
        emit(&t,x,0xfd2c,0);emit(&t,x,0xfd34,8);emit(&t,x,0xf903,255);
    }
    if(!stage)emit(&t,x,0xea8d,0);
    emit(&t,x,0xf9f2,1);t.next=stage?0x9438:0x8ab9;return t;
}
/* 9438; per-selector snapshots, pending dominates failure. */
trace jm_raid_finish_scan(uint8_t*x,const uint8_t masks[4],const uint8_t fault[4],const uint8_t busy[4]){
    trace t={0};t.next=0x9438;uint8_t fail=0,wait=0;
    for(unsigned i=0;i<4;++i)if(x[0xea8d]&masks[i]){
        if(fault[i])fail=1;else if(busy[i])wait=1;
    }
    if(wait)return t;
    if(fail){t.next=0xada7;return t;}
    emit(&t,x,0xeb4e,0);emit(&t,x,0xeb77,0);emit(&t,x,0xf69e,0xfa);
    t.next=0x8f5b;return t;
}
