/* Synthetic foreground-to-timer native differential for standalone F07.
 * Actual W2 original and packed code; manually seeded callback trampoline.
 * No autonomous dispatch, timer clock, USB/SATA or hardware proof.
 */
#include "cpu.h"
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
typedef struct { uint16_t a; uint8_t v,w; } event;
typedef struct { uint8_t x[65536]; event trace[32]; unsigned n; } fixture;
static int allowed(uint16_t a) {
    return a==2 || a==0x7e24 || a==0x4c43 || (a>=0x4c6e&&a<=0x4c71);
}
static int rd(void *ctx,uint16_t a,uint8_t *v) {
    fixture *f=ctx;
    if(!allowed(a))return -1;
    *v=f->x[a];assert(f->n<32);
    f->trace[f->n++]=(event){a,*v,0};return 0;
}
static int wr(void *ctx,uint16_t a,uint8_t v) {
    fixture *f=ctx;
    if(!allowed(a)||a==2||a==0x4c43||(a>=0x4c6e&&a<=0x4c71))return -1;
    f->x[a]=v;assert(f->n<32);
    f->trace[f->n++]=(event){a,v,1};return 0;
}
static void setup(w1_cpu *c,fixture *f,const uint8_t *code,unsigned rb,
    unsigned secondary,unsigned enable,unsigned present,unsigned armed,
    unsigned latch,unsigned busy,unsigned tail) {
    emu_init(c,code,0xfff0);c->ctx=f;c->xread=rd;c->xwrite=wr;
    direct_put(c,0x81,0x6f);direct_put(c,0xd0,(uint8_t)(rb<<3));
    /* Primary and optional secondary callback point to stock RET at 6B43. */
    c->iram[0x58]=0x6b;c->iram[0x59]=0x43;
    c->iram[0x5c]=0x6b;c->iram[0x5d]=0x43;
    bit_put(c,0x0f,secondary);bit_put(c,0x75,0);bit_put(c,0x00,tail);
    bit_put(c,0x1a,enable);bit_put(c,0x1b,armed);bit_put(c,0x10,busy);
    f->x[2]=(uint8_t)(present?0x10:0);
    f->x[0x7e24]=(uint8_t)latch;
    f->x[0x4c43]=0; /* reviewed no-op tail */
    for(unsigned i=0;i<4;i++)f->x[0x4c6e + i]=0xff;
}
static unsigned execute(w1_cpu *c) {
    push_pc(c,0xeff0); /* synthetic caller: test full W2 RET */
    c->pc=0x6a76;unsigned n=0;
    while(c->pc!=0xeff0 && n<1200) {
        struct emu_fault fault;
        if(emu_step(c,&fault)!=EMU_OK) {
            fprintf(stderr,"TRAP pc=%04x addr=%04x reason=%d\n",
                fault.pc,fault.address,fault.reason);
            exit(6);
        }
        ++n;
    }
    if(c->pc!=0xeff0) {
        fprintf(stderr,"BUDGET pc=%04x\n",c->pc);exit(7);
    }
    return n;
}
static void load(const char *p,uint8_t *dst) {
    FILE *f=fopen(p,"rb");assert(f);
    assert(fread(dst,1,524288,f)==524288 && fgetc(f)==EOF);
    assert(fclose(f)==0);
}
int main(int argc,char **argv) {
    assert(argc==3);
    static uint8_t images[2][524288];
    load(argv[1],images[0]);load(argv[2],images[1]);
    unsigned pairs=0,triggered=0,not_triggered=0,secondary_cases=0;
    unsigned long long stock_steps=0,candidate_steps=0;
    for(unsigned bank=0;bank<2;bank++)
    for(unsigned rb=0;rb<4;rb++)
    for(unsigned secondary=0;secondary<2;secondary++)
    for(unsigned enable=0;enable<2;enable++)
    for(unsigned present=0;present<2;present++)
    for(unsigned armed=0;armed<2;armed++)
    for(unsigned latch=0;latch<2;latch++)
    for(unsigned busy=0;busy<2;busy++)
    for(unsigned tail=0;tail<2;tail++) {
        fixture f[2]={0};w1_cpu c[2];
        for(unsigned v=0;v<2;v++) {
            setup(&c[v],&f[v],images[v]+0x10000+0x20000*bank,rb,
                secondary,enable,present,armed,latch,busy,tail);
            unsigned steps=execute(&c[v]);
            if(v==0)stock_steps+=steps;else candidate_steps+=steps;
            assert(c[v].pc==0xeff0);
            assert(direct_get(&c[v],0x81)==0x6f);
            assert(c[v].iram[0x56]==0x6b&&c[v].iram[0x57]==0x43);
            assert(c[v].iram[0x58]==0x6b&&c[v].iram[0x59]==0x43);
            assert(!bit_get(&c[v],0x75));
        }
        int firing=enable&&present&&armed&&!latch;
        if(firing) {
            ++triggered;
            assert(f[0].x[0x7e24]==1 && f[1].x[0x7e24]==0);
            assert(c[0].iram[0x3f]==1 && c[1].iram[0x3f]==0);
            assert(f[0].n>=3 && f[0].n<=32 && f[1].n==(tail?1u:0u));
        } else {
            ++not_triggered;
            assert(c[0].iram[0x3f]==0 && c[1].iram[0x3f]==0);
            assert(f[0].x[0x7e24]==latch&&f[1].x[0x7e24]==latch);
        }
        assert(c[0].iram[0x6c]==c[1].iram[0x6c]);
        assert(c[0].iram[0x6d]==c[1].iram[0x6d]);
        assert(c[0].iram[0x68]==c[1].iram[0x68]);
        assert(c[0].iram[0x69]==c[1].iram[0x69]);
        assert(bit_get(&c[0],0x10)==bit_get(&c[1],0x10));
        if(tail) {
            assert(f[0].n>0 && f[1].n>0);
            assert(f[0].trace[f[0].n-1].a==0x4c43 && f[1].trace[f[1].n-1].a==0x4c43);
        }
        if(secondary)++secondary_cases;
        ++pairs;
    }
    printf("{\"pairs\":%u,\"stock_only_counter_changes\":%u,"
        "\"other_pairs\":%u,\"secondary_callback_pairs\":%u,"
        "\"stock_steps\":%llu,\"candidate_steps\":%llu,"
        "\"hardware_validated\":false}\n",
        pairs,triggered,not_triggered,secondary_cases,stock_steps,candidate_steps);
    return 0;
}
