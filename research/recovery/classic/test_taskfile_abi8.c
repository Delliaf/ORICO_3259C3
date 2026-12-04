/* ABI8 bounded W2 taskfile staging and completion/error gate.
 * No E8 semantics, no physical FIS, no injected success from a trap. */
#include "cpu.h"
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
typedef struct { uint16_t a; uint8_t v,w; } event;
typedef struct { uint8_t x[65536]; event t[256]; unsigned n,logs; uint8_t log[2]; } fixture;
static int allowed(uint16_t a) {
    return (a>=0x3424&&a<=0x3429)||a==0x6922||(a>=0x342c&&a<=0x343d)||a==0x3414||a==0x3513||
        (a>=0x6300&&a<=0x6313)||a==0x7018||a==0x7098||a==0x7e2d;
}
static void rec(fixture *f,uint16_t a,uint8_t v,uint8_t w) {
    assert(f->n<256);f->t[f->n++]=(event){a,v,w};
}
static int rd(void *ctx,uint16_t a,uint8_t *v) {
    fixture *f=ctx;if(!allowed(a))return -1;*v=f->x[a];rec(f,a,*v,0);return 0;
}
static int wr(void *ctx,uint16_t a,uint8_t v) {
    fixture *f=ctx;if(!allowed(a))return -1;f->x[a]=v;rec(f,a,v,1);return 0;
}
static void init(w1_cpu *c,const uint8_t *code,fixture *f,unsigned rb,unsigned ie) {
    emu_init(c,code,0xfff0);c->ctx=f;c->xread=rd;c->xwrite=wr;
    direct_put(c,0x81,0x6f);direct_put(c,0xd0,(uint8_t)(rb<<3));
    direct_put(c,0xa8,(uint8_t)ie);
}
static unsigned cb(w1_cpu *c) {return ((unsigned)c->iram[0x6c]<<8)|c->iram[0x6d];}
static unsigned run(w1_cpu *c,uint16_t start,uint16_t end,unsigned trap,fixture *f) {
    c->pc=start;unsigned n=0;struct emu_fault fault;
    while(c->pc!=end && n<1000) {
        if(c->pc==0xdcd9) {assert(f->logs<2);f->log[f->logs++]=rn_get(c,7);c->pc=pop_pc(c);continue;}
        enum emu_reason reason=emu_step_mapped_readback(c,&fault,EMU_DUAL_DPTR_EXPERIMENTAL,0,NULL,1,0,0);
        if(reason!=EMU_OK) {
            fprintf(stderr,"unexpected trap %04x/%04x/%d\n",fault.pc,fault.address,reason);exit(2);
        }
        n++;
    }
    assert(c->pc==end);
    if(trap) {
        w1_cpu before=*c;unsigned ev=f->n;
        assert(emu_step_mapped_readback(c,&fault,EMU_DUAL_DPTR_EXPERIMENTAL,0,NULL,1,0,0)==EMU_SFR);
        assert(fault.pc==end&&fault.address==0xe8&&fault.write==(trap==2));
        assert(memcmp(before.iram,c->iram,256)==0&&memcmp(before.sfr,c->sfr,128)==0&&before.pc==c->pc&&ev==f->n);
    }
    return n;
}
static unsigned call(w1_cpu *c,uint16_t pc,uint16_t end,unsigned trap,fixture *f) {
    push_pc(c,0xeff0);unsigned n=run(c,pc,end,trap,f);
    if(end==0xeff0)assert(direct_get(c,0x81)==0x6f);
    return n;
}
static void compare(w1_cpu c[2],fixture f[2]) {
    assert(c[0].pc==c[1].pc&&memcmp(c[0].iram,c[1].iram,256)==0&&memcmp(c[0].sfr,c[1].sfr,128)==0);
    assert(memcmp(f[0].x,f[1].x,65536)==0&&f[0].n==f[1].n&&f[0].logs==f[1].logs&&memcmp(f[0].log,f[1].log,f[0].logs)==0);
    for(unsigned i=0;i<f[0].n;i++)assert(f[0].t[i].a==f[1].t[i].a&&f[0].t[i].v==f[1].t[i].v&&f[0].t[i].w==f[1].t[i].w);
}
static void load(const char *p,uint8_t *b) {
    FILE *f=fopen(p,"rb");assert(f);assert(fread(b,1,524288,f)==524288&&fgetc(f)==EOF);assert(fclose(f)==0);
}
int main(int argc,char **argv) {
    assert(argc==3);static uint8_t images[2][524288];load(argv[1],images[0]);load(argv[2],images[1]);
    unsigned long long staged=0,strict=0,readback=0,wait=0,timeout=0,good=0,error=0,cleanup=0,steps=0;
    const unsigned prep[]={0xd349,0xd375,0xd38b,0xd0a7},op[]={0xea,0xe0,0xe5,0xe1},ctx[]={0x2d,5,5,0x1e};
    for(unsigned b=0;b<2;b++)for(unsigned rb=0;rb<4;rb++)for(unsigned port=0;port<2;port++)
    for(unsigned p=0;p<4;p++)for(unsigned ie=0;ie<4;ie++)for(unsigned held=0;held<2;held++) {
        fixture f[2]={0};w1_cpu c[2];
        for(unsigned v=0;v<2;v++) {
            init(&c[v],images[v]+0x10000+0x20000*b,&f[v],rb,(ie&1?1:0)|(ie&2?0x80:0));
            memset(f[v].x+0x342c,0xa5,0x12);memset(f[v].x+0x6300,0x5a,20);
            f[v].x[0x3513]=(uint8_t)port;
            steps+=call(&c[v],(uint16_t)prep[p],0xeff0,0,&f[v]);assert(cb(&c[v])==0xdd9a&&f[v].x[0x7e2d]==ctx[p]);
            if(held) {
                /* Explicit critical-section-entry fixture. Do not model its hardware acquisition. */
                bit_put(&c[v],0x0b,1);bit_put(&c[v],0x0a,ie&1);bit_put(&c[v],0x09,ie>>1);c[v].iram[0x6f]=0xa5;
                steps+=call(&c[v],0xdd9a,0xd72f,2,&f[v]);
                assert(f[v].x[0x7018]==0x21&&f[v].x[0x6302]==op[p]&&f[v].x[0x6310]==8&&f[v].x[0x6311]==0&&f[v].x[0x6312]==port&&f[v].x[0x6313]==0x27);
                assert(memcmp(f[v].x+0x6300,f[v].x+0x342c,12)==0);
                assert(cb(&c[v])==0xdd9a&&bit_get(&c[v],0x0b));
            } else {
                steps+=call(&c[v],0xdd9a,0xd4c0,1,&f[v]);
                assert(f[v].x[0x7018]==0&&f[v].x[0x6313]==0x5a);
                assert(bit_get(&c[v],0x0b)&&bit_get(&c[v],0x0a)==(ie&1)&&bit_get(&c[v],0x09)==(ie>>1));
            }
        }
        compare(c,f);if(held)staged++;else strict++;
    }
    /* Actual response-copy routine and cleanup before unknown E8 restore.
       Completion flag/status bytes are injected independent fixtures. */
    for(unsigned b=0;b<2;b++)for(unsigned rb=0;rb<4;rb++)for(unsigned port=0;port<2;port++)
    for(unsigned status=0;status<256;status++) {
        fixture f[2]={0};w1_cpu c[2];
        for(unsigned v=0;v<2;v++) {
            init(&c[v],images[v]+0x10000+0x20000*b,&f[v],rb,0);
            bit_put(&c[v],0x0b,1);f[v].x[0x7098]=1;
            for(unsigned i=0;i<16;i++)f[v].x[0x6300+i]=(uint8_t)(i^status);
            f[v].x[0x630e]=(uint8_t)status;f[v].x[0x6312]=(uint8_t)port;
            uint8_t expected[16];memcpy(expected,f[v].x+0x6300,16);
            c[v].iram[0x6c]=0xb8;c[v].iram[0x6d]=0xd0;
            steps+=call(&c[v],0xb8d0,0xd72f,2,&f[v]);
            assert(memcmp(f[v].x+0x342c,expected,16)==0&&f[v].x[0x343c]==port);
            for(unsigned i=0;i<19;i++)assert(f[v].x[0x6300+i]==0);
            assert(f[v].x[0x7018]==0x21&&cb(&c[v])==0xb8d0&&bit_get(&c[v],0x0b));
        }
        compare(c,f);readback++;
    }
    /* No completion: actual polling branch. Completion: separate post-copy
       entry fixture, explicitly not a continuation across E8. */
    for(unsigned b=0;b<2;b++)for(unsigned rb=0;rb<4;rb++)for(unsigned status=0;status<256;status++)
    for(unsigned t=0;t<3;t++) {
        fixture f[2]={0};w1_cpu c[2];
        for(unsigned v=0;v<2;v++) {
            init(&c[v],images[v]+0x10000+0x20000*b,&f[v],rb,0);
            c[v].iram[0x6c]=0xb8;c[v].iram[0x6d]=0xd0;
            f[v].x[0x3414]=0x85;f[v].x[0x343a]=(uint8_t)status;f[v].x[0x7e2d]=(uint8_t)(t==1?0:5);
            steps+=call(&c[v],t==2?0xb8da:0xb8d0,0xeff0,0,&f[v]);
            if(t==0)assert(cb(&c[v])==0xb8d0&&f[v].x[0x3414]==0x85);
            else if(t==1)assert(cb(&c[v])==0xcbad&&f[v].x[0x3414]==0xa5);
            else if((status&0xe1)==0x40)assert(cb(&c[v])==0xd883&&f[v].x[0x3414]==0x85);
            else assert(cb(&c[v])==0xcbad&&f[v].x[0x3414]==0xc5);
        }
        compare(c,f);
        if(t==0)wait++;else if(t==1)timeout++;else if((status&0xe1)==0x40)good++;else error++;
    }
    /* Actual CBAD error cleanup; serial byte output alone stubbed.
       Existing queued pointers/count are not erased by this local function. */
    for(unsigned b=0;b<2;b++)for(unsigned rb=0;rb<4;rb++)for(unsigned port=0;port<2;port++)
    for(unsigned flags=0;flags<8;flags++)for(unsigned q=0;q<4;q++) {
        fixture f[2]={0};w1_cpu c[2];
        for(unsigned v=0;v<2;v++) {
            init(&c[v],images[v]+0x10000+0x20000*b,&f[v],rb,0);
            f[v].x[0x3513]=(uint8_t)port;f[v].x[0x6922]=0xff;
            for(unsigned i=0;i<6;i++)f[v].x[0x3424+i]=(uint8_t)(0xa0+i);
            c[v].iram[0x45]=(uint8_t)q;
            bit_put(&c[v],0x07,flags&1);bit_put(&c[v],0x10,(flags>>1)&1);bit_put(&c[v],0x7e,(flags>>2)&1);
            steps+=call(&c[v],0xcbad,0xeff0,0,&f[v]);
            assert(!bit_get(&c[v],0x07)&&!bit_get(&c[v],0x10)&&!bit_get(&c[v],0x7e)&&c[v].iram[0x34]==4);
            assert(cb(&c[v])==0xdf5d&&f[v].x[0x6922]==0xdf&&f[v].x[0x3513]==port);
            assert(c[v].iram[0x45]==q&&f[v].logs==2&&f[v].log[0]==0x66&&f[v].log[1]==0x73);
            for(unsigned i=0;i<6;i++)assert(f[v].x[0x3424+i]==0xa0+i);
            assert(f[v].n==2&&f[v].t[0].a==0x6922&&!f[v].t[0].w&&f[v].t[1].a==0x6922&&f[v].t[1].w);
        }
        compare(c,f);cleanup++;
    }
    printf("{\"staging_pairs\":%llu,\"strict_entry_trap_pairs\":%llu,\"response_copy_pairs\":%llu,\"poll_wait_pairs\":%llu,\"timeout_pairs\":%llu,\"status_accepted_pairs\":%llu,\"status_error_pairs\":%llu,\"cleanup_pairs\":%llu,\"instructions_both\":%llu}\n",staged,strict,readback,wait,timeout,good,error,cleanup,steps);
    return 0;
}
