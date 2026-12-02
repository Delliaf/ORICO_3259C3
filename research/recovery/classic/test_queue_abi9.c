/* W2 three-entry continuation stack and recovery boundaries. ABI9 pinned.
 * Explicit entry fixtures; no invented event sequencing or hardware completion. */
#include "cpu.h"
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
typedef struct {uint16_t a;uint8_t v,w;} event;
typedef struct {uint8_t x[65536];event t[256];unsigned n,logs;uint8_t log[128];} fixture;
static int allowed(uint16_t a) {
    return a==0x3463||a==0x4ff8||a==0x4ff9||a==0x7054||a==0x7058||a==0x7c04||a==0x7ce1||a==0x7e26||(a>=0x7cd8&&a<=0x7cdf)||a==2||(a>=0x3424&&a<=0x3429)||a==0x3450||a==0x346c||a==0x349c||
        a==0x34a0||(a>=0x350d&&a<=0x3513)||a==0x35b2||a==0x35b3||
        a==0x6922||a==0x7034||a==0x7cdd||a==0x7cfd||a==0x7cff;
}
static void rec(fixture *f,uint16_t a,uint8_t v,uint8_t w) {assert(f->n<256);f->t[f->n++]=(event){a,v,w};}
static int rd(void *ctx,uint16_t a,uint8_t *v) {fixture *f=ctx;if(!allowed(a))return -1;*v=f->x[a];rec(f,a,*v,0);return 0;}
static int wr(void *ctx,uint16_t a,uint8_t v) {fixture *f=ctx;if(!allowed(a)||a==2)return -1;f->x[a]=v;rec(f,a,v,1);return 0;}
static void init(w1_cpu *c,const uint8_t *code,fixture *f,unsigned rb) {
    emu_init(c,code,0xfff0);c->ctx=f;c->xread=rd;c->xwrite=wr;
    direct_put(c,0x81,0x6f);direct_put(c,0xd0,(uint8_t)(rb<<3));
}
static unsigned cb(w1_cpu *c) {return ((unsigned)c->iram[0x6c]<<8)|c->iram[0x6d];}
static unsigned slot(fixture *f,unsigned i) {return ((unsigned)f->x[0x3424+2*i]<<8)|f->x[0x3425+2*i];}
static void putslot(fixture *f,unsigned i,unsigned v) {f->x[0x3424+2*i]=(uint8_t)(v>>8);f->x[0x3425+2*i]=(uint8_t)v;}
static unsigned call(w1_cpu *c,uint16_t pc,fixture *f) {
    push_pc(c,0xeff0);c->pc=pc;unsigned n=0;struct emu_fault fault;
    while(c->pc!=0xeff0&&n<1000) {
        if(c->pc==0xdcd9) {assert(f->logs<128);f->log[f->logs++]=rn_get(c,7);c->pc=pop_pc(c);continue;}
        if(emu_step_mapped_queue(c,&fault,EMU_FLAT,0,NULL,1,0,0,0)!=EMU_OK) {fprintf(stderr,"trap %04x/%04x/%d\n",fault.pc,fault.address,fault.reason);exit(2);}n++;
    }
    assert(c->pc==0xeff0&&direct_get(c,0x81)==0x6f);return n;
}
static void compare(w1_cpu c[2],fixture f[2]) {
    assert(c[0].pc==c[1].pc&&memcmp(c[0].iram,c[1].iram,256)==0&&memcmp(c[0].sfr,c[1].sfr,128)==0);
    assert(memcmp(f[0].x,f[1].x,65536)==0&&f[0].n==f[1].n&&f[0].logs==f[1].logs&&memcmp(f[0].log,f[1].log,f[0].logs)==0);
    for(unsigned i=0;i<f[0].n;i++)assert(f[0].t[i].a==f[1].t[i].a&&f[0].t[i].v==f[1].t[i].v&&f[0].t[i].w==f[1].t[i].w);
}
static void load(const char *p,uint8_t *b) {FILE *f=fopen(p,"rb");assert(f);assert(fread(b,1,524288,f)==524288&&fgetc(f)==EOF);assert(fclose(f)==0);}
int main(int argc,char **argv) {
    assert(argc==3);static uint8_t images[2][524288];load(argv[1],images[0]);load(argv[2],images[1]);
    const unsigned ptr[]={0xd375,0xd349,0xc329,0xbf2c,0xd38b,0xb748,0xba4c,0xdf5d};
    unsigned long long stack=0,overflow=0,reset=0,newop=0,stale=0,detach=0,initialized_detach=0,steps=0;
    for(unsigned b=0;b<2;b++)for(unsigned rb=0;rb<4;rb++)for(unsigned seed=0;seed<8;seed++)
    for(unsigned depth=0;depth<6;depth++) {
        fixture f[2]={0};w1_cpu c[2];
        for(unsigned v=0;v<2;v++) {
            init(&c[v],images[v]+0x10000+0x20000*b,&f[v],rb);
            c[v].iram[0x45]=0xff;for(unsigned i=0;i<3;i++)putslot(&f[v],i,0xffff);
            steps+=call(&c[v],0xd695,&f[v]);assert(c[v].iram[0x45]==0);
            for(unsigned i=0;i<3;i++)assert(slot(&f[v],i)==0);
            unsigned model[3]={0},count=0;
            for(unsigned i=0;i<depth;i++) {
                unsigned p=ptr[(seed+i)%8];rn_put(&c[v],6,(uint8_t)(p>>8));rn_put(&c[v],7,(uint8_t)p);
                steps+=call(&c[v],0xbe41,&f[v]);model[2]=model[1];model[1]=model[0];model[0]=p;if(count<3)count++;
                assert(c[v].iram[0x45]==count);
                for(unsigned j=0;j<3;j++)assert(slot(&f[v],j)==model[j]);
            }
            bit_put(&c[v],0x10,1);
            while(count) {
                steps+=call(&c[v],0xd883,&f[v]);assert(cb(&c[v])==model[0]&&bit_get(&c[v],0x10));
                model[0]=model[1];model[1]=model[2];model[2]=0;count--;
                assert(c[v].iram[0x45]==count);for(unsigned j=0;j<3;j++)assert(slot(&f[v],j)==model[j]);
            }
            steps+=call(&c[v],0xd883,&f[v]);assert(cb(&c[v])==0xdf5c&&!bit_get(&c[v],0x10));
        }
        compare(c,f);stack++;if(depth>3)overflow++;
    }
    /* Actual CBAD followed by explicit new-operation or reconnect entry.
       Do not treat caller entry as proven hardware event transition. */
    for(unsigned b=0;b<2;b++)for(unsigned rb=0;rb<4;rb++)for(unsigned q=0;q<4;q++)
    for(unsigned port=0;port<2;port++)for(unsigned route=0;route<5;route++) {
        fixture f[2]={0};w1_cpu c[2];
        for(unsigned v=0;v<2;v++) {
            init(&c[v],images[v]+0x10000+0x20000*b,&f[v],rb);
            c[v].iram[0x45]=(uint8_t)q;c[v].iram[0x43]=(uint8_t)(port^1);
            c[v].iram[0x44]=2;c[v].iram[0x4a]=1;c[v].iram[0x4b]=0;
            f[v].x[0x3513]=(uint8_t)port;f[v].x[0x349c]=(uint8_t)port;f[v].x[0x6922]=0xff;
            f[v].x[0x3450]=2;f[v].x[0x34a0]=2;f[v].x[0x7cdd]=0x2a;
            for(unsigned i=0;i<3;i++) {putslot(&f[v],i,i<q?ptr[i]:0);f[v].x[0x350d+i]=2;f[v].x[0x3510+i]=(uint8_t)(i+1);}
            bit_put(&c[v],0x10,1);
            steps+=call(&c[v],0xcbad,&f[v]);
            assert(cb(&c[v])==0xdf5d&&c[v].iram[0x45]==q&&!bit_get(&c[v],0x10));
            steps+=call(&c[v],0xdf5d,&f[v]);assert(c[v].iram[0x45]==q);
            const unsigned entries[]={0xdb95,0xdba1,0xcd06,0xcce8,0xb82a};
            steps+=call(&c[v],(uint16_t)entries[route],&f[v]);
            if(route<2) {
                assert(c[v].iram[0x45]==0&&cb(&c[v])==(route?0xc177:0x8618)&&bit_get(&c[v],0x10));
                assert(f[v].x[0x3513]==0&&f[v].x[0x3450]==0&&f[v].x[0x34a0]==0&&f[v].x[0x7cdd]==0);
                for(unsigned i=0;i<3;i++)assert(slot(&f[v],i)==0&&f[v].x[0x350d+i]==0&&f[v].x[0x3510+i]==0);
            } else {
                assert(c[v].iram[0x45]==2&&cb(&c[v])==0xd38b&&f[v].x[0x3513]==(port^1));
                assert(slot(&f[v],0)==0xc329&&slot(&f[v],1)==(route==2?0xba4c:route==3?0xb748:0xbf2c)&&slot(&f[v],2)==0);
                assert(f[v].x[0x350d]==2&&f[v].x[0x350e]==2);
            }
        }
        compare(c,f);if(route<2)reset++;else newop++;
    }
    /* Proven software callback sequence from DB95 through 8618 and 7F5D.
       Only the event-ready byte is explicitly injected; no physical event model.
       This is a counter-control for the synthetic stale-callback cases below. */
    for(unsigned b=0;b<2;b++)for(unsigned rb=0;rb<4;rb++)for(unsigned q=0;q<4;q++)
    for(unsigned mode=0;mode<4;mode++)for(unsigned status=0;status<2;status++) {
        fixture f[2]={0};w1_cpu c[2];
        for(unsigned v=0;v<2;v++) {
            init(&c[v],images[v]+0x10000+0x20000*b,&f[v],rb);
            c[v].iram[0x45]=(uint8_t)q;f[v].x[0x3513]=1;f[v].x[0x6922]=0xff;
            for(unsigned i=0;i<3;i++)putslot(&f[v],i,i<q?ptr[i]:0);
            steps+=call(&c[v],0xcbad,&f[v]);steps+=call(&c[v],0xdb95,&f[v]);
            assert(cb(&c[v])==0x8618&&c[v].iram[0x45]==0);
            f[v].x[0x7cff]=(uint8_t)mode;f[v].x[0x7058]=(uint8_t)(status?16:0);
            f[v].x[0x4ff9]=0xa5;
            steps+=call(&c[v],0x8618,&f[v]);
            assert(cb(&c[v])==0x7f5d&&f[v].x[0x7e26]==0xfa&&f[v].x[0x7ce1]==1);
            assert(f[v].x[0x3463]==(status?0x50:0x51)&&c[v].iram[0x45]==0);
            f[v].x[0x35b2]=1; /* explicit event-ready fixture */
            steps+=call(&c[v],0x7f5d,&f[v]);
            assert(cb(&c[v])==0xd883&&c[v].iram[0x45]==0);
            steps+=call(&c[v],0xd883,&f[v]);
            assert(cb(&c[v])==0xdf5c&&!bit_get(&c[v],0x10));
            for(unsigned i=0;i<3;i++)assert(slot(&f[v],i)==0);
        }
        compare(c,f);initialized_detach++;
    }
    /* Explicit counterexample only: if a caller violates the reset precondition
       B82A exhausted index or 7F5D disconnect branch can select old callbacks.
       No evidence that this synthetic state is reachable after CBAD in production. */
    for(unsigned b=0;b<2;b++)for(unsigned rb=0;rb<4;rb++)for(unsigned q=0;q<4;q++)
    for(unsigned route=0;route<2;route++)for(unsigned port=0;port<2;port++) {
        fixture f[2]={0};w1_cpu c[2];
        for(unsigned v=0;v<2;v++) {
            init(&c[v],images[v]+0x10000+0x20000*b,&f[v],rb);
            c[v].iram[0x45]=(uint8_t)q;c[v].iram[0x44]=2;
            f[v].x[0x349c]=2;f[v].x[0x3513]=(uint8_t)port;f[v].x[0x6922]=0xff;
            for(unsigned i=0;i<3;i++)putslot(&f[v],i,i<q?ptr[i]:0);
            steps+=call(&c[v],0xcbad,&f[v]);
            if(route) {f[v].x[0x35b2]=1;f[v].x[0x7cff]=2;f[v].x[0x7cfd]=0xff;steps+=call(&c[v],0x7f5d,&f[v]);assert(f[v].x[0x7cfd]==0xe1&&f[v].x[0x35b2]==0);}
            else steps+=call(&c[v],0xb82a,&f[v]);
            assert(cb(&c[v])==0xd883&&c[v].iram[0x45]==q);
            steps+=call(&c[v],0xd883,&f[v]);
            assert(cb(&c[v])==(q?ptr[0]:0xdf5c)&&c[v].iram[0x45]==(q?q-1:0));
        }
        compare(c,f);if(route)detach++;if(q)stale++;
    }
    printf("{\"stack_pairs\":%llu,\"overflow_pairs\":%llu,\"reconnect_reset_pairs\":%llu,\"new_operation_pairs\":%llu,\"synthetic_stale_callback_pairs\":%llu,\"synthetic_detach_branch_pairs\":%llu,\"initialized_detach_pairs\":%llu,\"instructions_both\":%llu}\n",stack,overflow,reset,newop,stale,detach,initialized_detach,steps);
    return 0;
}
