/* EXP02 parking-preservation gate. Original code vs actual packed candidate.
 * Only DCD9 serial output is stubbed. No SATA completion or physical park assumed. */
#include "cpu.h"
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct { uint16_t a; uint8_t v,w; } event;
typedef struct { uint8_t x[65536]; event trace[512]; unsigned n,logs; uint8_t log[256]; } fixture;
static int allowed(uint16_t a) {
    return a<=2 || (a>=0x000c&&a<=0x000f) ||
        (a>=0x3422&&a<=0x343d) || (a>=0x3508&&a<=0x350f) ||
        a==0x3513 || (a>=0x35df&&a<=0x35e4) ||
        (a>=0x3f9e&&a<=0x3fa0) || (a>=0x5004&&a<=0x5007) ||
        a==0x5082 || a==0x7072 || a==0x70f3 || a==0x7cdd ||
        a==0x7e24 || a==0x7e27 || a==0x7e2d;
}
static void record(fixture *f,uint16_t a,uint8_t v,uint8_t w) {
    assert(f->n<512);f->trace[f->n++]=(event){a,v,w};
}
static int rd(void *ctx,uint16_t a,uint8_t *v) {
    fixture *f=ctx;if(!allowed(a))return -1;*v=f->x[a];record(f,a,*v,0);return 0;
}
static int wr(void *ctx,uint16_t a,uint8_t v) {
    fixture *f=ctx;if(!allowed(a)||a==2)return -1;f->x[a]=v;record(f,a,v,1);return 0;
}
static void init(w1_cpu *c,const uint8_t *code,fixture *f,unsigned rb) {
    emu_init(c,code,0xfff0);c->ctx=f;c->xread=rd;c->xwrite=wr;
    direct_put(c,0x81,0x6f);direct_put(c,0xd0,(uint8_t)(rb<<3));
}
static unsigned run(w1_cpu *c,uint16_t start,uint16_t stop,fixture *f) {
    c->pc=start;unsigned n=0;
    while(c->pc!=stop&&n<2000) {
        if(c->pc==0xdcd9) {
            assert(f->logs<sizeof f->log);f->log[f->logs++]=rn_get(c,7);
            c->pc=pop_pc(c);continue;
        }
        struct emu_fault fault;
        if(emu_step(c,&fault)!=EMU_OK) {
            fprintf(stderr,"trap pc=%04x addr=%04x reason=%d\n",fault.pc,fault.address,fault.reason);exit(2);
        }
        n++;
    }
    assert(c->pc==stop);return n;
}
static unsigned call(w1_cpu *c,uint16_t pc,fixture *f) {
    const uint8_t sp=direct_get(c,0x81);
    push_pc(c,0xeff0);unsigned n=run(c,pc,0xeff0,f);assert(direct_get(c,0x81)==sp);return n;
}
static unsigned cb(const w1_cpu *c,unsigned p) { return ((unsigned)c->iram[p]<<8)|c->iram[p+1]; }
static void compare(const w1_cpu c[2],const fixture f[2]) {
    assert(c[0].pc==c[1].pc&&memcmp(c[0].iram,c[1].iram,256)==0&&memcmp(c[0].sfr,c[1].sfr,128)==0);
    assert(memcmp(f[0].x,f[1].x,65536)==0&&f[0].n==f[1].n&&f[0].logs==f[1].logs);
    assert(memcmp(f[0].log,f[1].log,f[0].logs)==0);
    for(unsigned i=0;i<f[0].n;i++) {
        assert(f[0].trace[i].a==f[1].trace[i].a&&f[0].trace[i].v==f[1].trace[i].v&&f[0].trace[i].w==f[1].trace[i].w);
    }
}
static void load(const char *p,uint8_t *b) {
    FILE *f=fopen(p,"rb");assert(f);assert(fread(b,1,524288,f)==524288&&fgetc(f)==EOF);assert(fclose(f)==0);
}
int main(int argc,char **argv) {
    assert(argc==3);static uint8_t images[2][524288];
    load(argv[1],images[0]);load(argv[2],images[1]);
    unsigned long long debounce=0,loss=0,attach=0,hold=0,deferral=0,resume=0,stop=0,queued=0,steps=0,timer=0;
    for(unsigned b=0;b<2;b++)for(unsigned rb=0;rb<4;rb++)
    for(unsigned status=0;status<256;status++)
    for(unsigned dt=0;dt<4;dt++)for(unsigned seed=0;seed<2;seed++) {
        fixture f[2]={0};w1_cpu c[2];
        unsigned dts[]={0,1,3,255};
        for(unsigned v=0;v<2;v++) {
            init(&c[v],images[v]+0x10000+0x20000*b,&f[v],rb);
            f[v].x[2]=(uint8_t)status;f[v].x[0x7e27]=(uint8_t)dts[dt];
            f[v].x[1]=seed?0xff:0;f[v].x[0x5082]=seed?0xa5:0x5a;
            f[v].x[0x7072]=seed?0xaa:0x55;f[v].x[0x70f3]=seed?0xff:0;
            f[v].x[0x3422]=0xa5;f[v].x[0x3423]=0x5a;
            c[v].iram[0x68]=0x12;c[v].iram[0x69]=0x34;bit_put(&c[v],0x15,1);
            steps+=call(&c[v],0xb899,&f[v]);
            unsigned present=(status&16)!=0;
            assert(bit_get(&c[v],0x07)==!present);
            if(present) { assert(cb(&c[v],0x68)==0xd2db&&f[v].logs>0); }
            else if(dt) { assert(cb(&c[v],0x68)==0x1234&&f[v].n==2&&f[v].logs==0); }
            else {
                assert(cb(&c[v],0x68)==0xd53f&&f[v].logs==0);
                assert(!bit_get(&c[v],0x15)&&f[v].x[0x3422]==0&&f[v].x[0x3423]==0);
                assert(f[v].x[1]==(seed?0xfb:0)&&f[v].x[0x70f3]==(seed?0xff:0x40));
                assert(f[v].x[0x5082]==(((seed?0xa5:0x5a)|0x40u)&0xefu));
                assert(f[v].x[0x7072]==((seed?0xaa:0x55)|3u));
                for(unsigned n=0;n<4;n++)assert(f[v].x[0xc+n]==0xff&&f[v].x[0x5004+n]==0xff);
            }
        }
        compare(c,f);debounce++;
        if(status&16)attach++;else if(dt)hold++;else loss++;
    }
    /* Cable-loss callback waits for busy bit, otherwise goes to unmodeled E8/IRQ path.
       No fake return from DF21 or hardware shutdown. */
    for(unsigned b=0;b<2;b++)for(unsigned rb=0;rb<4;rb++)for(unsigned busy=0;busy<2;busy++) {
        fixture f[2]={0};w1_cpu c[2];
        for(unsigned v=0;v<2;v++) {
            init(&c[v],images[v]+0x10000+0x20000*b,&f[v],rb);
            bit_put(&c[v],0x10,busy);
            if(busy)steps+=call(&c[v],0xd53f,&f[v]);
            else {push_pc(&c[v],0xeff0);steps+=run(&c[v],0xd53f,0xdf21,&f[v]);assert(direct_get(&c[v],0x81)==0x73);}
            assert(f[v].n==0&&f[v].logs==0);
        }
        compare(c,f);deferral++;
    }
    for(unsigned b=0;b<2;b++)for(unsigned rb=0;rb<4;rb++)for(unsigned pending=0;pending<2;pending++)
    for(unsigned h=0;h<256;h++) {
        fixture f[2]={0};w1_cpu c[2];
        for(unsigned v=0;v<2;v++) {
            init(&c[v],images[v]+0x10000+0x20000*b,&f[v],rb);
            bit_put(&c[v],0x15,pending);f[v].x[0x3422]=(uint8_t)h;f[v].x[0x3423]=(uint8_t)(h^0xff);
            steps+=call(&c[v],0xd2db,&f[v]);
            assert(cb(&c[v],0x68)==(pending?((h<<8)|(h^0xff)):0xbb21));
            assert(!bit_get(&c[v],0x15)&&f[v].logs==1&&f[v].log[0]==(pending?0x24:0x40));
        }
        compare(c,f);resume++;
    }
    /* VBUS-absent (bit4 clear): stock timer does not reach scheduling body either. */
    for(unsigned b=0;b<2;b++)for(unsigned rb=0;rb<4;rb++)for(unsigned flags=0;flags<8;flags++)for(unsigned status=0;status<256;status++) {
        if(status&16)continue;
        for(unsigned v=0;v<2;v++) {
            fixture f={0};w1_cpu c;init(&c,images[v]+0x10000+0x20000*b,&f,rb);
            f.x[2]=(uint8_t)status;f.x[0x7e24]=0;bit_put(&c,0x1a,flags&1);bit_put(&c,0x1b,(flags>>1)&1);
            bit_put(&c,0x10,(flags>>2)&1);c.iram[0x6c]=0xd5;c.iram[0x6d]=0x3f;
            memset(c.iram+0x3c,0xa5,4);
            steps+=run(&c,0x6a99,0x6b37,&f);
            assert(cb(&c,0x6c)==0xd53f&&c.iram[0x3c]==0xa5&&c.iram[0x3f]==0xa5&&f.logs==0);
            assert(f.n==(v==0&&(flags&1)?1u:0u));if(f.n)assert(f.trace[0].a==2&&!f.trace[0].w);
        }
        timer++;
    }
    /* Explicit START STOP UNIT with START=0, accepted local fields; command dispatcher
       at 48EA is covered separately below by exact signature in Python.
       Execute actual 33D2 body, then the actual queued callbacks to preparation.
       These are explicit invocation fixtures, not a physical ATA completion. */
    for(unsigned b=0;b<2;b++)for(unsigned rb=0;rb<4;rb++)for(unsigned port=0;port<2;port++)
    for(unsigned immediate=0;immediate<2;immediate++)for(unsigned enable=0;enable<2;enable++)
    for(unsigned query=0;query<2;query++) {
        fixture f[2]={0};w1_cpu c[2];
        for(unsigned v=0;v<2;v++) {
            init(&c[v],images[v]+0x10000+0x20000*b,&f[v],rb);
            c[v].iram[0x43]=(uint8_t)port;bit_put(&c[v],0x1a,enable);bit_put(&c[v],0x1b,1);
            f[v].x[0x350d+port]=2;f[v].x[0x350d+(port^1)]=2;
            f[v].x[0x35df]=0x1b;f[v].x[0x35e0]=(uint8_t)immediate;f[v].x[0x35e3]=0;
            steps+=call(&c[v],0x33d2,&f[v]);
            assert(f[v].x[0x350d+port]==0&&f[v].x[0x350d+(port^1)]==2);
            assert(cb(&c[v],0x6c)==0xcd06&&bit_get(&c[v],0x10));
            assert(c[v].iram[0x46]==(immediate?0:0xb));
            steps+=call(&c[v],0xcd06,&f[v]);
            assert(f[v].x[0x3513]==port&&cb(&c[v],0x6c)==0xd38b&&c[v].iram[0x45]==2);
            steps+=call(&c[v],0xd38b,&f[v]);assert(f[v].x[0x342e]==0xe5&&f[v].x[0x7e2d]==5);
            /* Explicitly injected response byte, not hardware completion. */
            f[v].x[0x342c]=(uint8_t)query;
            steps+=call(&c[v],0xc329,&f[v]);assert(f[v].x[0x3f9e + port]==!query);
            steps+=call(&c[v],0xba4c,&f[v]);
            if(query) {
                assert(cb(&c[v],0x6c)==0xd349&&c[v].iram[0x45]==3);
                steps+=call(&c[v],0xd349,&f[v]);assert(f[v].x[0x342e]==0xea&&f[v].x[0x7e2d]==0x2d);
                steps+=call(&c[v],0xd883,&f[v]);assert(cb(&c[v],0x6c)==0xd375&&c[v].iram[0x45]==2);
                steps+=call(&c[v],0xd375,&f[v]);assert(f[v].x[0x342e]==0xe0&&f[v].x[0x7e2d]==5);
            } else assert(cb(&c[v],0x6c)==0xd883);
        }
        compare(c,f);stop++;queued+=query;
    }
    printf("{\"debounce_pairs\":%llu,\"loss_pairs\":%llu,\"attach_pairs\":%llu,\"hold_pairs\":%llu,\"loss_busy_or_boundary_pairs\":%llu,\"resume_pairs\":%llu,\"absent_timer_pairs\":%llu,\"explicit_stop_pairs\":%llu,\"flush_then_standby_preparation_pairs\":%llu,\"instructions_both\":%llu}\n",debounce,loss,attach,hold,deferral,resume,timer,stop,queued,steps);
    return 0;
}
