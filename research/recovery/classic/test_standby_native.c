/* Native W2 timer gate and scheduled ATA-command preparation. Offline only.
 * Serial logging DCD9 is an explicit stub; no peripheral completion is invented. */
#include "cpu.h"
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct {
    uint8_t x[65536];
    unsigned reads,writes,logs;
} fixture;
static int allowed(uint16_t a) {
    return a==2 || a==0x7e24 || a==0x7cdd || a==0x4c43 || a==0x4c44 ||
        (a>=0x4c6e&&a<=0x4c71) || (a>=0x350d&&a<=0x350f) ||
        (a>=0x3424&&a<=0x343d) || a==0x349c || a==0x3513 ||
        (a>=0x3f9e&&a<=0x3f9f) || a==0x7e2d;
}
static int rd(void *ctx,uint16_t a,uint8_t *v) {
    fixture *f=ctx;
    if(!allowed(a))return -1;
    *v=f->x[a];f->reads++;return 0;
}
static int wr(void *ctx,uint16_t a,uint8_t v) {
    fixture *f=ctx;
    if(!allowed(a)||a==2||a==0x4c43||(a>=0x4c6e&&a<=0x4c71))return -1;
    f->x[a]=v;f->writes++;return 0;
}
static void put32(uint8_t *p,uint32_t v) {
    for(unsigned i=0;i<4;i++)p[i]=(uint8_t)(v>>(24-8*i));
}
static uint32_t get32(const uint8_t *p) {
    return ((uint32_t)p[0]<<24)|((uint32_t)p[1]<<16)|((uint32_t)p[2]<<8)|p[3];
}
static void init(w1_cpu *c,const uint8_t *code,fixture *f,unsigned bank) {
    emu_init(c,code,0xfff0);c->ctx=f;c->xread=rd;c->xwrite=wr;
    direct_put(c,0x81,0x6f);direct_put(c,0xd0,(uint8_t)(bank<<3));
}
static unsigned run(w1_cpu *c,uint16_t pc,uint16_t end,fixture *f) {
    struct emu_fault fault;unsigned steps=0;c->pc=pc;
    while(c->pc!=end && steps<1000) {
        if(c->pc==0xdcd9) { /* serial-ready hardware is not modeled */
            f->logs++; c->pc=pop_pc(c);continue;
        }
        if(emu_step(c,&fault)!=EMU_OK) {
            fprintf(stderr,"trap pc=%04x addr=%04x reason=%d\n",fault.pc,fault.address,fault.reason);
            exit(2);
        }
        steps++;
    }
    assert(c->pc==end);return steps;
}
static unsigned call(w1_cpu *c,uint16_t pc,fixture *f) {
    const uint8_t sp=direct_get(c,0x81);push_pc(c,0xeff0);
    unsigned n=run(c,pc,0xeff0,f);assert(direct_get(c,0x81)==sp);return n;
}
static void load(const char *p,uint8_t *b) {
    FILE *f=fopen(p,"rb");assert(f);
    assert(fread(b,1,524288,f)==524288&&fgetc(f)==EOF);assert(fclose(f)==0);
}
int main(int argc,char **argv) {
    assert(argc==3);
    static uint8_t images[2][524288];
    load(argv[1],images[0]);load(argv[2],images[1]);
    static const uint32_t val[]={0,1,2,599,600,601,65535,65536,0xfffffffe,0xffffffff};
    unsigned long long cases=0,steps=0,expired=0,busy=0,below=0,blocked=0,logs=0,tail=0,route=0;
    for(unsigned b=0;b<2;b++)
    for(unsigned rb=0;rb<4;rb++)
    for(unsigned flags=0;flags<32;flags++)
    for(unsigned p=0;p<4;p++)
    for(unsigned i=0;i<sizeof val/sizeof val[0];i++)
    for(unsigned j=0;j<sizeof val/sizeof val[0];j++) {
        const unsigned enable=flags&1,link=(flags>>1)&1,armed=(flags>>2)&1,latch=(flags>>3)&1,occupied=(flags>>4)&1;
        const uint32_t next=val[i]+1,limit=val[j];
        const unsigned gate=enable&&link&&armed&&!latch, due=gate&&next>=limit;
        for(unsigned v=0;v<2;v++) {
            fixture f={0};w1_cpu c;
            init(&c,images[v]+0x10000+0x20000*b,&f,rb);
            bit_put(&c,0x1a,enable);bit_put(&c,0x1b,armed);bit_put(&c,0x10,occupied);
            c.iram[0x44]=(uint8_t)p;c.iram[0x35]=0x9a;c.iram[0x6c]=0x12;c.iram[0x6d]=0x34;
            put32(c.iram+0x3c,val[i]);put32(f.x+0x4c6e,limit);
            f.x[2]=link?0x10:0;f.x[0x7e24]=(uint8_t)latch;f.x[0x349c]=0xa5;
            f.x[0x7cdd]=0x5a;
            w1_cpu before=c;
            steps+=run(&c,0x6a99,0x6b37,&f);
            if(v||!gate) {
                assert(f.writes==0 && f.logs==0);
                assert(get32(c.iram+0x3c)==val[i] && bit_get(&c,0x1b)==armed);
                assert(c.iram[0x6c]==0x12&&c.iram[0x6d]==0x34&&bit_get(&c,0x10)==occupied);
                if(v||!enable) {
                    assert(f.reads==0);
                    assert(memcmp(c.iram,before.iram,sizeof c.iram)==0);
                    assert(memcmp(c.sfr,before.sfr,sizeof c.sfr)==0);
                }
                if(v&&due&&!occupied)blocked++;
            } else if(!due) {
                assert(get32(c.iram+0x3c)==next&&f.x[0x7e24]==1&&f.writes==1);
                assert(c.iram[0x6c]==0x12&&c.iram[0x6d]==0x34&&f.logs==0);
                below++;
            } else if(occupied) {
                assert(get32(c.iram+0x3c)==val[i]&&f.x[0x7e24]==0&&f.writes==2);
                assert(c.iram[0x6c]==0x12&&c.iram[0x6d]==0x34&&f.logs==0);
                busy++;
            } else {
                assert(c.iram[0x6c]==0xb8&&c.iram[0x6d]==0x2a&&bit_get(&c,0x10)==1);
                assert(get32(c.iram+0x3c)==0&&bit_get(&c,0x1b)==0&&f.x[0x349c]==0);
                assert(f.x[0x7e24]==1&&f.writes==p+3&&f.logs>0);
                for(unsigned n=0;n<3;n++)assert(f.x[0x350d+n]==(n<p?1:0));
                expired++;
            }
            logs+=f.logs;cases++;
        }
    }
    assert(expired==blocked&&expired>0);
    /* Unchanged common tail, including nonzero conditional call (93D5 exits at bit13). */
    for(unsigned b=0;b<2;b++)for(unsigned rb=0;rb<4;rb++)for(unsigned flag=0;flag<4;flag++) {
        fixture f[2]={0};w1_cpu c[2];
        for(unsigned v=0;v<2;v++) {
            init(&c[v],images[v]+0x10000+0x20000*b,&f[v],rb);
            bit_put(&c[v],0x00,flag&1);bit_put(&c[v],0x13,1);
            f[v].x[0x4c43]=(uint8_t)(flag>>1);f[v].x[0x4c44]=0xa5;
            steps+=call(&c[v],0x6b37,&f[v]);
            assert(f[v].reads==(flag&1)&&f[v].writes==(flag==3)&&f[v].logs==0);assert(f[v].x[0x4c44]==(flag==3?0:0xa5));tail++;
        }
        assert(memcmp(c[0].iram,c[1].iram,256)==0&&memcmp(c[0].sfr,c[1].sfr,128)==0);
    }
    /* Actual queue setup and taskfile preparation. No fake ATA completion:
     * each next entry is invoked explicitly, not a simulated transport transaction. */
    for(unsigned b=0;b<2;b++)for(unsigned rb=0;rb<4;rb++)for(unsigned port=0;port<2;port++)for(unsigned ready=0;ready<2;ready++) {
        for(unsigned v=0;v<2;v++) {
            fixture f={0};w1_cpu c;init(&c,images[v]+0x10000+0x20000*b,&f,rb);
            c.iram[0x44]=2;c.iram[0x4a]=0;c.iram[0x4b]=1;
            f.x[0x349c]=(uint8_t)port;
            steps+=call(&c,0xb82a,&f);
            assert(f.x[0x3513]==port&&f.x[0x349c]==port+1);
            assert(c.iram[0x6c]==0xd3&&c.iram[0x6d]==0x8b);
            assert(f.x[0x3424]==0xc3&&f.x[0x3425]==0x29&&f.x[0x3426]==0xbf&&f.x[0x3427]==0x2c);
            steps+=call(&c,0xd38b,&f);assert(f.x[0x342e]==0xe5&&f.x[0x7e2d]==5);
            /* Explicit fixture for the state after query: zero takes flush + standby route. */
            f.x[0x3f9e + port]=(uint8_t)ready;
            steps+=call(&c,0xbf2c,&f);
            if(!ready) {
                assert(c.iram[0x6c]==0xd3&&c.iram[0x6d]==0x49);
                assert(f.x[0x3424]==0xd3&&f.x[0x3425]==0x75&&f.x[0x3426]==0xd1&&f.x[0x3427]==0xb3);
                steps+=call(&c,0xd349,&f);assert(f.x[0x342e]==0xea&&f.x[0x7e2d]==0x2d);
            } else assert(c.iram[0x6c]==0xb8&&c.iram[0x6d]==0x2a);
            /* Direct explicit standby and idle prepare routines remain intact. */
            steps+=call(&c,0xd375,&f);assert(f.x[0x342e]==0xe0&&f.x[0x7e2d]==5);
            steps+=call(&c,0xd0a7,&f);assert(f.x[0x342e]==0xe1&&f.x[0x7e2d]==0x1e);
            route++;
        }
    }
    printf("{\"timer_cases\":%llu,\"stock_scheduled\":%llu,\"candidate_prevented\":%llu,\"stock_busy_deferrals\":%llu,\"stock_below_threshold\":%llu,\"tail_cases\":%llu,\"route_cases\":%llu,\"instructions\":%llu,\"serial_stub_calls\":%llu}\n",cases,expired,blocked,busy,below,tail,route,steps,logs);
    return 0;
}
