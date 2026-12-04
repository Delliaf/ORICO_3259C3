/* Fixed standby policy, all four MODE SENSE page controls.
 * Run actual W2 page builder on stock, R1, and R2.
 * Strict XDATA: only caller pointer, page buffer, and timer fields.
 * No host transfer, MODE SELECT acceptance or physical park claim. */
#include "cpu.h"
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
typedef struct {uint16_t a;uint8_t v,w;} event;
typedef struct {uint8_t x[65536];uint16_t page,ptr;event t[128];unsigned n;} fixture;
static int permitted(fixture *f,uint16_t a,unsigned w){
    if(a>=0x3523&&a<=0x3526)return 1;
    if(a==f->ptr||a==f->ptr+1)return 1;
    if(a>=f->page&&a<f->page+40)return 1;
    if(!w&&((a>=0x4c6d&&a<=0x4c71)||a==0x4e06||(a>=0x4e0a&&a<=0x4e0d)))return 1;
    return 0;
}
static void rec(fixture *f,uint16_t a,uint8_t v,uint8_t w){
    assert(f->n<128);f->t[f->n++]=(event){a,v,w};
}
static int rd(void *ctx,uint16_t a,uint8_t *v){
    fixture *f=ctx;if(!permitted(f,a,0))return -1;*v=f->x[a];rec(f,a,*v,0);return 0;
}
static int wr(void *ctx,uint16_t a,uint8_t v){
    fixture *f=ctx;if(!permitted(f,a,1))return -1;f->x[a]=v;rec(f,a,v,1);return 0;
}
static void put32(uint8_t *p,uint32_t v){p[0]=(uint8_t)(v>>24);p[1]=(uint8_t)(v>>16);p[2]=(uint8_t)(v>>8);p[3]=(uint8_t)v;}
static unsigned run(w1_cpu *c,unsigned pc){
    struct emu_fault fault;unsigned n=0;c->pc=(uint16_t)pc;push_pc(c,0xeff0);
    while(c->pc!=0xeff0&&n<1000){
        if(emu_step_mapped_ie(c,&fault,EMU_DUAL_DPTR_EXPERIMENTAL,0,NULL,1)!=EMU_OK){
            fprintf(stderr,"trap pc=%04x addr=%04x reason=%d\n",fault.pc,fault.address,fault.reason);exit(2);
        }n++;
    }
    assert(c->pc==0xeff0&&direct_get(c,0x81)==0x6f);return n;
}
static void load(const char *p,uint8_t *b){
    FILE *f=fopen(p,"rb");assert(f);assert(fread(b,1,524288,f)==524288&&fgetc(f)==EOF);assert(fclose(f)==0);
}
int main(int argc,char **argv){
    assert(argc==4);
    static uint8_t images[3][524288];
    for(unsigned i=0;i<3;i++)load(argv[i+1],images[i]);
    const uint32_t timers[]={0,1,600,18000,0x12345678,0xffffffff};
    const unsigned pages[]={0,0x40,0x80,0xc0,1,0xff};
    unsigned long long cases=0,current=0,changed=0,other=0,steps=0;
    for(unsigned b=0;b<2;b++)for(unsigned rb=0;rb<4;rb++)
    for(unsigned p=0;p<6;p++)for(unsigned fl=0;fl<256;fl++)
    for(unsigned t=0;t<6;t++)for(unsigned ie=0;ie<2;ie++){
        fixture f[3]={0};w1_cpu c[3];unsigned page=ie?0x3bf7:0x3a00;
        uint32_t timer=timers[t],saved=timers[5-t];
        for(unsigned v=0;v<3;v++){
            f[v].page=(uint16_t)page;f[v].ptr=0x3521;
            memset(f[v].x+page,0xa5,40);
            f[v].x[0x3521]=(uint8_t)(page>>8);f[v].x[0x3522]=(uint8_t)page;
            f[v].x[0x4c6d]=(uint8_t)fl;f[v].x[0x4e06]=(uint8_t)(fl^0xff);
            put32(f[v].x+0x4c6e,timer);put32(f[v].x+0x4e0a,saved);
            emu_init(&c[v],images[v]+0x10000+b*0x20000,0xfff0);
            c[v].ctx=&f[v];c[v].xread=rd;c[v].xwrite=wr;
            direct_put(&c[v],0x81,0x6f);direct_put(&c[v],0xd0,(uint8_t)(rb<<3));
            direct_put(&c[v],0xa8,(uint8_t)(ie?0x80:0));
            rn_put(&c[v],6,0x35);rn_put(&c[v],7,0x21);rn_put(&c[v],5,(uint8_t)pages[p]);
            steps+=run(&c[v],0x3dca);
            assert(f[v].x[page]==0x9a&&f[v].x[page+1]==0x26);
            assert(f[v].x[0x3521]==(uint8_t)((page+40)>>8)&&f[v].x[0x3522]==(uint8_t)(page+40));
            assert(f[v].x[0x4c6d]==fl&&f[v].x[0x4e06]==(uint8_t)(fl^0xff));
            if(p==0){
                assert(f[v].x[page+3]==(v?0:fl&1));
                uint8_t expected[4];put32(expected,timer);assert(!memcmp(f[v].x+page+8,expected,4));
            } else if(p==1||p==2||p==3) {
                unsigned expected=p==3?((fl^0xff)&1):1;
                assert(f[v].x[page+3]==(v==2?0:expected));
            }
        }
        if(p==0)f[1].x[page+3]=f[0].x[page+3];
        assert(!memcmp(f[0].x,f[1].x,65536)&&!memcmp(c[0].iram,c[1].iram,256)&&!memcmp(c[0].sfr,c[1].sfr,128));
        assert(f[0].n==f[1].n&&f[0].n==f[2].n);
        for(unsigned j=0;j<f[0].n;j++){
            event a=f[0].t[j],b1=f[1].t[j],d=f[2].t[j];
            assert(a.a==b1.a&&a.w==b1.w);
            if(p==0&&a.w&&a.a==page+3)assert(b1.v==0);else assert(a.v==b1.v);
            assert(a.a==d.a&&a.w==d.w);
            if(p<4&&a.w&&a.a==page+3)assert(d.v==0);
            else assert(a.v==d.v);
        }
        if(p<4){assert(f[2].x[page+3]==0);f[2].x[page+3]=f[0].x[page+3];current++;changed+=f[0].x[page+3]!=0;}
        else other++;
        assert(!memcmp(f[0].x,f[2].x,65536));
        /* Final CPU equal after common tail; no other output bytes may change. */
        assert(!memcmp(c[0].iram,c[2].iram,256)&&!memcmp(c[0].sfr,c[2].sfr,128));
        cases++;
    }
    printf("{\"triples\":%llu,\"standard_page_pairs\":%llu,\"standard_flag_corrected\":%llu,\"other_modes\":%llu,\"instructions\":%llu}\n",cases,current,changed,other,steps);
    return 0;
}
