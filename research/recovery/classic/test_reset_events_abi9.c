/* W2 original IRQ event producer and common recovery caller gates. ABI9 pinned.
 * Explicit entry fixtures; no autonomous hardware semantics. */
#include "cpu.h"
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
typedef struct {uint16_t a;uint8_t v,w;} event;
typedef struct {uint8_t x[65536];event t[256];unsigned n,logs;uint8_t log[128];} fixture;
static int allowed(uint16_t a) {
    return a==0||a==1||a==2||a==0xf||a==0x7e10||a==0x7e26||a==0x7e27||a==0x7ce0||
      a==0x7cd0||a==0x7cd4||a==0x7cfc||a==0x35b8||a==0x35bc||a==0x3403||
      a==0x7073||a==0x7018||a==0x7019||a==0x701a||a==0x701b||a==0x6920||
      (a>=0x632b&&a<=0x632f)||a==0x6348||(a>=0x6370&&a<=0x6387)||a==0x3422||a==0x3423||
      (a>=0x3424&&a<=0x3429)||a==0x3450||a==0x346c||a==0x34a0||
      (a>=0x350d&&a<=0x3513)||a==0x35b2||a==0x35b3||a==0x7034||a==0x7cdd||a==0x7cff;
}
static void rec(fixture *f,uint16_t a,uint8_t v,uint8_t w){assert(f->n<256);f->t[f->n++]=(event){a,v,w};}
static int rd(void *ctx,uint16_t a,uint8_t *v){fixture *f=ctx;if(!allowed(a))return -1;*v=f->x[a];rec(f,a,*v,0);return 0;}
static int wr(void *ctx,uint16_t a,uint8_t v){fixture *f=ctx;if(!allowed(a)||a==2)return -1;f->x[a]=v;rec(f,a,v,1);return 0;}
static void init(w1_cpu *c,const uint8_t *code,fixture *f,unsigned rb){
    emu_init(c,code,0xfff0);c->ctx=f;c->xread=rd;c->xwrite=wr;
    direct_put(c,0x81,0x6f);direct_put(c,0xd0,(uint8_t)(rb<<3));
}
static unsigned cb(w1_cpu *c){return ((unsigned)c->iram[0x6c]<<8)|c->iram[0x6d];}
static unsigned cb68(w1_cpu *c){return ((unsigned)c->iram[0x68]<<8)|c->iram[0x69];}
static unsigned slot(fixture *f,unsigned i){return ((unsigned)f->x[0x3424+2*i]<<8)|f->x[0x3425+2*i];}
static void putslot(fixture *f,unsigned i,unsigned v){f->x[0x3424+2*i]=(uint8_t)(v>>8);f->x[0x3425+2*i]=(uint8_t)v;}
static unsigned call(w1_cpu *c,uint16_t pc,fixture *f,unsigned irq){
    push_pc(c,0xeff0);c->pc=pc;unsigned n=0;struct emu_fault fault;
    while(c->pc!=0xeff0&&n<1000){
        if(c->pc==0xdcd9){assert(f->logs<128);f->log[f->logs++]=rn_get(c,7);c->pc=pop_pc(c);continue;}
        if(emu_step_mapped_queue(c,&fault,EMU_FLAT,irq,NULL,1,0,0,0)!=EMU_OK){
            fprintf(stderr,"trap %04x/%04x/%d\n",fault.pc,fault.address,fault.reason);exit(2);}n++;
    }
    assert(c->pc==0xeff0&&direct_get(c,0x81)==0x6f);return n;
}
static void compare(w1_cpu c[2],fixture f[2]){
    assert(c[0].pc==c[1].pc&&memcmp(c[0].iram,c[1].iram,256)==0&&memcmp(c[0].sfr,c[1].sfr,128)==0);
    assert(memcmp(f[0].x,f[1].x,65536)==0&&f[0].n==f[1].n&&f[0].logs==f[1].logs&&memcmp(f[0].log,f[1].log,f[0].logs)==0);
    for(unsigned i=0;i<f[0].n;i++)assert(f[0].t[i].a==f[1].t[i].a&&f[0].t[i].v==f[1].t[i].v&&f[0].t[i].w==f[1].t[i].w);
}
static void load(const char *p,uint8_t *b){FILE *f=fopen(p,"rb");assert(f);assert(fread(b,1,524288,f)==524288&&fgetc(f)==EOF);assert(fclose(f)==0);}
static void seed(w1_cpu *c,fixture *f,const uint8_t *code,unsigned rb){
    init(c,code,f,rb);c->iram[0x45]=3;putslot(f,0,0xd375);putslot(f,1,0xd349);putslot(f,2,0xc329);
    c->iram[0x34]=3;c->iram[0x47]=0x0e;c->iram[0x6c]=0xdf;c->iram[0x6d]=0x5d;
    c->iram[0x68]=0x12;c->iram[0x69]=0x34;
    f->x[0x3513]=1;f->x[0x3450]=2;f->x[0x34a0]=1;f->x[0x7cdd]=0x2a;
    for(unsigned i=0;i<3;i++){f->x[0x350d+i]=2;f->x[0x3510+i]=(uint8_t)(i+1);}
    f->x[0x7019]=0xff;f->x[0x632c]=0xa5;f->x[0x632f]=0xa5;f->x[0x6387]=0xa5;f->x[0x6348]=0xff;
}
static void check_reset(w1_cpu *c,fixture *f,unsigned target){
    assert(c->iram[0x45]==0&&c->iram[0x34]==0&&cb(c)==target&&bit_get(c,0x10));
    assert(f->x[0x3513]==0&&f->x[0x3450]==0&&f->x[0x34a0]==0&&f->x[0x7cdd]==0);
    for(unsigned i=0;i<3;i++)assert(slot(f,i)==0&&f->x[0x350d+i]==0&&f->x[0x3510+i]==0);
    assert(f->x[0x7019]==0x7f&&f->x[0x632c]==0&&f->x[0x632f]==0&&f->x[0x6387]==0);
    assert(f->x[0x6370]==0x94&&f->x[0x6371]==0x70&&f->x[0x6378]==0x94&&f->x[0x6379]==0x70);
    assert(f->x[0x637c]==0&&f->x[0x637d]==0x11&&f->x[0x6380]==0xff&&f->x[0x6381]==3&&f->x[0x632b]==0x80);
}
static void check_retained(w1_cpu *c,fixture *f){
    assert(c->iram[0x45]==3&&slot(f,0)==0xd375&&slot(f,1)==0xd349&&slot(f,2)==0xc329);
    assert(f->x[0x3513]==1&&f->x[0x350d]==2&&f->x[0x350e]==2&&f->x[0x3510]==1&&f->x[0x3511]==2);
    assert(f->x[0x7019]==0xff&&f->x[0x632c]==0xa5&&f->x[0x6387]==0xa5);
}
int main(int argc,char **argv){
    assert(argc==3);static uint8_t images[2][524288];load(argv[1],images[0]);load(argv[2],images[1]);
    unsigned long long events=0,steps=0,retry=0,retry_reset=0,ready=0,ready_reset=0,chain=0,chain_reset=0;
    for(unsigned b=0;b<2;b++)for(unsigned rb=0;rb<4;rb++)for(unsigned e=0;e<256;e++)
    for(unsigned payload=0;payload<4;payload++)for(unsigned previous=0;previous<2;previous++){
        fixture f[2]={0};w1_cpu c[2];
        for(unsigned v=0;v<2;v++){
            seed(&c[v],&f[v],images[v]+0x10000+0x20000*b,rb);
            f[v].x[0x7ce0]=(uint8_t)e;f[v].x[0x7cd0]=(uint8_t)payload;f[v].x[0x7cd4]=(uint8_t)payload;
            f[v].x[0x35b2]=0xa5;f[v].x[0x35b3]=previous?0xa0:0;
            f[v].x[0x35b8]=0x5a;f[v].x[0x35bc]=0x5a;f[v].x[0x7cfc]=(uint8_t)previous;
            steps+=call(&c[v],0x43,&f[v],1);
            unsigned expected=previous?0xa0:0;
            if(!(e&1)&&(e&16))expected|=(payload&1?2:1)|(payload&2?0:4);
            assert(f[v].x[0x35b3]==expected);
            assert(f[v].x[0x35b2]==((e&1)&&!payload?1:0xa5));
            assert(f[v].x[0x35b8]==(e&1?payload:0x5a));
            assert(f[v].x[0x35bc]==(!(e&1)&&(e&16)?payload:0x5a));
            assert(f[v].x[0x7ce0]==0&&bit_get(&c[v],0x7c)==previous&&bit_get(&c[v],0x75)==previous);
            check_retained(&c[v],&f[v]);
        }
        compare(c,f);events++;
    }
    const unsigned counts[]={0,3,4,5,254,255};
    for(unsigned b=0;b<2;b++)for(unsigned rb=0;rb<4;rb++)for(unsigned present=0;present<2;present++)
    for(unsigned wait=0;wait<2;wait++)for(unsigned count=0;count<6;count++)for(unsigned marker=0;marker<2;marker++){
        fixture f[2]={0};w1_cpu c[2];unsigned reset=!wait&&(present||counts[count]==4);
        for(unsigned v=0;v<2;v++){
            seed(&c[v],&f[v],images[v]+0x10000+0x20000*b,rb);
            f[v].x[2]=(uint8_t)(present?16:0);f[v].x[0x7e10]=(uint8_t)wait;
            f[v].x[0x7034]=(uint8_t)counts[count];f[v].x[0x346c]=(uint8_t)marker;
            steps+=call(&c[v],0x9616,&f[v],0);
            if(reset){
                check_reset(&c[v],&f[v],0x8618);
                assert(cb68(&c[v])==(present?(marker?0xcdf2:0xc6ac):0x917e));
                if(!present)assert(bit_get(&c[v],0x17)&&bit_get(&c[v],0x7f));
            }else{
                check_retained(&c[v],&f[v]);assert(cb68(&c[v])==(wait?0x1234:0xaa01));
                if(!wait)assert(f[v].x[0x7e10]==3);
            }
            assert(f[v].x[0x7034]==(uint8_t)(counts[count]+(!wait&&!present)));
        }
        compare(c,f);retry++;retry_reset+=reset;
    }
    for(unsigned b=0;b<2;b++)for(unsigned rb=0;rb<4;rb++)for(unsigned present=0;present<2;present++)
    for(unsigned mode=0;mode<4;mode++)for(unsigned count=0;count<4;count++)
    for(unsigned st=0;st<4;st++)for(unsigned flag=0;flag<2;flag++){
        fixture f[2]={0};w1_cpu c[2];
        for(unsigned v=0;v<2;v++){
            seed(&c[v],&f[v],images[v]+0x10000+0x20000*b,rb);
            f[v].x[2]=(uint8_t)(present?16:0);f[v].x[0x7cff]=(uint8_t)mode;f[v].x[0x34a0]=(uint8_t)count;
            f[v].x[0x7cfc]=(uint8_t)(st<<5);bit_put(&c[v],0x7f,flag);
            steps+=call(&c[v],0x917e,&f[v],0);
            if(present){check_reset(&c[v],&f[v],0xc177);assert(cb68(&c[v])==0xc6ac&&f[v].x[0x6348]==0xfe);}
            else{
                check_retained(&c[v],&f[v]);unsigned eligible=(mode==2&&count<3)||(mode==1&&count<2);
                unsigned active=(mode==2?(st&2):(st&1))!=0;
                assert(cb68(&c[v])==(eligible&&flag&&!active?0xaa50:0x1234));
            }
        }
        compare(c,f);ready++;ready_reset+=present;
    }
    for(unsigned b=0;b<2;b++)for(unsigned rb=0;rb<4;rb++)for(unsigned payload=0;payload<4;payload++)
    for(unsigned marker=0;marker<2;marker++)for(unsigned present=0;present<2;present++)for(unsigned held=0;held<2;held++){
        fixture f[2]={0};w1_cpu c[2];unsigned actual=(payload&1)&&(marker?!held:present);
        for(unsigned v=0;v<2;v++){
            seed(&c[v],&f[v],images[v]+0x10000+0x20000*b,rb);
            f[v].x[0x7ce0]=0x10;f[v].x[0x7cd4]=(uint8_t)payload;f[v].x[2]=(uint8_t)(present?16:0);
            f[v].x[0x346c]=(uint8_t)marker;f[v].x[0x7e26]=0xfa;bit_put(&c[v],0x72,held);
            steps+=call(&c[v],0x43,&f[v],1);steps+=call(&c[v],0x721d,&f[v],0);
            if(!(payload&1))assert(cb68(&c[v])==0xaa01);
            else if(marker){assert(cb68(&c[v])==0xc76c);steps+=call(&c[v],0xc76c,&f[v],0);}
            else{assert(cb68(&c[v])==0x917e);steps+=call(&c[v],0x917e,&f[v],0);}
            if(actual){check_reset(&c[v],&f[v],0xc177);assert(cb68(&c[v])==(marker?0xd2db:0xc6ac));}
            else check_retained(&c[v],&f[v]);
        }
        compare(c,f);chain++;chain_reset+=actual;
    }
    printf("{\"irq_event_pairs\":%llu,\"retry_pairs\":%llu,\"retry_reset_pairs\":%llu,\"ready_pairs\":%llu,\"ready_reset_pairs\":%llu,\"irq_to_callback_pairs\":%llu,\"irq_to_reset_pairs\":%llu,\"instructions_both\":%llu}\n",events,retry,retry_reset,ready,ready_reset,chain,chain_reset,steps);
    return 0;
}
