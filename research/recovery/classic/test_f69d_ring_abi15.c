/* W05: F69D and EC1A through original W1b0 scheduler, ABI15.
 * Explicit external observations are counted, never inferred hardware ticks.
 * Only TX logger is stubbed. Stop before actual reset entry. */
#include "cpu.h"
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
typedef struct {uint8_t x[65536];unsigned n,logs,fwrites;uint8_t fv[16];} fixture;
static int ok(unsigned a){return (a>=0xe7d9&&a<=0xe7de)||(a>=0xec1a&&a<=0xec1f)||
 a==0xf69d||a==0xf69f||a==0xe7c2||a==0xe7c3||a==0xf33b||a==0xf200||a==0xf201||
 a==0xf247||a==0xfc03||a==0xf241||a==0xf300||a==0xf3f4||a==0xf3dc||a==0xf311||
 a==0xf19f||a==0xec8b||a==0xf2fc||a==0xf211||a==0xf3fc||a==0xfcda||a==0xecae;}
static int rd(void *ctx,uint16_t a,uint8_t *v){fixture *f=ctx;if(!ok(a))return -1;*v=f->x[a];f->n++;return 0;}
static int wr(void *ctx,uint16_t a,uint8_t v){fixture *f=ctx;if(!ok(a))return -1;f->x[a]=v;f->n++;if(a==0xf69d){assert(f->fwrites<16);f->fv[f->fwrites++]=v;}return 0;}
static unsigned drive(w1_cpu *c,fixture *f,unsigned end){
 struct emu_fault fault;unsigned n=0;
 while(c->pc!=end&&n<500){
    if(c->pc==0x9cea){f->logs++;c->pc=pop_pc(c);continue;}
    enum emu_reason rc=emu_step_mapped_startup(c,&fault,EMU_FLAT,0,NULL,1,0,0,0,0,0,0,0,0,1);
    if(rc!=EMU_OK){fprintf(stderr,"trap %04x/%04x/%d\n",fault.pc,fault.address,rc);exit(2);}n++;
 }
 assert(n<500&&c->pc==end);return n;
}
static unsigned call(w1_cpu *c,fixture *f,unsigned pc){push_pc(c,0xeff0);c->pc=(uint16_t)pc;unsigned n=drive(c,f,0xeff0);assert(direct_get(c,0x81)==0x5f);return n;}
static unsigned turn(w1_cpu *c,fixture *f,unsigned end){
 assert(c->pc==0x93c3&&direct_get(c,0x81)==0x5f);
 enum emu_reason rc;struct emu_fault fault;
 rc=emu_step_mapped_startup(c,&fault,EMU_FLAT,0,NULL,1,0,0,0,0,0,0,0,0,1);assert(rc==EMU_OK);
 unsigned n=1+drive(c,f,end);if(end==0x93c3)assert(direct_get(c,0x81)==0x5f);return n;
}
static unsigned cb(w1_cpu *c){return ((unsigned)c->iram[0x3f]<<8)|c->iram[0x40];}
static unsigned cursor(w1_cpu *c){return ((unsigned)c->iram[0x2c]<<8)|c->iram[0x2d];}
static unsigned pair(fixture *f,unsigned a){return ((unsigned)f->x[a]<<8)|f->x[a+1];}
int main(int argc,char **argv){
 assert(argc==2);static uint8_t code[0xae00];FILE *in=fopen(argv[1],"rb");assert(in);assert(fread(code,1,sizeof code,in)==sizeof code&&fgetc(in)==EOF);assert(!fclose(in));
 unsigned long long cases=0,turns=0,steps=0,observations=0,escalations=0,rearms=0,zero_turns=0;
 for(unsigned rb=0;rb<4;rb++)for(unsigned fc=0;fc<2;fc++)for(unsigned route=0;route<3;route++){
    fixture f={0};w1_cpu c;emu_init(&c,code,sizeof code);c.ctx=&f;c.xread=rd;c.xwrite=wr;
    direct_put(&c,0x81,0x5f);direct_put(&c,0xd0,(uint8_t)(rb<<3));
    f.x[0xfc03]=(uint8_t)(fc?0x60:0);f.x[0xf3f4]=0xa5;
    steps+=call(&c,&f,0xa5d4);steps+=call(&c,&f,0xa999);assert(f.x[0xf69d]==0x32);
    steps+=call(&c,&f,0x6d0a);assert(f.x[0xf69d]==0&&cb(&c)==0xac0f);
    assert(f.fwrites==2&&f.fv[0]==0x32&&f.fv[1]==0);
    assert(pair(&f,0xe7d9)==0xada0&&pair(&f,0xec1a)==0xad44);
    assert(pair(&f,0xe7db)==0xec1a&&pair(&f,0xe7dd)==0xec1a&&pair(&f,0xec1c)==0xe7d9&&pair(&f,0xec1e)==0xe7d9);
    c.pc=0x93c3;direct_put(&c,0xa8,5);
    for(unsigned i=0;i<6;i++){steps+=turn(&c,&f,0x93c3);turns++;zero_turns++;
      assert(f.x[0xf69d]==0&&cb(&c)==0xac0f&&f.fwrites==2&&f.x[0xf3f4]==0xa5);}
    /* External nonzero observation is necessary to move AC0F to A0FB. */
    f.x[0xf69d]=1;observations++;
    steps+=turn(&c,&f,0x93c3);turns++;assert(cursor(&c)==0xec1a&&cb(&c)==0xa0fb&&f.x[0xf69d]==0);
    for(unsigned i=0;i<6;i++){steps+=turn(&c,&f,0x93c3);turns++;zero_turns++;
      assert(f.x[0xf69d]==0&&cb(&c)==0xa0fb&&f.fwrites==3&&f.x[0xf3f4]==0xa5);}
    /* A second external nonzero observation is required, not a software timer. */
    f.x[0xf69d]=1;observations++;
    steps+=turn(&c,&f,0x93c3);turns++;assert(cursor(&c)==0xe7d9);
    steps+=turn(&c,&f,0x93c3);turns++;assert(cursor(&c)==0xec1a&&cb(&c)==0x7dc5&&f.x[0xf69d]==0x19&&f.x[0xf3f4]==0);
    if(route==0){ /* 7E4E can refresh F69D only when already nonzero. */
      steps+=turn(&c,&f,0x93c3);turns++;steps+=turn(&c,&f,0x93c3);turns++;
      assert(f.x[0xec8b]==1&&f.x[0xf69d]==0x19&&f.fwrites==5);rearms++;
    }else if(route==1){ /* With zero F69D, same path cannot recreate it. */
      f.x[0xf69d]=0;observations++;
      steps+=turn(&c,&f,0x93c3);turns++;steps+=turn(&c,&f,0x93c3);turns++;
      assert(f.x[0xec8b]==0&&f.x[0xf69d]==0&&f.fwrites==4);
    }else{ /* Real ring selects 7DC5 then shared reset before next turn. */
      f.x[0xec8b]=1;f.x[0xf2fc]=1;f.x[0xf211]=1;f.x[0xfcda]=0xff;
      steps+=turn(&c,&f,0x93c3);turns++;steps+=turn(&c,&f,0x9a62);turns++;
      assert(f.x[0xfcda]==0x7f&&direct_get(&c,0x81)==0x63);escalations++;
    }
    cases++;
 }
 printf("{\"ring_cases\":%llu,\"scheduler_turns\":%llu,\"zero_wait_turns\":%llu,\"explicit_f69d_observations\":%llu,\"refresh_cases\":%llu,\"reset_entries\":%llu,\"instructions\":%llu}\n",cases,turns,zero_turns,observations,rearms,escalations,steps);return 0;
}
