/* W08 release regression: bounded W04 paths on actual original and final W2.
 * Explicit synthetic XDATA, no physical bus, no media completion claim. */
#include "cpu.h"
#include <stdio.h>
#include <string.h>
#define SIZE 0xdf65u
#define STOP 0xe000u
struct cell {uint16_t addr;uint8_t v,writable;};
struct event {uint16_t addr;uint8_t value,write;};
struct bus {struct cell c[32];struct event trace[32];unsigned n,t,writes;};
static void map(struct bus *b,uint16_t a,uint8_t v,unsigned w){
 b->c[b->n++]=(struct cell){a,v,(uint8_t)w};
}
static int read_bus(void *ctx,uint16_t a,uint8_t *v){
 struct bus *b=ctx;
 if(b->t>=32)return -1;
 for(unsigned i=0;i<b->n;i++)if(b->c[i].addr==a){
  *v=b->c[i].v;b->trace[b->t++]=(struct event){a,*v,0};return 0;
 }
 return -1;
}
static int write_bus(void *ctx,uint16_t a,uint8_t v){
 struct bus *b=ctx;
 if(b->t>=32)return -1;
 for(unsigned i=0;i<b->n;i++)if(b->c[i].addr==a&&b->c[i].writable){
  b->c[i].v=v;b->trace[b->t++]=(struct event){a,v,1};b->writes++;return 0;
 }
 return -1;
}
static unsigned val(const struct bus *b,uint16_t a){
 for(unsigned i=0;i<b->n;i++)if(b->c[i].addr==a)return b->c[i].v;
 return 256;
}
static int same_bus(const struct bus *a,const struct bus *b){
 if(a->n!=b->n||a->t!=b->t||a->writes!=b->writes)return 0;
 for(unsigned i=0;i<a->n;i++)if(a->c[i].v!=b->c[i].v||a->c[i].addr!=b->c[i].addr)return 0;
 for(unsigned i=0;i<a->t;i++)if(a->trace[i].addr!=b->trace[i].addr||a->trace[i].value!=b->trace[i].value||a->trace[i].write!=b->trace[i].write)return 0;
 return 1;
}
static void init(w1_cpu *s,const uint8_t *code,struct bus *b,unsigned rb,unsigned seed){
 emu_init(s,code,SIZE);
 for(unsigned i=0;i<256;i++)s->iram[i]=(uint8_t)(seed+i*37);
 for(unsigned i=0;i<128;i++)s->sfr[i]=(uint8_t)(seed+i*19);
 direct_put(s,0xd0,(uint8_t)((seed&0xe6)|(rb<<3)));
 direct_put(s,0x86,0);direct_put(s,0x81,0x6f);direct_put(s,0xa8,0);
 parity(s);s->ctx=b;s->xread=read_bus;s->xwrite=write_bus;
}
static unsigned run(w1_cpu *s,unsigned start,unsigned stop){
 s->pc=(uint16_t)start;
 for(unsigned n=0;n<128;n++){
  struct emu_fault f;
  if(s->pc==stop)return n;
  if(emu_step_profile(s,&f,EMU_DUAL_DPTR_EXPERIMENTAL)!=EMU_OK){
   fprintf(stderr,"trap pc=%04x addr=%04x reason=%d\n",f.pc,f.address,f.reason);return 0;
  }
 }
 return 0;
}
/* Explicit boundary at CC8E, matching W04 synthetic probe. No actual FIS
 * copy, MMIO or completion inference. Injected status comes only from fixture. */
static unsigned completion(w1_cpu *s,unsigned *boundary){
 s->pc=0xb8d0;
 for(unsigned n=0;n<128;n++){
  struct emu_fault f;
  if(s->pc==STOP)return n;
  if(s->pc==0xcc8e){
   if((*boundary)++)return 0;
   s->pc=pop_pc(s);
   continue;
  }
  if(emu_step_profile(s,&f,EMU_DUAL_DPTR_EXPERIMENTAL)!=EMU_OK)return 0;
 }
 return 0;
}
static int same(const w1_cpu *a,const w1_cpu *b){
 return a->pc==b->pc&&!memcmp(a->iram,b->iram,256)&&!memcmp(a->sfr,b->sfr,128);
}
static int load(const char *p,uint8_t *b){
 FILE *f=fopen(p,"rb");if(!f)return 0;
 int ok=fread(b,1,SIZE,f)==SIZE&&fgetc(f)==EOF;fclose(f);return ok;
}
#define CHECK(x) do{if(!(x)){fprintf(stderr,"FAIL line %d case %llu\n",__LINE__,total);return 1;}}while(0)
#define PAIR(start,end) do{ \
 b=a;b.code=mod;b.ctx=&bb;bb=ab; \
 unsigned n=run(&a,start,end),m=run(&b,start,end); \
 CHECK(n&&m&&same(&a,&b)&&same_bus(&ab,&bb)); \
 oldsteps+=n;newsteps+=m;total++; \
 }while(0)
int main(int argc,char **argv){
 static uint8_t orig[SIZE],mod[SIZE];
 unsigned long long total=0,gate=0,cleanup=0,wce=0,parser=0,fua=0,completion_cases=0,completion_boundaries=0,oldsteps=0,newsteps=0;
 CHECK(argc==5);
 for(unsigned bank=0;bank<2;bank++){
  CHECK(load(argv[1+bank],orig)&&load(argv[3+bank],mod));
  for(unsigned rb=0;rb<4;rb++){
   for(unsigned flag=0;flag<2;flag++)for(unsigned seed=0;seed<256;seed++){
    struct bus ab={0},bb;w1_cpu a,b;init(&a,orig,&ab,rb,seed);
    bit_put(&a,0x10,flag);a.iram[0x54]=0xdd;a.iram[0x55]=0xa4;push_pc(&a,STOP);
    PAIR(0xdda4,STOP);
    CHECK(a.iram[0x54]==(flag?0xdd:0xdf)&&a.iram[0x55]==(flag?0xa4:0x45));
    CHECK(bit_get(&a,0x10)==flag&&ab.t==0&&direct_get(&a,0x81)==0x6f);gate++;
   }
   for(unsigned ready=0;ready<2;ready++)for(unsigned st=0;st<256;st++)for(unsigned t=0;t<3;t++){
    struct bus ab={0},bb;w1_cpu a,b;
    unsigned timer=t==0?0:t==1?1:255,seed=(st*73+rb*17+t*31)&255;
    init(&a,orig,&ab,rb,seed);
    a.iram[0x6c]=0xb8;a.iram[0x6d]=0xd0;
    map(&ab,0x7098,(uint8_t)((seed&254)|ready),0);
    map(&ab,0x343a,(uint8_t)st,0);map(&ab,0x7e2d,(uint8_t)timer,0);
    map(&ab,0x3414,(uint8_t)seed,1);push_pc(&a,STOP);
    b=a;b.code=mod;b.ctx=&bb;bb=ab;
    unsigned abnd=0,bbnd=0,n=completion(&a,&abnd),m=completion(&b,&bbnd);
    CHECK(n&&m&&same(&a,&b)&&same_bus(&ab,&bb)&&abnd==ready&&bbnd==ready);
    unsigned callback=ready?((st&0xe1)==0x40?0xd883:0xcbad):(timer?0xb8d0:0xcbad);
    unsigned flags=seed|(callback==0xcbad?(ready?0x40:0x20):0);
    CHECK(((unsigned)a.iram[0x6c]*256+a.iram[0x6d])==callback&&val(&ab,0x3414)==flags);
    CHECK(ab.writes==(callback==0xcbad?1u:0u)&&direct_get(&a,0x81)==0x6f);
    total++;completion_cases++;completion_boundaries+=abnd;oldsteps+=n-abnd;newsteps+=m-bbnd;
   }
   for(unsigned lun=0;lun<16;lun++)for(unsigned error=0;error<256;error++){
    struct bus ab={0},bb;w1_cpu a,b;
    for(unsigned j=0;j<16;j++)map(&ab,(uint16_t)(0x3488+j),0xaa,1);
    map(&ab,0x3456,0xff,1);map(&ab,0x3508,0xff,1);
    init(&a,orig,&ab,rb,error+lun);
    a.iram[0x40]=(uint8_t)lun;a.iram[0x42]=(uint8_t)error;a.iram[0x46]=0xff;
    PAIR(0xd16b,0xd182);
    for(unsigned j=0;j<16;j++)CHECK(val(&ab,(uint16_t)(0x3488+j))==(j==lun&&lun<15&&!error?0:0xaa));
    CHECK(a.iram[0x42]==error&&a.iram[0x46]==0&&val(&ab,0x3456)==0&&val(&ab,0x3508)==0);
    CHECK(!bit_get(&a,0x14)&&!bit_get(&a,0x11)&&!bit_get(&a,0x16));
    CHECK(a.iram[0x54]==0xdf&&a.iram[0x55]==0x5e&&direct_get(&a,0x81)==0x6f);
    CHECK(ab.writes==(lun<15&&!error?3u:2u));cleanup++;
   }
   const unsigned starts[]={0x6a09,0x6a22,0x6a3b};
   const uint16_t states[]={0x4c75,0x4e04,0x4e04};
   for(unsigned i=0;i<3;i++)for(unsigned v=0;v<256;v++){
    struct bus ab={0},bb;w1_cpu a,b;init(&a,orig,&ab,rb,v);
    map(&ab,states[i],(uint8_t)v,0);map(&ab,0x3525,0x3a,0);map(&ab,0x3526,0x10,0);
    map(&ab,0x3a12,0x10,1);
    PAIR(starts[i],0x6a52);
    CHECK(val(&ab,0x3a12)==(v?0x10:0x14));wce++;
   }
   for(unsigned v=0;v<256;v++)for(unsigned cap=0;cap<2;cap++){
    struct bus ab={0},bb;w1_cpu a,b;init(&a,orig,&ab,rb,v);
    map(&ab,0x4c5b,0xa5,1);direct_put(&a,0xe0,(uint8_t)v);parity(&a);bit_put(&a,0x0f,cap);
    PAIR(0x0a0f,0x0a1d);
    CHECK(val(&ab,0x4c5b)==!(v&4)&&ab.writes==1);parser++;
   }
   for(unsigned v=0;v<256;v++)for(unsigned mode=0;mode<2;mode++)for(unsigned prior=0;prior<2;prior++){
    struct bus ab={0},bb;w1_cpu a,b;init(&a,orig,&ab,rb,v);
    map(&ab,0x35e0,(uint8_t)v,0);a.iram[0x48]=(uint8_t)(mode?0x40:0);
    bit_put(&a,0x02,prior);bit_put(&a,0x19,prior);
    PAIR(0x94a7,0x94bc);
    CHECK(bit_get(&a,0x02)==!mode&&bit_get(&a,0x19)==(prior||(mode&&(v&8))));
    CHECK(ab.writes==0);fua++;
   }
  }
 }
 printf("{\"cases\":%llu,\"flush_gate\":%llu,\"completion_callback\":%llu,\"cc8e_boundary_stops\":%llu,\"error_preservation\":%llu,\"wce_report\":%llu,\"wce_parser\":%llu,\"fua_flag\":%llu,\"original_steps\":%llu,\"candidate_steps\":%llu,\"full_state_bus_match\":true}\n",total,gate,completion_cases,completion_boundaries,cleanup,wce,parser,fua,oldsteps,newsteps);
 return 0;
}
