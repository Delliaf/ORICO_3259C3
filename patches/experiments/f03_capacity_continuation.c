/* Actual W2 callback chain, explicit dispatcher and stale-state fixtures. */
#include "cpu.h"
#include <stdio.h>
#include <string.h>
#define SIZE 0xdf65u
#define CHECK(x) do { if(!(x)){fprintf(stderr,"FAIL line %d case %llu\n",__LINE__,total);return 1;} }while(0)
struct cell {uint16_t a;uint8_t v,w;};
struct event {uint16_t a;uint8_t v,w;};
struct bus {struct cell c[48];struct event trace[256];unsigned n,t,writes;};
static void map(struct bus *b,uint16_t a,uint8_t v,unsigned w){b->c[b->n++]=(struct cell){a,v,(uint8_t)w};}
static int rd(void *ctx,uint16_t a,uint8_t *v){
 struct bus *b=ctx;if(b->t>=256)return -1;
 for(unsigned i=0;i<b->n;i++)if(b->c[i].a==a){*v=b->c[i].v;b->trace[b->t++]=(struct event){a,*v,0};return 0;}
 return -1;
}
static int wr(void *ctx,uint16_t a,uint8_t v){
 struct bus *b=ctx;if(b->t>=256)return -1;
 for(unsigned i=0;i<b->n;i++)if(b->c[i].a==a&&b->c[i].w){b->c[i].v=v;b->trace[b->t++]=(struct event){a,v,1};b->writes++;return 0;}
 return -1;
}
static unsigned get(struct bus *b,uint16_t a){for(unsigned i=0;i<b->n;i++)if(b->c[i].a==a)return b->c[i].v;return 256;}

static void init(w1_cpu *c,uint8_t *code,struct bus *b,unsigned rb){
 emu_init(c,code,SIZE);direct_put(c,0xd0,(uint8_t)(rb<<3));direct_put(c,0x86,0);direct_put(c,0xa8,0);direct_put(c,0x81,0x6f);
 c->ctx=b;c->xread=rd;c->xwrite=wr;
}
static unsigned run(w1_cpu *c,unsigned start,unsigned end,unsigned alt){
 c->pc=start;
 for(unsigned i=0;i<512;i++){
  struct emu_fault f;
  if(c->pc==end||c->pc==alt)return i;
  if(emu_step_profile(c,&f,EMU_DUAL_DPTR_EXPERIMENTAL)!=EMU_OK){fprintf(stderr,"trap %04x %04x\n",f.pc,f.address);return 0;}
 }
 return 0;
}
static int load(const char *p,uint8_t *b){FILE *f=fopen(p,"rb");if(!f)return 0;int ok=fread(b,1,SIZE,f)==SIZE&&fgetc(f)==EOF;fclose(f);return ok;}

static unsigned call(w1_cpu *c,unsigned pc){
 push_pc(c,0xffff);
 unsigned n=run(c,pc,0xffff,0xffff);
 return n;
}
static unsigned cb(w1_cpu *c){return ((unsigned)c->iram[0x54]<<8)|c->iram[0x55];}
int main(int argc,char **argv){
 static uint8_t mod[SIZE];
 unsigned long long total=0,normal=0,stale=0,valid=0,zero=0;
 CHECK(argc==3);
 for(unsigned bank=0;bank<2;bank++){
  CHECK(load(argv[1+bank],mod));
  for(unsigned rb=0;rb<4;rb++)for(unsigned lun=0;lun<2;lun++)for(unsigned k=0;k<6;k++){
   uint64_t lba=k==0?0x1000000003039ULL:k==1?0xfffffffffffeULL:k==2?0x1000:0x3039;
   uint32_t count=k==0?1:k==1?3:k==5?0:1;
   for(unsigned injected=0;injected<2;injected++){
    if(injected&&k>=4)continue;
    struct bus b={0};w1_cpu c;init(&c,mod,&b,rb);
    c.iram[0x40]=lun;c.iram[0x43]=k==3?8:lun;c.iram[0x41]=0;c.iram[0x42]=0;
    c.iram[0x46]=0x0a;
    bit_put(&c,0x0f,0);bit_put(&c,0x10,0);bit_put(&c,0x16,1);
    map(&b,0x3fa9,1,0);map(&b,0x3faa,1,0);
    map(&b,0x3508,2,1);map(&b,0x3488+lun,0x99,1);
    map(&b,0x342a,0x48,1);map(&b,0x342b,0xea,1);map(&b,0x3456,0xa5,1);
    for(unsigned i=0;i<8;i++)map(&b,0x3a08+i,(uint8_t)(lba>>(56-8*i)),0);
    for(unsigned i=0;i<4;i++)map(&b,0x3a10+i,(uint8_t)(count>>(24-8*i)),0);
    for(unsigned i=0;i<12;i++)map(&b,0x3558+i,0xa5,1);
    uint64_t cap=k==2?0x1000:UINT64_C(0xffffffffffff);
    for(unsigned i=0;i<6;i++)map(&b,0x4cfe + 0x78*lun+i,(uint8_t)(cap>>(8*i)),0);
    CHECK(call(&c,0xd44b)&&cb(&c)==0x48ea&&!bit_get(&c,0x16)&&c.iram[0x46]==0&&get(&b,0x3456)==0);
    /* Explicit dispatch boundary: actual CDB-specific entry, not 48EA switch. */
    CHECK(call(&c,0x496c)&&cb(&c)==0x5db6&&get(&b,0x3508)==3);
    CHECK((c.iram[0x42]==1)==(k<4));
    if(k<4)CHECK(c.iram[0x41]==3&&get(&b,0x3488+lun)==6);
    if(injected)bit_put(&c,0x16,1); /* artificial stale continuation, no claim of reachability */
    CHECK(call(&c,cb(&c)));
    if(k==4||injected){
     CHECK(cb(&c)==0x48ea&&!bit_get(&c,0x16)&&get(&b,0x3508)==3);
     if(injected)stale++;else valid++;
    }else{
     CHECK(cb(&c)==0xdf45&&!bit_get(&c,0x16));
     CHECK(call(&c,cb(&c))&&cb(&c)==0xdf5e&&get(&b,0x3508)==0&&c.iram[0x46]==0);
     if(k<4){CHECK(c.iram[0x42]==1&&get(&b,0x3488+lun)==6);normal++;}
     else {CHECK(c.iram[0x42]==0);zero++;}
    }
    CHECK(direct_get(&c,0x81)==0x6f);total++;
   }
  }
 }
 printf("{\"cases\":%llu,\"normal_rejections_reset_stage\":%llu,\"injected_stale_continuations\":%llu,\"valid_continuations\":%llu,\"zero_count_completions\":%llu}\n",total,normal,stale,valid,zero);
 return 0;
}
