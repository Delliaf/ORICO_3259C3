/* F03 end-width oracle on actual W2. Not a capacity validator. */
#include "cpu.h"
#include <stdio.h>
#include <string.h>
#define SIZE 0xdf65u
#define CHECK(x) do { if(!(x)){fprintf(stderr,"FAIL line %d case %llu\n",__LINE__,total);return 1;} }while(0)
struct cell {uint16_t a;uint8_t v,w;};
struct event {uint16_t a;uint8_t v,w;};
struct bus {struct cell c[32];struct event trace[128];unsigned n,t,writes;};
static void map(struct bus *b,uint16_t a,uint8_t v,unsigned w){b->c[b->n++]=(struct cell){a,v,(uint8_t)w};}
static int rd(void *ctx,uint16_t a,uint8_t *v){
 struct bus *b=ctx;if(b->t>=128)return -1;
 for(unsigned i=0;i<b->n;i++)if(b->c[i].a==a){*v=b->c[i].v;b->trace[b->t++]=(struct event){a,*v,0};return 0;}
 return -1;
}
static int wr(void *ctx,uint16_t a,uint8_t v){
 struct bus *b=ctx;if(b->t>=128)return -1;
 for(unsigned i=0;i<b->n;i++)if(b->c[i].a==a&&b->c[i].w){b->c[i].v=v;b->trace[b->t++]=(struct event){a,v,1};b->writes++;return 0;}
 return -1;
}
static unsigned get(struct bus *b,uint16_t a){for(unsigned i=0;i<b->n;i++)if(b->c[i].a==a)return b->c[i].v;return 256;}
static uint64_t le(struct bus *b,uint16_t a,unsigned n){uint64_t v=0;for(unsigned i=0;i<n;i++)v|=(uint64_t)get(b,a+i)<<(i*8);return v;}
static int equal(const struct bus *a,const struct bus *b){
 if(a->n!=b->n||a->t!=b->t||a->writes!=b->writes)return 0;
 for(unsigned i=0;i<a->n;i++)if(a->c[i].a!=b->c[i].a||a->c[i].v!=b->c[i].v)return 0;
 for(unsigned i=0;i<a->t;i++)if(a->trace[i].a!=b->trace[i].a||a->trace[i].v!=b->trace[i].v||a->trace[i].w!=b->trace[i].w)return 0;
 return 1;
}
static void init(w1_cpu *c,uint8_t *code,struct bus *b,unsigned rb){
 emu_init(c,code,SIZE);direct_put(c,0xd0,(uint8_t)(rb<<3));direct_put(c,0x86,0);direct_put(c,0xa8,0);direct_put(c,0x81,0x6f);
 c->ctx=b;c->xread=rd;c->xwrite=wr;
}
static unsigned run(w1_cpu *c,unsigned start,unsigned end,unsigned alt){
 c->pc=start;
 for(unsigned i=0;i<256;i++){
  struct emu_fault f;
  if(c->pc==end||c->pc==alt)return i;
  if(emu_step_profile(c,&f,EMU_DUAL_DPTR_EXPERIMENTAL)!=EMU_OK){fprintf(stderr,"trap %04x %04x\n",f.pc,f.address);return 0;}
 }
 return 0;
}
static int load(const char *p,uint8_t *b){FILE *f=fopen(p,"rb");if(!f)return 0;int ok=fread(b,1,SIZE,f)==SIZE&&fgetc(f)==EOF;fclose(f);return ok;}
#define PAIR(start,end,alt) do { b=a;b.code=mod;b.ctx=&bb;bb=ab; unsigned n=run(&a,start,end,alt),m=run(&b,start,end,alt); CHECK(n&&m&&a.pc==b.pc&&!memcmp(a.iram,b.iram,256)&&!memcmp(a.sfr,b.sfr,128)&&equal(&ab,&bb)); oldsteps+=n;newsteps+=m;total++; }while(0)

static int equal_valid(struct bus *a,struct bus *b) {
 struct bus x=*a,y=*b;x.t=y.t=0;
 for(unsigned i=0;i<a->t;i++)if(a->trace[i].w)x.trace[x.t++]=a->trace[i];
 for(unsigned i=0;i<b->t;i++)if(b->trace[i].w)y.trace[y.t++]=b->trace[i];
 return equal(&x,&y);
}

int main(int argc,char **argv){
 static uint8_t orig[SIZE],mod[SIZE];
 const uint64_t lbas[]={0,1,12345,0xffffffffULL,0x100000000ULL,0x123456789abcULL,0xfffffffffffeULL,0xffffffffffffULL,0x1000000000000ULL,0x1000000003039ULL,0x8000000000000000ULL,0xffffffffffffffffULL};
 const uint32_t counts[]={0,1,2,32767,32768,32769,65472,65473,65535,65536,0x80000000u,0xffffffffu};
 const unsigned starts[]={0x2064,0x20a1,0x2115,0x496c},ends[]={0x2070,0x20ad,0x2121,0x4978};
 unsigned long long total=0,accepted=0,rejected=0,zero=0,cap=0,wrong=0,oldsteps=0,newsteps=0,exhaustive=0,end_rejected=0,boundary_equal=0,boundary_valid=0;
 CHECK(argc==5);
 for(unsigned bank=0;bank<2;bank++){
  CHECK(load(argv[1+bank],orig)&&load(argv[3+bank],mod));
  for(unsigned rb=0;rb<4;rb++){
   for(unsigned k=0;k<144+65535+4096*3;k++){
    uint64_t lba=k<144?lbas[k/12]:((uint64_t)(k-143)<<48)|0x3039;
    uint32_t count=k<144?counts[k%12]:counts[1+(k%11)];
    if(k>=144+65535){
     unsigned i=(k-144-65535)/3,j=(k-144-65535)%3;
     const uint64_t edge[]={1,2,255,256,257,65535,65536,65537,0x100000,0x1000000,0x7fffffff,0x80000000,0xfffffffe,0xffffffff,0x100000000ULL,0x100000001ULL};
     uint64_t distance=i<sizeof edge/sizeof edge[0]?edge[i]:((uint32_t)(i*2654435761u)|1u);
     lba=0x1000000000000ULL-distance;
     uint64_t n=distance+j-1;
     count=n>0xffffffffu?0xffffffffu:(uint32_t)n;
    }
    struct bus ab={0},bb;w1_cpu a,b;init(&a,orig,&ab,rb);
    unsigned lun=k&1u,port=(k>>1)&1u;
    /* Deterministically vary initial flags and unrelated register contents. */
    for(unsigned i=0;i<256;i++)a.iram[i]=(uint8_t)(k*13+i*19);
    direct_put(&a,0xd0,(uint8_t)((k&0xe6)|(rb<<3)));parity(&a);
    a.iram[0x40]=lun;a.iram[0x43]=port;a.iram[0x41]=0x55;a.iram[0x42]=0xaa;
    map(&ab,0x3fa9,1,0);map(&ab,0x3faa,1,0);
    map(&ab,0x3508,2,1);map(&ab,0x3488+lun,0x99,1);
    for(unsigned i=0;i<8;i++)map(&ab,0x3a08+i,(uint8_t)(lba>>(56-8*i)),0);
    for(unsigned i=0;i<4;i++)map(&ab,0x3a10+i,(uint8_t)(count>>(24-8*i)),0);
    for(unsigned i=0;i<12;i++)map(&ab,0x3558+i,0xa5,1);
    b=a;b.code=mod;b.ctx=&bb;bb=ab;
    unsigned n=run(&a,0x496c,0x3168,0x497d),m=run(&b,0x496c,0x3168,0x497d);
    CHECK(n&&m&&get(&ab,0x3508)==3&&get(&bb,0x3508)==3);
    if(!count){
     CHECK(a.pc==0x497d&&b.pc==a.pc&&equal(&ab,&bb));
     CHECK(!memcmp(a.iram,b.iram,256)&&!memcmp(a.sfr,b.sfr,128));
     zero++;
    }else{
     CHECK(a.pc==0x3168&&le(&ab,0x355e,6)==(lba&0xffffffffffffULL)&&le(&ab,0x3558,4)==count);
     if((lba>>48)||count>0x1000000000000ULL-lba){
      CHECK(b.pc==0x497d&&direct_get(&b,0x81)==0x6f);
      CHECK(b.iram[0x41]==3&&b.iram[0x42]==1&&get(&bb,0x3488+lun)==6);
      CHECK(bb.writes==4);
      for(unsigned i=0;i<12;i++)if(i!=4&&i!=5)CHECK(get(&bb,0x3558+i)==0xa5);
      CHECK(get(&bb,0x355c)==0x3a&&get(&bb,0x355d)==8);
      if(lba>>48){rejected++;exhaustive+=k>=144&&k<144+65535;}else end_rejected++;
     }else{
      CHECK(b.pc==a.pc&&equal_valid(&ab,&bb));
      CHECK(!memcmp(a.iram,b.iram,256)&&!memcmp(a.sfr,b.sfr,128));
      accepted++;boundary_valid+=k>=144+65535;boundary_equal+=(count==0x1000000000000ULL-lba);
     }
    }
    CHECK(a.iram[0x40]==lun&&b.iram[0x40]==lun&&a.iram[0x43]==port&&b.iram[0x43]==port);
    oldsteps+=n;newsteps+=m;total++;
   }
   for(unsigned site=0;site<4;site++)for(unsigned lun=0;lun<2;lun++)for(unsigned port=0;port<2;port++)for(unsigned f0=0;f0<2;f0++)for(unsigned f1=0;f1<2;f1++){
    struct bus ab={0},bb;w1_cpu a,b;init(&a,orig,&ab,rb);
    unsigned flags[]={f0,f1};a.iram[0x40]=lun;a.iram[0x43]=port;
    map(&ab,0x3fa9,(uint8_t)f0,0);map(&ab,0x3faa,(uint8_t)f1,0);
    PAIR(starts[site],ends[site],ends[site]);
    CHECK(direct_get(&a,0xe0)==flags[lun]&&ab.t==1&&ab.trace[0].a==0x3fa9+lun&&ab.writes==0);
    wrong+=flags[lun]!=flags[port];cap++;
   }
  }
 }
 printf("{\"cases\":%llu,\"valid_nonzero_pairs\":%llu,\"invalid_high_lba_rejected_pairs\":%llu,\"exhaustive_high_word_pairs\":%llu,\"zero_count_pairs\":%llu,\"capability_pairs\":%llu,\"synthetic_port_oracle_mismatch_pairs\":%llu,\"end_lba_rejected_pairs\":%llu,\"boundary_equal_pairs\":%llu,\"boundary_valid_pairs\":%llu,\"original_steps\":%llu,\"candidate_steps\":%llu}\n",total,accepted,rejected,exhaustive,zero,cap,wrong,end_rejected,boundary_equal,boundary_valid,oldsteps,newsteps);
 return 0;
}
