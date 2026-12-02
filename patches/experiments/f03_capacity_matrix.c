/* F03 end-width oracle on actual W2. Not a capacity validator. */
#include "cpu.h"
#include <stdio.h>
#include <string.h>
#define SIZE 0xdf65u
#define CHECK(x) do { if(!(x)){fprintf(stderr,"FAIL line %d case %llu\n",__LINE__,total);return 1;} }while(0)
struct cell {uint16_t a;uint8_t v,w;};
struct event {uint16_t a;uint8_t v,w;};
struct bus {struct cell c[96];struct event trace[256];unsigned n,t,writes;};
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
 for(unsigned i=0;i<512;i++){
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


/* Count is the number of sectors, not the last LBA. No 2^48 encoding
 * is assumed for zero. Explicit synthetic table, no physical mapping claim. */
#define MAX48 UINT64_C(0xffffffffffff)
int main(int argc,char **argv){
 static uint8_t orig[SIZE],mod[SIZE];
 const uint64_t lbas[]={0,1,12345,0xffffffffULL,0x100000000ULL,0x123456789abcULL,0xfffffffffffeULL,0xffffffffffffULL,0x1000000000000ULL,0x1000000003039ULL,0x8000000000000000ULL,0xffffffffffffffffULL};
 const uint32_t counts[]={0,1,2,32767,32768,32769,65472,65473,65535,65536,0x80000000u,0xffffffffu};
 const uint64_t capacities[]={0,1,0x100,0x10000,0x100000000ULL,0x100000001ULL,0x123456789abcULL,MAX48};
 unsigned long long total=0,accepted=0,rejected_high=0,rejected_index=0,rejected_capacity=0,zero=0,checked=0,edge_equal=0,oldsteps=0,newsteps=0,zero_capacity=0,wrap_rejected=0,capability=0,mismatch=0;
 CHECK(argc==5);
 for(unsigned bank=0;bank<2;bank++){
  CHECK(load(argv[1+bank],orig)&&load(argv[3+bank],mod));
  for(unsigned rb=0;rb<4;rb++){
   for(unsigned k=0;k<144*8+65535+4096*3+256*2;k++){
    unsigned idx=k&7u,lun=(k>>3)&1u;
    uint64_t lba,capacity=MAX48;uint32_t count;
    if(k<144*8){
     lba=lbas[(k/8)/12];count=counts[(k/8)%12];capacity=capacities[k%8];
    }else if(k<144*8+65535){
     lba=((uint64_t)(k-144*8+1)<<48)|0x3039;count=counts[1+k%11];
    }else if(k<144*8+65535+4096*3){
     unsigned i=(k-144*8-65535)/3,j=(k-144*8-65535)%3;
     uint32_t distance=(i*2654435761u)|1u;
     if(i<12)distance=counts[i]?counts[i]:1;
     capacity=i%4==0?MAX48:((uint64_t)(i*2246822519u&0xffffu)<<32)|0xffffffffu;
     lba=capacity-distance;
     uint64_t n=(uint64_t)distance+j-1;
     count=n>0xffffffffu?0xffffffffu:(uint32_t)n;
    }else{
     unsigned i=k-(144*8+65535+4096*3);idx=i/2;count=i%2;lba=0;capacity=1;
    }
    struct bus ab={0},bb;w1_cpu a,b;init(&a,orig,&ab,rb);
    for(unsigned i=0;i<256;i++)a.iram[i]=(uint8_t)(k*13+i*19);
    direct_put(&a,0xd0,(uint8_t)((k&0xe6)|(rb<<3)));parity(&a);
    direct_put(&a,0xf0,(uint8_t)(k*17+3));
    a.iram[0x40]=lun;a.iram[0x43]=(uint8_t)idx;a.iram[0x41]=0x55;a.iram[0x42]=0xaa;
    map(&ab,0x3fa9,1,0);map(&ab,0x3faa,1,0);
    map(&ab,0x3508,2,1);map(&ab,0x3488+lun,0x99,1);
    for(unsigned i=0;i<8;i++)map(&ab,0x3a08+i,(uint8_t)(lba>>(56-8*i)),0);
    for(unsigned i=0;i<4;i++)map(&ab,0x3a10+i,(uint8_t)(count>>(24-8*i)),0);
    for(unsigned i=0;i<12;i++)map(&ab,0x3558+i,0xa5,1);
    for(unsigned j=0;j<8;j++){
     uint64_t n=j==idx?capacity:((capacity^UINT64_C(0x13579bdf2468))+j*0x103ULL)&MAX48;
     for(unsigned i=0;i<6;i++)map(&ab,0x4cfe + 0x78*j+i,(uint8_t)(n>>(8*i)),0);
    }
    b=a;b.code=mod;b.ctx=&bb;bb=ab;
    unsigned n=run(&a,0x496c,0x3168,0x497d),m=run(&b,0x496c,0x3168,0x497d);
    CHECK(n&&m&&get(&ab,0x3508)==3&&get(&bb,0x3508)==3);
    unsigned reads=0;
    for(unsigned j=0;j<bb.t;j++)if(!bb.trace[j].w&&bb.trace[j].a>=0x4cfe&&bb.trace[j].a<=0x4cfe + 0x78*7+5){
     CHECK(idx<8&&reads<6&&bb.trace[j].a==0x4cfe + 0x78*idx+reads);reads++;
    }
    for(unsigned j=0;j<ab.t;j++)CHECK(ab.trace[j].a<0x4cfe||ab.trace[j].a>0x4cfe + 0x78*7+5);
    unsigned consulted=count&&!(lba>>48)&&idx<8;
    CHECK(reads==(consulted?6:0));checked+=consulted;
    if(!count){
     CHECK(a.pc==0x497d&&b.pc==a.pc&&equal(&ab,&bb));
     CHECK(!memcmp(a.iram,b.iram,256)&&!memcmp(a.sfr,b.sfr,128));zero++;
    }else{
     CHECK(a.pc==0x3168&&le(&ab,0x355e,6)==(lba&MAX48)&&le(&ab,0x3558,4)==count);
     if((lba>>48)||idx>=8||lba>capacity||count>capacity-lba){
      CHECK(b.pc==0x497d&&direct_get(&b,0x81)==0x6f);
      CHECK(b.iram[0x41]==3&&b.iram[0x42]==1&&get(&bb,0x3488+lun)==6);
      CHECK(bb.writes==4);
      for(unsigned i=0;i<12;i++)if(i!=4&&i!=5)CHECK(get(&bb,0x3558+i)==0xa5);
      CHECK(get(&bb,0x355c)==0x3a&&get(&bb,0x355d)==8);
      if(lba>>48)rejected_high++;
      else if(idx>=8)rejected_index++;
      else {rejected_capacity++;zero_capacity+=capacity==0;wrap_rejected+=count>MAX48-lba;}
     }else{
      CHECK(b.pc==a.pc&&equal_valid(&ab,&bb));
      CHECK(direct_get(&a,0x81)==direct_get(&b,0x81));
      /* One popped temporary byte above the original live frame is allowed. */
      unsigned stack=direct_get(&a,0x81)+1;
      CHECK(b.iram[stack]==direct_get(&a,0xf0));
      for(unsigned i=0;i<256;i++)if(i!=stack)CHECK(a.iram[i]==b.iram[i]);
      CHECK(!memcmp(a.sfr,b.sfr,128));
      accepted++;edge_equal+=lba+count==capacity;
     }
    }
    CHECK(a.iram[0x40]==lun&&b.iram[0x40]==lun&&a.iram[0x43]==idx&&b.iram[0x43]==idx);
    CHECK(direct_get(&b,0xf0)==direct_get(&a,0xf0));
    oldsteps+=n;newsteps+=m;total++;
   }
   const unsigned starts[]={0x2064,0x20a1,0x2115,0x496c},ends[]={0x2070,0x20ad,0x2121,0x4978};
   for(unsigned site=0;site<4;site++)for(unsigned lun=0;lun<2;lun++)for(unsigned port=0;port<2;port++)for(unsigned f0=0;f0<2;f0++)for(unsigned f1=0;f1<2;f1++){
    struct bus ab={0},bb;w1_cpu a,b;init(&a,orig,&ab,rb);
    unsigned flags[]={f0,f1};a.iram[0x40]=lun;a.iram[0x43]=port;
    map(&ab,0x3fa9,(uint8_t)f0,0);map(&ab,0x3faa,(uint8_t)f1,0);
    PAIR(starts[site],ends[site],ends[site]);
    CHECK(direct_get(&a,0xe0)==flags[lun]&&ab.t==1&&ab.trace[0].a==0x3fa9+lun&&ab.writes==0);
    mismatch+=flags[lun]!=flags[port];capability++;
   }
  }
 }
 printf("{\"cases\":%llu,\"valid_nonzero_pairs\":%llu,\"invalid_high_lba_rejected_pairs\":%llu,\"invalid_context_rejected_pairs\":%llu,\"out_of_capacity_rejected_pairs\":%llu,\"zero_count_pairs\":%llu,\"table_read_pairs\":%llu,\"exact_capacity_boundary_pairs\":%llu,\"zero_capacity_rejected_pairs\":%llu,\"exclusive_end_overflow_rejected_pairs\":%llu,\"capability_pairs\":%llu,\"synthetic_port_oracle_mismatch_pairs\":%llu,\"original_steps\":%llu,\"candidate_steps\":%llu}\n",total,accepted,rejected_high,rejected_index,rejected_capacity,zero,checked,edge_equal,zero_capacity,wrap_rejected,capability,mismatch,oldsteps,newsteps);
 return 0;
}
