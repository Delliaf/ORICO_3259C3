/* Actual W2 capacity-source / promotion / READ CAPACITY(16) fragments.
 * The 70B6 subtract operation is an explicit hypothesis, not hardware proof.
 * F03 capacity counterexamples are intentional observations, not release passes.
 */
#include "cpu.h"
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#define SIZE 0xdf65u
#define MASK48 UINT64_C(0xffffffffffff)
#define CHECK(x) do { if(!(x)){fprintf(stderr,"FAIL line %d case %llu\n",__LINE__,total);return 1;} }while(0)
struct cell {uint16_t a;uint8_t v,w;};
struct event {uint16_t a;uint8_t v,w;};
struct bus {
 struct cell c[256];struct event trace[1024];unsigned n,t,writes,alu_runs;
};
static struct cell *find(struct bus *b,uint16_t a){
 for(unsigned i=0;i<b->n;i++)if(b->c[i].a==a)return &b->c[i];
 return NULL;
}
static void map(struct bus *b,uint16_t a,uint8_t v,unsigned w){
 if(b->n>=256||find(b,a)){fprintf(stderr,"bad fixture address %04x\n",a);abort();}
 b->c[b->n++]=(struct cell){a,v,(uint8_t)w};
}
static unsigned get(struct bus *b,uint16_t a){struct cell *c=find(b,a);return c?c->v:256;}
static uint64_t le(struct bus *b,uint16_t a,unsigned n){
 uint64_t v=0;for(unsigned i=0;i<n;i++)v|=(uint64_t)get(b,a+i)<<(8*i);return v;
}
static uint64_t be(struct bus *b,uint16_t a,unsigned n){
 uint64_t v=0;for(unsigned i=0;i<n;i++)v=(v<<8)|get(b,a+i);return v;
}
static void map_le(struct bus *b,uint16_t a,uint64_t v,unsigned n,unsigned w){
 for(unsigned i=0;i<n;i++)map(b,a+i,(uint8_t)(v>>(8*i)),w);
}
static void map_be(struct bus *b,uint16_t a,uint64_t v,unsigned n,unsigned w){
 for(unsigned i=0;i<n;i++)map(b,a+i,(uint8_t)(v>>(8*(n-1-i))),w);
}
static int rd(void *ctx,uint16_t a,uint8_t *v){
 struct bus *b=ctx;struct cell *c=find(b,a);
 if(!c||b->t>=1024||(a>=0x70c0&&a<=0x70c5&&!b->alu_runs))return -1;
 *v=c->v;b->trace[b->t++]=(struct event){a,*v,0};return 0;
}
static int wr(void *ctx,uint16_t a,uint8_t v){
 struct bus *b=ctx;struct cell *c=find(b,a);
 if(!c||!c->w||b->t>=1024)return -1;
 if(a==0x70b6){
  if(v!=0xc0&&v!=1)return -1;
  if(v==1){
   if(c->v!=0xc0||get(b,0x70b8)!=1||b->alu_runs)return -1;
   uint64_t r=(le(b,0x70b0,6)-1)&MASK48;
   for(unsigned i=0;i<6;i++)find(b,0x70c0+i)->v=(uint8_t)(r>>(8*i));
   b->alu_runs++;
  }
 }
 c->v=v;b->trace[b->t++]=(struct event){a,v,1};b->writes++;return 0;
}
static void init(w1_cpu *c,uint8_t *code,struct bus *b,unsigned rb,unsigned ea){
 emu_init(c,code,SIZE);direct_put(c,0xd0,(uint8_t)(rb<<3));
 direct_put(c,0x86,0);direct_put(c,0xa8,(uint8_t)(ea?0x80:0));
 direct_put(c,0x81,0x6f);c->ctx=b;c->xread=rd;c->xwrite=wr;
}
static unsigned run(w1_cpu *c,unsigned start,unsigned end){
 c->pc=start;
 for(unsigned i=0;i<4096;i++){
  struct emu_fault f;
  if(c->pc==end||(end==0x3168&&c->pc==0x497d))return i;
  if(emu_step_mapped_ie(c,&f,EMU_DUAL_DPTR_EXPERIMENTAL,0,NULL,1)!=EMU_OK){
   fprintf(stderr,"trap pc=%04x address=%04x reason=%d\n",f.pc,f.address,f.reason);return 0;
  }
 }
 return 0;
}
static unsigned call(w1_cpu *c,unsigned start){push_pc(c,0xffff);return run(c,start,0xffff);}
static int equal(const w1_cpu *a,const w1_cpu *b,const struct bus *x,const struct bus *y){
 if(a->pc!=b->pc||memcmp(a->iram,b->iram,256)||memcmp(a->sfr,b->sfr,128)||
    x->n!=y->n||x->t!=y->t||x->writes!=y->writes||x->alu_runs!=y->alu_runs)return 0;
 for(unsigned i=0;i<x->n;i++)if(x->c[i].a!=y->c[i].a||x->c[i].v!=y->c[i].v||x->c[i].w!=y->c[i].w)return 0;
 for(unsigned i=0;i<x->t;i++)if(x->trace[i].a!=y->trace[i].a||x->trace[i].v!=y->trace[i].v||x->trace[i].w!=y->trace[i].w)return 0;
 return 1;
}
static int load(const char *p,uint8_t *b){
 FILE*f=fopen(p,"rb");if(!f)return 0;int ok=fread(b,1,SIZE,f)==SIZE&&fgetc(f)==EOF;fclose(f);return ok;
}
static uint64_t count_at(unsigned context,unsigned seed){
 static const uint64_t n[]={1,0x100000,0x100000001ULL,0x8000000000ULL,MASK48,0};
 return (n[seed]+context*0x103ULL)&MASK48;
}
static void tables(struct bus *b,unsigned seed,unsigned w){
 for(unsigned i=0;i<8;i++)map_le(b,(uint16_t)(0x4cfe + 0x78*i),count_at(i,seed),6,w);
}
int main(int argc,char **argv){
 static uint8_t orig[SIZE],mod[SIZE];
 const unsigned modes[]={0,1,2,0x0e};
 const unsigned flags[]={0,1,255};
 const uint64_t sizes[]={0,1,0x12345678,0x123456789abcULL,MASK48};
 unsigned long long total=0,producers=0,indexed=0,shared=0,promotions=0,consumers=0,
  zero_count_table=0,range_pairs=0,capacity_missed=0,valid_ranges=0,oldsteps=0,newsteps=0,alu=0;
 CHECK(argc==5||argc==6);
 unsigned checked=argc==6&&!strcmp(argv[5],"checked");
 CHECK(argc==5||checked);
 for(unsigned bank=0;bank<2;bank++){
  CHECK(load(argv[1+bank],orig)&&load(argv[3+bank],mod));
  for(unsigned rb=0;rb<4;rb++)for(unsigned ea=0;ea<2;ea++){
   for(unsigned mode=0;mode<4;mode++)for(unsigned i=0;i<8;i++)for(unsigned f=0;f<3;f++)for(unsigned k=0;k<5;k++){
    struct bus x={0},y;w1_cpu a,b;init(&a,orig,&x,rb,ea);a.iram[0x47]=modes[mode];
    map(&x,0x3513,(uint8_t)i,0);map(&x,0x3ef8+i,(uint8_t)flags[f],0);
    map_le(&x,0x3678,sizes[k],4,0);map_le(&x,0x36c8,sizes[k],6,0);
    for(unsigned j=0;j<8;j++)map_le(&x,0x3e08+6*j,0xa5a5a5a5a5a5ULL,6,1);
    map_le(&x,0x3f98,0xa5a5a5a5a5a5ULL,6,1);
    b=a;b.code=mod;b.ctx=&y;y=x;
    unsigned n=run(&a,0x1a33,0x1ae0),m=run(&b,0x1a33,0x1ae0);
    CHECK(n&&m&&equal(&a,&b,&x,&y)&&direct_get(&b,0x81)==0x6f&&direct_get(&b,0xa8)==(ea?0x80:0));
    unsigned is_indexed=modes[mode]==0x0e||(modes[mode]==1&&i!=0);
    uint64_t expected=f?sizes[k]:(sizes[k]&0xffffffffu);
    for(unsigned j=0;j<8;j++)CHECK(le(&y,0x3e08+6*j,6)==(is_indexed&&j==i?expected:0xa5a5a5a5a5a5ULL));
    CHECK(le(&y,0x3f98,6)==(is_indexed?0xa5a5a5a5a5a5ULL:expected));
    CHECK(y.writes==6);
    producers++;indexed+=is_indexed;shared+=!is_indexed;oldsteps+=n;newsteps+=m;total++;
   }
   for(unsigned mode=0;mode<4;mode++)for(unsigned k=0;k<6;k++){
    struct bus x={0},y;w1_cpu a,b;init(&a,orig,&x,rb,ea);a.iram[0x47]=modes[mode];a.iram[0x35]=0;
    map(&x,0x3450,8,0);map_le(&x,0x3f98,count_at(0,k),6,0);
    for(unsigned i=0;i<8;i++){
     map(&x,0x4c13+i,0,0);map(&x,0x3f10+i,(uint8_t)(i+1),0);
     map_le(&x,0x3e08+6*i,count_at(i,k),6,0);
     map_le(&x,0x4cfe + 0x78*i,0xa5a5a5a5a5a5ULL,6,1);
     map(&x,0x4c9a+0x78*i,0xa5,1);
    }
    b=a;b.code=mod;b.ctx=&y;y=x;
    unsigned n=call(&a,0x7868),m=call(&b,0x7868);
    CHECK(n&&m&&equal(&a,&b,&x,&y)&&direct_get(&b,0x81)==0x6f);
    unsigned limit=modes[mode]==0x0e?8:1;
    CHECK(y.writes==7*limit);
    for(unsigned i=0;i<8;i++){
     CHECK(le(&y,0x4cfe + 0x78*i,6)==(i<limit?count_at(i,k):0xa5a5a5a5a5a5ULL));
     CHECK(get(&y,0x4c9a+0x78*i)==(i<limit?i+1:0xa5));
    }
    promotions++;oldsteps+=n;newsteps+=m;total++;
   }
   for(unsigned i=0;i<8;i++)for(unsigned lun=0;lun<8;lun++)for(unsigned k=0;k<6;k++){
    struct bus x={0},y;w1_cpu a,b;init(&a,orig,&x,rb,ea);a.iram[0x40]=lun;a.iram[0x43]=i;
    tables(&x,k,0);
    map_le(&x,0x70b0,0,6,1);map(&x,0x70b6,0,1);map(&x,0x70b8,0,1);
    map_le(&x,0x70c0,0,6,0);map_le(&x,0x3a02,0xa5a5a5a5a5a5ULL,6,1);
    b=a;b.code=mod;b.ctx=&y;y=x;
    unsigned n=run(&a,0x503c,0x5096),m=run(&b,0x503c,0x5096);
    CHECK(n&&m&&equal(&a,&b,&x,&y)&&y.alu_runs==1&&direct_get(&b,0x81)==0x6f);
    uint64_t count=count_at(i,k);
    CHECK(le(&y,0x70b0,6)==count&&be(&y,0x3a02,6)==((count-1)&MASK48));
    unsigned reads=0;
    for(unsigned j=0;j<y.t;j++)if(!y.trace[j].w&&y.trace[j].a>=0x4cfe&&y.trace[j].a<=0x4cfe + 0x78*7+5){
     CHECK(y.trace[j].a==0x4cfe + 0x78*i+reads&&reads<6);reads++;
    }
    CHECK(reads==6&&y.writes==15);
    zero_count_table+=count==0;consumers++;alu+=y.alu_runs;oldsteps+=n;newsteps+=m;total++;
   }
   /* Width-valid range versus table count. Local parser currently does not consult the table. */
   for(unsigned i=0;i<8;i++)for(unsigned lun=0;lun<2;lun++)for(unsigned k=0;k<4;k++)for(unsigned edge=0;edge<3;edge++){
    struct bus x={0},y;w1_cpu a,b;init(&a,orig,&x,rb,ea);a.iram[0x40]=lun;a.iram[0x43]=i;
    a.iram[0x41]=0;a.iram[0x42]=0;
    tables(&x,k,0);
    uint64_t count=count_at(i,k);
    uint64_t lba=edge==1?count:count-1;
    unsigned blocks=edge==2?2:1;
    map(&x,0x3fa9,1,0);map(&x,0x3faa,1,0);
    map(&x,0x3508,2,1);map(&x,0x3488+lun,0x99,1);
    map_be(&x,0x3a08,lba,8,0);map_be(&x,0x3a10,blocks,4,0);
    map_le(&x,0x3558,0xa5a5a5a5,4,1);map_le(&x,0x355c,0xa5a5,2,1);map_le(&x,0x355e,0xa5a5a5a5a5a5ULL,6,1);
    b=a;b.code=mod;b.ctx=&y;y=x;
    unsigned n=run(&a,0x496c,0x3168),m=run(&b,0x496c,0x3168);
    CHECK(n&&m&&a.pc==0x3168&&a.iram[0x42]==0);
    unsigned invalid=lba>=count||blocks>count-lba;
    CHECK(le(&x,0x355e,6)==lba&&le(&x,0x3558,4)==blocks);
    if(checked&&invalid){
     CHECK(b.pc==0x497d&&b.iram[0x41]==3&&b.iram[0x42]==1&&get(&y,0x3488+lun)==6&&y.writes==4);
     CHECK(le(&y,0x355e,6)==0xa5a5a5a5a5a5ULL&&le(&y,0x3558,4)==0xa5a5a5a5);
    }else{
     CHECK(b.pc==0x3168&&b.iram[0x42]==0&&le(&y,0x355e,6)==lba&&le(&y,0x3558,4)==blocks);
    }
    unsigned table_reads=0;
    for(unsigned j=0;j<y.t;j++)if(y.trace[j].a>=0x4cfe&&y.trace[j].a<=0x4cfe + 0x78*7+5){
     CHECK(checked&&!y.trace[j].w&&table_reads<6&&y.trace[j].a==0x4cfe + 0x78*i+table_reads);table_reads++;
    }
    CHECK(table_reads==(checked?6:0));
    for(unsigned j=0;j<x.t;j++)CHECK(x.trace[j].a<0x4cfe||x.trace[j].a>0x4cfe + 0x78*7+5);
    if(invalid){if(!checked)capacity_missed++;}else valid_ranges++;
    range_pairs++;oldsteps+=n;newsteps+=m;total++;
   }
  }
 }
 printf("{\"cases\":%llu,\"identify_source_pairs\":%llu,\"indexed_source_pairs\":%llu,\"shared_source_pairs\":%llu,\"promotion_pairs\":%llu,\"capacity16_fragment_pairs\":%llu,\"zero_table_count_pairs\":%llu,\"subtract_hypothesis_pairs\":%llu,\"unmap_capacity_boundary_pairs\":%llu,\"out_of_capacity_accepted_pairs\":%llu,\"within_capacity_accepted_pairs\":%llu,\"original_steps\":%llu,\"candidate_steps\":%llu}\n",
 total,producers,indexed,shared,promotions,consumers,zero_count_table,alu,range_pairs,capacity_missed,valid_ranges,oldsteps,newsteps);
 return 0;
}
