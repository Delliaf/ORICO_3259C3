/* Differential actual machine-code tests, ABI15 logical bus. 
 * CODE reads are conditional: data bytes can differ at patched addresses.
 * Stop on the actual RET, even if an IRAM store changed its return frame.
 */
#include "cpu.h"
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#define SIZE 0xdf65u
#define CHECK(x) do{if(!(x)){fprintf(stderr,"FAIL line %d case %llu\n",__LINE__,total);return 1;}}while(0)
struct event{uint16_t a;uint8_t v,w;};
struct bus{struct event t[512];unsigned n,deny;};
static uint8_t initial(uint16_t a){return (uint8_t)(a*29u+(a>>8)*71u);}
static int rd(void*ctx,uint16_t a,uint8_t*v){
 struct bus*b=ctx;if(b->n==b->deny||b->n>=512)return -1;
 *v=initial(a);
 for(unsigned i=b->n;i>0;i--)if(b->t[i-1].w&&b->t[i-1].a==a){*v=b->t[i-1].v;break;}
 b->t[b->n++]=(struct event){a,*v,0};return 0;
}
static int wr(void*ctx,uint16_t a,uint8_t v){
 struct bus*b=ctx;if(b->n==b->deny||b->n>=512)return -1;
 b->t[b->n++]=(struct event){a,v,1};return 0;
}
static int same_bus(struct bus*a,struct bus*b){
 if(a->n!=b->n)return 0;
 for(unsigned i=0;i<a->n;i++)if(a->t[i].a!=b->t[i].a||a->t[i].v!=b->t[i].v||a->t[i].w!=b->t[i].w)return 0;
 return 1;
}
static int state(w1_cpu*a,w1_cpu*b){return a->pc==b->pc&&!memcmp(a->iram,b->iram,256)&&!memcmp(a->sfr,b->sfr,128);}
static unsigned word(w1_cpu*c,unsigned a){return direct_get(c,a)|((unsigned)direct_get(c,a+1)<<8);}
static void setword(w1_cpu*c,unsigned a,unsigned v){direct_put(c,a,(uint8_t)v);direct_put(c,a+1,(uint8_t)(v>>8));}
static void init(w1_cpu*c,uint8_t*code,struct bus*b,unsigned rb,unsigned dps,unsigned seed,unsigned entry){
 emu_init(c,code,SIZE);
 for(unsigned i=0;i<256;i++)c->iram[i]=(uint8_t)(seed+i*17);
 for(unsigned i=0;i<128;i++)c->sfr[i]=(uint8_t)(seed+i*19);
 direct_put(c,0xd0,(uint8_t)((seed&0xe6)|(rb<<3)));
 direct_put(c,0x86,(uint8_t)dps);direct_put(c,0x81,0xa0);
 direct_put(c,0xa8,(uint8_t)(seed&0x85));direct_put(c,0xe0,(uint8_t)seed);
 parity(c);push_pc(c,0xe000);c->pc=entry;c->ctx=b;c->xread=rd;c->xwrite=wr;
}
static int run(w1_cpu*c,struct emu_fault*f,unsigned*n){
 *n=0;
 while(*n<4096){
  if(c->pc>=c->code_size)return -1;
  unsigned op=c->code[c->pc];
  int r=emu_step_mapped_ie(c,f,EMU_DUAL_DPTR_EXPERIMENTAL,0,NULL,1);
  if(r!=EMU_OK)return r;
  ++*n;if(op==0x22)return EMU_OK;
 }
 return -1;
}
static int load(const char*p,uint8_t*b){FILE*f=fopen(p,"rb");if(!f)return 0;int ok=fread(b,1,SIZE,f)==SIZE&&fgetc(f)==EOF;fclose(f);return ok;}
int main(int argc,char**argv){
 static uint8_t old[SIZE],mod[SIZE];unsigned long long total=0,ptr=0,copy=0,returns=0,page=0,denied=0,code_traps=0,code_observations=0,code_differences=0,copy_code_observations=0,copy_code_differences=0,oldsteps=0,newsteps=0;
 const unsigned addresses[]={0,1,7,0x1f,0x40,0xa1,0xa2,0xfe,0xff,0x100,0x30ff,0x4c07,0x59f7,0xab00,0xdf64,0xffff};
 CHECK(argc==5);
 for(unsigned bank=0;bank<2;bank++){
  CHECK(load(argv[1+bank],old)&&load(argv[3+bank],mod));
  for(unsigned rb=0;rb<4;rb++)for(unsigned dps=0;dps<2;dps++){
   for(unsigned type=0;type<256;type++)for(unsigned j=0;j<16;j++)for(unsigned writing=0;writing<2;writing++)for(unsigned fail=0;fail<2;fail++){
    /* CODE alias test is separate, not ignored if data changes. */
    unsigned addr=addresses[j],seed=type*17+j*31+rb;struct bus x={.deny=fail?0:512},y=x;w1_cpu a,b;
    init(&a,old,&x,rb,dps,seed,writing?0x5a10:0x59f7);
    rn_put(&a,3,(uint8_t)type);rn_put(&a,2,(uint8_t)(addr>>8));rn_put(&a,1,(uint8_t)addr);
    unsigned offset=(j*0x103+0xf9)&0xffff;setword(&a,0x82,offset);setword(&a,0x84,0x4123);
    b=a;b.code=mod;b.ctx=&y;struct emu_fault af,bf;unsigned n,m;
    int ar=run(&a,&af,&n),br=run(&b,&bf,&m);
    CHECK(ar==br&&ar>=0);
    unsigned alias=!writing&&type!=0&&type!=1&&type!=0xfe&&dps==0&&addr<SIZE&&old[addr]!=mod[addr];
    if(alias){
     CHECK(ar==EMU_OK&&direct_get(&a,0xe0)==old[addr]&&direct_get(&b,0xe0)==mod[addr]);
     direct_put(&b,0xe0,direct_get(&a,0xe0));parity(&b);code_differences++;
    }
    CHECK(state(&a,&b)&&same_bus(&x,&y));
    if(ar==EMU_OK){
     unsigned ea=seed&255;
     if(!writing&&type==1){CHECK(x.n==1&&!x.t[0].w&&x.t[0].a==(dps?0x4123:addr)&&direct_get(&a,0xe0)==initial(x.t[0].a));}
     else if(writing&&type==1){CHECK(x.n==1&&x.t[0].w&&x.t[0].a==(dps?0x4123:(uint16_t)(addr+offset))&&x.t[0].v==ea);}
     else CHECK(x.n==0);
     if(!writing&&type==0){/* R1 may alias the register bank; read is actual IRAM. */
      CHECK(direct_get(&a,0xe0)==a.iram[(uint8_t)addr]||addr==0xa1||addr==0xa2);
     }
     returns++;
    }else{
     CHECK(af.reason==bf.reason&&af.address==bf.address&&af.write==bf.write);
     if(ar==EMU_PAGE)page++;else if(ar==EMU_XDATA)denied++;else if(ar==EMU_CODE)code_traps++;else CHECK(0);
    }
    ptr++;total++;oldsteps+=n;newsteps+=m;
   }
   for(unsigned kind=0;kind<2;kind++)for(unsigned len=0;len<256;len++)for(unsigned pattern=0;pattern<4;pattern++)for(unsigned fail=0;fail<3;fail++){
    unsigned count=len?len:256,src=kind?(pattern==0?0x100:pattern==1?0x200:pattern==2?0xdf40:0x59e0):
      (pattern==0?0x31f0:pattern==1?0x53f0:pattern==2?0xff80:0x3100);
    unsigned dst=pattern==0?0x53f0:pattern==1?src+1:pattern==2?0xfff0:0x3100;
    dst&=0xffff;unsigned deny=fail==0?512:fail==1?0:(kind?count/2:count);
    struct bus x={.deny=deny},y=x;w1_cpu a,b;
    init(&a,old,&x,rb,dps,len*7+pattern*31+(fail&1)*128,kind?0xab1c:0xab00);
    rn_put(&a,3,(uint8_t)len);rn_put(&a,4,(uint8_t)(dst>>8));rn_put(&a,5,(uint8_t)dst);
    rn_put(&a,6,(uint8_t)(src>>8));rn_put(&a,7,(uint8_t)src);
    unsigned ie=direct_get(&a,0xa8);
    b=a;b.code=mod;b.ctx=&y;struct emu_fault af,bf;unsigned n,m;
    int ar=run(&a,&af,&n),br=run(&b,&bf,&m);CHECK(ar==br&&ar>=0&&x.n==y.n);
    unsigned divergent=0;
    if(kind){
     for(unsigned i=0;i<x.n;i++){
      CHECK(x.t[i].w&&y.t[i].w&&x.t[i].a==(uint16_t)(dst+i)&&y.t[i].a==x.t[i].a);
      CHECK(src+i<SIZE&&x.t[i].v==old[src+i]&&y.t[i].v==mod[src+i]);
      divergent+=x.t[i].v!=y.t[i].v;
     }
     copy_code_observations+=x.n;copy_code_differences+=divergent;
     /* ACC on a denied write is also a CODE read; compare after normalization only when independently justified. */
     unsigned next=src+x.n;
     unsigned expected_index=ar==EMU_XDATA?next:(x.n?next-1:src);
     if(ar==EMU_CODE){CHECK(af.address==bf.address);expected_index=SIZE;}
     if(expected_index<SIZE&&old[expected_index]!=mod[expected_index]){
      CHECK(direct_get(&a,0xe0)==old[expected_index]&&direct_get(&b,0xe0)==mod[expected_index]);
      direct_put(&b,0xe0,direct_get(&a,0xe0));parity(&b);
     }
     CHECK(state(&a,&b));
    }else{
     CHECK(state(&a,&b)&&same_bus(&x,&y));
     for(unsigned i=0;i<x.n;i++){
      unsigned off=i/2;CHECK(x.t[i].w==(i&1)&&x.t[i].a==(uint16_t)((i&1?dst:src)+off));
      if(i&1)CHECK(x.t[i].v==x.t[i-1].v);
     }
    }
    if(ar==EMU_OK){
     CHECK(x.n==count*(kind?1u:2u)&&rn_get(&a,3)==0&&direct_get(&a,0x86)==0&&direct_get(&a,0xa8)==ie);
     CHECK(word(&a,0x82)==(uint16_t)(dst+count)&&word(&a,0x84)==(uint16_t)(src+count));returns++;
    }else{CHECK(af.reason==bf.reason&&af.address==bf.address&&af.write==bf.write&&!(direct_get(&a,0xa8)&0x80));
     if(ar==EMU_XDATA)denied++;else if(ar==EMU_CODE)code_traps++;else CHECK(0);}
    copy++;total++;oldsteps+=n;newsteps+=m;
   }
  }
  /* Exhaustive single-byte CODE read from every mapped address, bank0/DPS0.
   * Any changed byte is an observable counterexample, not a PASS of global equivalence. */
  for(unsigned addr=0;addr<SIZE;addr++){
   struct bus x={.deny=0},y=x;w1_cpu a,b;init(&a,old,&x,0,0,0x53,0x59f7);
   rn_put(&a,3,2);rn_put(&a,2,(uint8_t)(addr>>8));rn_put(&a,1,(uint8_t)addr);
   b=a;b.code=mod;b.ctx=&y;struct emu_fault af,bf;unsigned n,m;
   CHECK(run(&a,&af,&n)==EMU_OK&&run(&b,&bf,&m)==EMU_OK&&!x.n&&!y.n);
   CHECK(direct_get(&a,0xe0)==old[addr]&&direct_get(&b,0xe0)==mod[addr]);
   code_observations++;code_differences+=old[addr]!=mod[addr];
   direct_put(&b,0xe0,direct_get(&a,0xe0));parity(&b);CHECK(state(&a,&b));
   oldsteps+=n;newsteps+=m;total++;
  }
 }
 printf("{\"cases\":%llu,\"pointer_pairs\":%llu,\"copy_pairs\":%llu,\"returns\":%llu,\"unresolved_page_traps\":%llu,\"denied_bus_traps\":%llu,\"code_traps\":%llu,\"exhaustive_code_reads\":%llu,\"code_read_differences\":%llu,\"copy_code_bytes\":%llu,\"copy_code_differences\":%llu,\"original_steps\":%llu,\"candidate_steps\":%llu}\n",total,ptr,copy,returns,page,denied,code_traps,code_observations,code_differences,copy_code_observations,copy_code_differences,oldsteps,newsteps);
 return 0;
}
