/* Bounded real packed W2 differential and independent output oracle. */
#include "cpu.h"
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#define SIZE 0xdf65u
#define STOP 0xe000u
#define CHECK(x) do { if(!(x)){fprintf(stderr,"FAIL line %d case %llu\n",__LINE__,cases);return 1;} }while(0)
struct bus {uint8_t input[4];unsigned reads,deny;uint16_t address[4];uint8_t values[4];};
static int rd(void *ctx,uint16_t a,uint8_t *v){
 struct bus*b=ctx;
 if(b->reads>=4||b->reads==b->deny||a!=0x4c07+b->reads)return -1;
 unsigned i=b->reads++;*v=b->input[i];b->address[i]=a;b->values[i]=*v;return 0;
}
static int wr(void *ctx,uint16_t a,uint8_t v){(void)ctx;(void)a;(void)v;return -1;}
static int exec(w1_cpu*c,struct emu_fault*f,unsigned*n){
 *n=0;while(*n<64){if(c->pc==STOP)return EMU_OK;
 int r=emu_step_profile(c,f,EMU_DUAL_DPTR_EXPERIMENTAL);if(r!=EMU_OK)return r;(*n)++;}
 return -1;
}
static int load(const char*p,uint8_t*b){FILE*f=fopen(p,"rb");if(!f)return 0;int ok=fread(b,1,SIZE,f)==SIZE&&fgetc(f)==EOF;fclose(f);return ok;}
int main(int argc,char**argv){
 static uint8_t stock[SIZE],mod[SIZE];
 const unsigned targets[]={0xca3c,0xcaa2};
 const unsigned char values[]={0,1,2,3,7,15,31,63,127,128,129,191,223,253,254,255};
 unsigned long long cases=0,returns=0,traps=0,zero=0,reads=0,oldsteps=0,newsteps=0;
 CHECK(argc==5);
 for(unsigned bank=0;bank<2;bank++){
  CHECK(load(argv[1+bank],stock)&&load(argv[3+bank],mod));
  for(unsigned t=0;t<2;t++)for(unsigned rb=0;rb<4;rb++)for(unsigned dps=0;dps<2;dps++){
   for(unsigned k=0;k<65536+1024+4;k++){
    struct bus x={0},y;x.deny=4;
    if(k<65536){for(unsigned j=0;j<4;j++)x.input[j]=values[(k>>(4*j))&15];}
    else if(k<66560){unsigned i=(k-65536)/256;x.input[i]=(uint8_t)k;}
    else x.deny=k-66560;
    y=x;unsigned seed=(k*73+rb*17+dps*31+t*47+bank*53)&255;
    w1_cpu a,b;emu_init(&a,stock,SIZE);
    for(unsigned j=0;j<256;j++)a.iram[j]=(uint8_t)(seed+j*37);
    for(unsigned j=0;j<128;j++)a.sfr[j]=(uint8_t)(seed+j*19);
    direct_put(&a,0xd0,(uint8_t)((seed&0xe6)|(rb<<3)));
    direct_put(&a,0x86,(uint8_t)dps);direct_put(&a,0xa8,0);direct_put(&a,0x81,0xa0);
    parity(&a);push_pc(&a,STOP);a.pc=targets[t];b=a;b.code=mod;
    a.ctx=&x;a.xread=rd;a.xwrite=wr;b.ctx=&y;b.xread=rd;b.xwrite=wr;
    unsigned n,m;struct emu_fault af,bf;int ar=exec(&a,&af,&n),br=exec(&b,&bf,&m);
    CHECK(ar==br&&!memcmp(a.iram,b.iram,256)&&!memcmp(a.sfr,b.sfr,128));
    CHECK(x.reads==y.reads&&!memcmp(x.address,y.address,sizeof x.address)&&!memcmp(x.values,y.values,4));
    if(k>=66560){CHECK(ar==EMU_XDATA&&af.address==bf.address&&af.address==0x4c07+x.deny&&x.reads==x.deny&&!af.write&&!bf.write);traps++;}
    else{
     unsigned hit=0;while(hit<4&&!x.input[hit])hit++;
     CHECK(ar==EMU_OK&&a.pc==STOP&&b.pc==STOP&&x.reads==(hit<4?hit+1:4));
     CHECK(rn_get(&b,6)==0&&rn_get(&b,7)==(hit<4));
     CHECK(direct_get(&b,0xe0)==(hit<4?0:255)&&(direct_get(&b,0xd0)&0x80)==(hit<4?0:0x80));
     CHECK(direct_get(&b,0x81)==0xa0);
     returns++;zero+=hit==4;
    }
    reads+=x.reads;oldsteps+=n;newsteps+=m;cases++;
   }
  }
 }
 printf("{\"cases\":%llu,\"returns\":%llu,\"denied_read_traps\":%llu,\"zero_returns\":%llu,\"reads\":%llu,\"original_steps\":%llu,\"candidate_steps\":%llu,\"full_state_match\":true,\"ordered_bus_match\":true}\n",cases,returns,traps,zero,reads,oldsteps,newsteps);
 return 0;
}
