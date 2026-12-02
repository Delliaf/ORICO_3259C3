/* W08.4: F01 W02-pinned hypothesis, actual W2 code on explicit synthetic bus.
 * No disk I/O, no ATA IDENTIFY provenance assertion. */
#include "cpu.h"
#include <stdio.h>
#include <string.h>
#define SIZE 0xdf65u
#define CHECK(x) do { if(!(x)){fprintf(stderr,"FAIL line %d case %llu\n",__LINE__,cases);return 1;} }while(0)
struct bus { uint8_t cap[2],rpm[4],out[2]; unsigned reads,writes,denied; uint16_t ra[4],wa[2]; };
static int rd(void *ctx,uint16_t addr,uint8_t *v){
 struct bus *b=ctx;
 if(b->reads>=4)return -1;
 if(addr>=0x3fa9&&addr<=0x3faa)*v=b->cap[addr-0x3fa9];
 else if(addr>=0x4c00&&addr<=0x4c03)*v=b->rpm[addr-0x4c00];
 else return -1;
 b->ra[b->reads++]=addr;return 0;
}
static int wr(void *ctx,uint16_t addr,uint8_t v){
 struct bus *b=ctx;
 if(addr<0x3a04||addr>0x3a05||b->writes>=2)return -1;
 b->wa[b->writes++]=addr;b->out[addr-0x3a04]=v;return 0;
}
static int execute(w1_cpu *s,unsigned start){
 s->pc=start;
 for(unsigned i=0;i<64;i++){
  if(s->pc==0x20fa)return 1;
  struct emu_fault f;
  if(emu_step_profile(s,&f,EMU_DUAL_DPTR_EXPERIMENTAL)!=EMU_OK)return 0;
 }
 return 0;
}
static int load(const char *p,uint8_t *b){
 FILE *f=fopen(p,"rb");if(!f)return 0;
 int ok=fread(b,1,SIZE,f)==SIZE&&fgetc(f)==EOF;fclose(f);return ok;
}
int main(int argc,char **argv){
 static uint8_t stock[SIZE],branch[SIZE],candidate[SIZE];
 const unsigned rates[]={0,1,2,0x401,5400,7200,10000,0xffff};
 unsigned long long cases=0,mismatches[3]={0},remap[3]={0},alternate=0,stale=0,standard[3]={0};
 CHECK(argc==5);
 for(unsigned bank=0;bank<2;bank++){
  CHECK(load(argv[1+bank],stock)&&load(argv[3+bank],candidate));
  CHECK(stock[0x20ad]==0x60&&stock[0x20b8]==0x40&&candidate[0x20ad]==0x80&&candidate[0x20b8]==0x43);
  memcpy(branch,stock,SIZE);branch[0x20ad]=0x80;
  for(unsigned rb=0;rb<4;rb++)for(unsigned lun=0;lun<2;lun++)for(unsigned port=0;port<2;port++)
  for(unsigned f0=0;f0<2;f0++)for(unsigned f1=0;f1<2;f1++)
  for(unsigned i=0;i<8;i++)for(unsigned j=0;j<8;j++)for(unsigned pre=0;pre<2;pre++){
   unsigned rpm[2]={rates[i],rates[j]},cap[2]={f0,f1};
   uint8_t *codes[]={stock,branch,candidate};
   for(unsigned v=0;v<3;v++){
    struct bus b={0};w1_cpu c;
    b.cap[0]=(uint8_t)f0;b.cap[1]=(uint8_t)f1;
    b.rpm[0]=(uint8_t)(rpm[0]>>8);b.rpm[1]=(uint8_t)rpm[0];
    b.rpm[2]=(uint8_t)(rpm[1]>>8);b.rpm[3]=(uint8_t)rpm[1];
    b.out[0]=pre?0xa5:0;b.out[1]=0x5a;
    emu_init(&c,codes[v],SIZE);
    direct_put(&c,0xd0,(uint8_t)(rb<<3));direct_put(&c,0x86,0);
    direct_put(&c,0x81,0x6f);direct_put(&c,0xa8,0);
    c.iram[0x40]=(uint8_t)lun;c.iram[0x43]=(uint8_t)port;
    c.ctx=&b;c.xread=rd;c.xwrite=wr;
    CHECK(execute(&c,0x20a1));
    unsigned val=(unsigned)b.out[0]*256+b.out[1];
    unsigned idx=v==2?port:lun;
    unsigned expected=v==0&&cap[lun]?(pre?0xa501:1):rpm[idx];
    CHECK(val==expected&&b.ra[0]==0x3fa9+lun);
    if(v==0&&cap[lun]){
     CHECK(b.reads==1&&b.writes==1&&b.wa[0]==0x3a05);
     if(pre)stale++;
    }else{
     CHECK(b.reads==3&&b.ra[1]==0x4c00+2*idx&&b.ra[2]==0x4c01+2*idx);
     CHECK(b.writes==2&&b.wa[0]==0x3a04&&b.wa[1]==0x3a05);
    }
    CHECK(c.iram[0x40]==lun&&c.iram[0x43]==port&&direct_get(&c,0x81)==0x6f);
    mismatches[v]+=val!=rpm[port];remap[v]+=lun!=port&&val!=rpm[port];
    if(bank==0&&rb==0&&!pre&&(i==0||i==1||i==4||i==5)&&(j==0||j==1||j==4||j==5))
      standard[v]+=val!=rpm[port];
    cases++;
   }
  }
  /* Non-0E branch: unchanged alternative mode, both values equal => value,
   * otherwise zero. Verify actual candidate execution, not assumed equivalence. */
  for(unsigned i=0;i<8;i++)for(unsigned j=0;j<8;j++)for(unsigned v=0;v<2;v++){
   struct bus b={0};w1_cpu c;
   b.rpm[0]=(uint8_t)(rates[i]>>8);b.rpm[1]=(uint8_t)rates[i];
   b.rpm[2]=(uint8_t)(rates[j]>>8);b.rpm[3]=(uint8_t)rates[j];
   emu_init(&c,v?candidate:stock,SIZE);direct_put(&c,0x86,0);c.ctx=&b;c.xread=rd;c.xwrite=wr;
   CHECK(execute(&c,0x20d2));
   CHECK((unsigned)b.out[0]*256+b.out[1]==(i==j?rates[i]:0));
   CHECK(b.reads==4&&b.ra[0]==0x4c02&&b.ra[1]==0x4c03&&b.ra[2]==0x4c00&&b.ra[3]==0x4c01);
   CHECK(b.writes==2&&b.wa[0]==0x3a04&&b.wa[1]==0x3a05);alternate++;
  }
 }
 CHECK(standard[0]==144&&standard[1]==96&&standard[2]==0&&mismatches[2]==0);
 printf("{\"cases\":%llu,\"oracle_mismatches\":[%llu,%llu,%llu],\"remap_mismatches\":[%llu,%llu,%llu],\"w02_exact_subset\":[%llu,%llu,%llu],\"stock_nonzero_prefill_paths\":%llu,\"alternate_mode_cases\":%llu}\n",cases,mismatches[0],mismatches[1],mismatches[2],remap[0],remap[1],remap[2],standard[0],standard[1],standard[2],stale,alternate);
 return 0;
}
