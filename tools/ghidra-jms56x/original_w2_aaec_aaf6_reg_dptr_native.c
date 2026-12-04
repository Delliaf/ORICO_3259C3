/*
 * ORIGINAL W2 AAEC zero-fill via R6:R7 -> DPH/DPL, R5 count,
 * AAF6 R5 fill byte -> R6:R7 DPH/DPL, R3 count.
 * Initial DPSEL0/1 intentionally synthetic; selected DPTR may be DPTR1.
 * Genuine original byte execution, synthetic strict XDATA and callback-free.
 */
#include "cpu.h"
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
enum { ROOTS=2,BANKS=4,DPS=2,COUNTS=4,SEEDS=2,EAS=2 };
static const unsigned lengths[COUNTS]={1,2,4,8};
typedef struct {uint8_t x[0x200];unsigned reads,writes,invalid;uint16_t last_w;} Bus;
static void must(int ok,const char *label){
 if(!ok){fprintf(stderr,"W2_REGDPTR_NATIVE_FAIL %s\n",label);exit(3);}
}
static unsigned parity_local(unsigned a){return __builtin_parity(a);}
static int read_x(void *ctx,uint16_t addr,uint8_t *v){
 Bus *b=ctx;(void)addr;(void)v;b->invalid++;return -1;
}
static int write_x(void *ctx,uint16_t addr,uint8_t v){
 Bus *b=ctx;
 if(addr<0x3400||addr>=0x3600){b->invalid++;return -1;}
 b->x[addr-0x3400]=v;b->writes++;b->last_w=addr;return 0;
}
int main(int argc,char **argv){
 must(argc==3||(argc==4&&strcmp(argv[3],"--bad-oracle")==0),"arguments");
 int bad=argc==4;
 FILE *f=fopen(argv[1],"rb");must(f!=NULL,"original private CODE input");
 uint8_t code[0xdf65];
 must(fread(code,1,sizeof code,f)==sizeof code&&fgetc(f)==EOF,"CODE original size");
 must(fclose(f)==0,"CODE fclose");
 must(!memcmp(code+0xaaec,"\x8e\x83\x8f\x82\xe4\xf0\xa3\xdd\xfc\x22",10),"original AAEC bytes");
 must(!memcmp(code+0xaaf6,"\x8e\x83\x8f\x82\xed\xf0\xa3\xdb\xfc\x22",10),"original AAF6 bytes");
 f=fopen(argv[2],"wx");must(f!=NULL,"new trace destination");
 unsigned cases=0,steps=0,selected1_writes=0,selected0_writes=0;
 for(unsigned root=0;root<ROOTS;root++)
 for(unsigned bank=0;bank<BANKS;bank++)
 for(unsigned dps=0;dps<DPS;dps++)
 for(unsigned ci=0;ci<COUNTS;ci++)
 for(unsigned bg=0;bg<SEEDS;bg++)
 for(unsigned ea=0;ea<EAS;ea++){
   unsigned count=lengths[ci],ptr=0x3430+bg*0x20u,ptr1=0x3510+bg*0x20u;
   unsigned selected=dps?ptr1:ptr;
   unsigned a=(19+17*ci+13*bg+7*bank+3*dps)&255;
   unsigned bb=0x5c^bg;
   unsigned psw=(a&0xe0)|(bank<<3)|parity_local(a);
   unsigned fill=(0x39+17*ci+9*ea+bg)&255u;
   unsigned finalA=root==0?0:fill;
   unsigned finalPSW=(psw&0xfe)|parity_local(finalA);
   uint8_t expect[256],exp_x[0x200];
   Bus bus={0};
   for(unsigned i=0;i<0x200;i++)bus.x[i]=(uint8_t)(i*13u+0x71u);
   memcpy(exp_x,bus.x,sizeof exp_x);
   for(unsigned i=0;i<count;i++)exp_x[selected+i-0x3400]=(uint8_t)finalA;
   w1_cpu cpu;emu_init(&cpu,code,sizeof code);
   cpu.ctx=&bus;cpu.xread=read_x;cpu.xwrite=write_x;
   cpu.pc=root==0?0xaaec:0xaaf6;
   for(unsigned i=0;i<256;i++)cpu.iram[i]=(uint8_t)(i*11u+a);
   cpu.iram[0xa1]=0x65;cpu.iram[0xa2]=0xdf;
   unsigned bo=bank*8u;
   cpu.iram[bo+3]=(uint8_t)(root==0?0x2a:count);
   cpu.iram[bo+5]=(uint8_t)(root==0?count:fill);
   cpu.iram[bo+6]=(uint8_t)(ptr>>8);
   cpu.iram[bo+7]=(uint8_t)(ptr&255);
   memcpy(expect,cpu.iram,sizeof expect);
   expect[bo+(root==0?5:3)]=0;
   if(bad&&root==0&&bank==0&&dps==0&&ci==0&&bg==0&&ea==0)exp_x[selected-0x3400]^=1;
   direct_put(&cpu,0xe0,(uint8_t)a);direct_put(&cpu,0xf0,(uint8_t)bb);
   direct_put(&cpu,0xd0,(uint8_t)psw);direct_put(&cpu,0x81,0xa2);
   direct_put(&cpu,0x82,0x44);direct_put(&cpu,0x83,0x12);
   direct_put(&cpu,0x84,(uint8_t)ptr1);direct_put(&cpu,0x85,(uint8_t)(ptr1>>8));
   direct_put(&cpu,0x86,(uint8_t)dps);
   direct_put(&cpu,0xa8,(uint8_t)(ea?0x84:0x04));
   unsigned n=0,writesites=0,loops=0;
   struct emu_fault fault;
   while(cpu.pc!=0xdf65&&n<60){
     unsigned pc=cpu.pc;
     if(pc==(root==0?0xaaf1:0xaafb))writesites++;
     if(pc==(root==0?0xaaf3:0xaafd))loops++;
     enum emu_reason why=emu_step_mapped_ie(&cpu,&fault,EMU_DUAL_DPTR_EXPERIMENTAL,0,NULL,1);
     if(why!=EMU_OK){fprintf(stderr,"ORIGINAL_REGDPTR_TRAP root=%u bank=%u dps=%u ci=%u bg=%u ea=%u pc=%04X why=%d faultaddr=%04X\n",root,bank,dps,ci,bg,ea,pc,(int)why,fault.address);exit(4);}
     n++;
   }
   must(cpu.pc==0xdf65&&n==(4u+3u*count)&&writesites==count&&loops==count,"actual original R6:R7 fill CPU control flow and count");
   must(bus.invalid==0&&bus.reads==0&&bus.writes==count,"strict XDATA writes only");
   must(memcmp(bus.x,exp_x,sizeof exp_x)==0,"full exact synthetic XDATA buffer");
   for(unsigned i=0;i<256;i++)if(cpu.iram[i]!=expect[i]){
      fprintf(stderr,"ORIGINAL_REGDPTR_IRAM_MISMATCH root=%u bank=%u dps=%u ci=%u bg=%u ea=%u byte=%02X got=%02X expected=%02X\n",root,bank,dps,ci,bg,ea,i,cpu.iram[i],expect[i]);exit(6);
   }
   must(direct_get(&cpu,0xe0)==finalA&&direct_get(&cpu,0xf0)==bb,"ACC/B original");
   must(direct_get(&cpu,0xd0)==finalPSW&&direct_get(&cpu,0x81)==0xa0,"original ACC parity PSW/SP after RET");
   must(direct_get(&cpu,0x82)==((dps?ptr:ptr+count)&255u)&&direct_get(&cpu,0x83)==((dps?ptr:ptr+count)>>8),"original DPH/DPL from R6:R7");
   must((unsigned)(direct_get(&cpu,0x84)|(direct_get(&cpu,0x85)<<8))==(dps?ptr1+count:ptr1),"original selected DPTR1");
   must(direct_get(&cpu,0x86)==dps&&direct_get(&cpu,0xa8)==(ea?0x84:0x04),"DPS and original EA unchanged");
   fprintf(f,"%u\t%u\t%u\t%u\t%u\t%u\t%u\t%04X\t%02X\t%02X\t%02X\t%02X\t%04X\t%04X\t%02X\t%02X\t%u\t%u\t%u\t",
      root,bank,dps,ci,bg,ea,n,(unsigned)cpu.pc,
      (unsigned)direct_get(&cpu,0xe0),(unsigned)direct_get(&cpu,0xf0),
      (unsigned)direct_get(&cpu,0xd0),(unsigned)direct_get(&cpu,0x81),
      (unsigned)(direct_get(&cpu,0x82)|(direct_get(&cpu,0x83)<<8)),
      (unsigned)(direct_get(&cpu,0x84)|(direct_get(&cpu,0x85)<<8)),
      (unsigned)direct_get(&cpu,0x86),(unsigned)direct_get(&cpu,0xa8),
      bus.writes,writesites,loops);
   for(unsigned i=0;i<256;i++)fprintf(f,"%02X",(unsigned)cpu.iram[i]);
   fputc('\n',f);
   cases++;steps+=n;
   if(dps)selected1_writes+=count;
   else selected0_writes+=count;
 }
 must(fclose(f)==0,"trace fclose");
 printf("ORIGINAL_W2_REG_DPTR_AAEC_AAF6_NATIVE_PASS cases=%u steps=%u selected_DPTR0_writes=%u selected_DPTR1_writes=%u\n",cases,steps,selected0_writes,selected1_writes);
 return 0;
}
