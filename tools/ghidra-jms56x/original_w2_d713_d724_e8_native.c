/*
 * Original W2 D713 and D724 SFR E8 gates. Exact original 8051 instruction
 * execution until either genuine RET (guard off) or strict native EMU_SFR
 * atomic refusal at actual D71E/D72F (guard on). IE/EA A8 opt-in latch.
 * No assumed physical E8 semantics, no artificial continued target state.
 */
#include "cpu.h"
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
enum { ROOTS=2,BANKS=4,GATES=2,BITS=4,SEEDS=2,BGS=2 };
static void must(int ok,const char *label){
 if(!ok){fprintf(stderr,"W2_D713_D724_E8_NATIVE_FAIL %s\n",label);exit(3);}
}
static unsigned parity_local(unsigned a){
 unsigned p=0;for(unsigned i=0;i<8;i++)p^=(a>>i)&1u;return p;
}
int main(int argc,char **argv){
 must(argc==3||(argc==4&&strcmp(argv[3],"--bad-oracle")==0),"arguments");
 unsigned bad=argc==4;
 FILE *f=fopen(argv[1],"rb");must(f!=NULL,"original private CODE input");
 uint8_t code[0xdf65];
 must(fread(code,1,sizeof code,f)==sizeof code&&fgetc(f)==EOF,"CODE original size");
 must(fclose(f)==0,"CODE fclose");
 must(!memcmp(code+0xd713,"\x30\x08\x0d\xa2\x05\x92\xa8\xa2\x04\x92\xaf\x85\x6e\xe8\xc2\x08\x22",17),"D713 original JNB and E8 gate");
 must(!memcmp(code+0xd724,"\x30\x0b\x0d\xa2\x0a\x92\xa8\xa2\x09\x92\xaf\x85\x6f\xe8\xc2\x0b\x22",17),"D724 original JNB and E8 gate");
 f=fopen(argv[2],"wx");must(f!=NULL,"new trace destination");
 unsigned cases=0,steps=0,refusals=0,returns=0;
 for(unsigned root=0;root<ROOTS;root++)
 for(unsigned bank=0;bank<BANKS;bank++)
 for(unsigned gate=0;gate<GATES;gate++)
 for(unsigned bits=0;bits<BITS;bits++)
 for(unsigned seed=0;seed<SEEDS;seed++)
 for(unsigned bg=0;bg<BGS;bg++){
   unsigned a=(19+17*bits+13*bg+7*bank+3*seed)&255u;
   unsigned b=0x5c^bg;
   unsigned psw=(a&0xe0)|(bank<<3)|parity_local(a);
   unsigned initialIE=(seed?0x96:0x16);
   unsigned initialE8=0x37u^seed;
   unsigned e8Payload=(root?0x5c:0xa6)^bg;
   unsigned pcStart=root?0xd724:0xd713;
   unsigned pcTrap=root?0xd72f:0xd71e;
   unsigned pcEnd=gate?pcTrap:0xdf65;
   unsigned expectedIE=gate?((initialIE&0x7eu)|(bits&1u)|((bits&2u)<<6)):initialIE;
   unsigned expectedPSW=gate?((psw&0x7fu)|((bits&2u)<<6)):psw;
   uint8_t expected[256];
   w1_cpu cpu;emu_init(&cpu,code,sizeof code);
   cpu.pc=(uint16_t)pcStart;
   for(unsigned i=0;i<256;i++)cpu.iram[i]=(uint8_t)(i*11u+a);
   cpu.iram[0xa1]=0x65;cpu.iram[0xa2]=0xdf;
   if(root==0){
      cpu.iram[0x20]=(uint8_t)((cpu.iram[0x20]&~0x30u)|((bits&1u)<<5)|((bits&2u)<<3));
      cpu.iram[0x21]=(uint8_t)((cpu.iram[0x21]&~0x01u)|gate);
      cpu.iram[0x6e]=(uint8_t)e8Payload;
   } else {
      cpu.iram[0x21]=(uint8_t)((cpu.iram[0x21]&~0x0eu)|((bits&1u)<<2)|(bits&2u)|(gate<<3));
      cpu.iram[0x6f]=(uint8_t)e8Payload;
   }
   memcpy(expected,cpu.iram,sizeof expected);
   if(bad&&root==0&&bank==0&&gate==1&&bits==0&&seed==0&&bg==0)
      expectedIE^=1u;
   direct_put(&cpu,0xe0,(uint8_t)a);direct_put(&cpu,0xf0,(uint8_t)b);
   direct_put(&cpu,0xd0,(uint8_t)psw);direct_put(&cpu,0x81,0xa2);
   direct_put(&cpu,0x82,0x34);direct_put(&cpu,0x83,0x12);
   direct_put(&cpu,0x84,0x54);direct_put(&cpu,0x85,0x76);direct_put(&cpu,0x86,(uint8_t)seed);
   direct_put(&cpu,0xa8,(uint8_t)initialIE);direct_put(&cpu,0xe8,(uint8_t)initialE8);
   unsigned n=0;
   struct emu_fault fault;
   while(cpu.pc!=pcEnd&&n<20){
      unsigned pc=cpu.pc;
      enum emu_reason why=emu_step_mapped_ie(&cpu,&fault,EMU_DUAL_DPTR_EXPERIMENTAL,0,NULL,1);
      if(why!=EMU_OK){fprintf(stderr,"W2_D713_D724_E8_PRETRAP root=%u gate=%u pc=%04X why=%d faultaddr=%04X\n",root,gate,pc,(int)why,fault.address);exit(4);}
      n++;
   }
   must(cpu.pc==pcEnd && n==(gate?5u:2u),"original conditional gate and strict frontier");
   if(gate){
      w1_cpu snapshot=cpu;
      enum emu_reason why=emu_step_mapped_ie(&cpu,&fault,EMU_DUAL_DPTR_EXPERIMENTAL,0,NULL,1);
      must(why==EMU_SFR&&fault.address==0xe8&&fault.pc==pcTrap,"strict original native unmodeled SFR E8 refusal exactly at source site");
      must(memcmp(&snapshot,&cpu,sizeof cpu)==0,"strict original native refuses before mutating ANY CPU state");
      refusals++;
   } else returns++;
   must(memcmp(cpu.iram,expected,sizeof expected)==0,"all original IRAM bytes unchanged");
   must(direct_get(&cpu,0xe0)==a&&direct_get(&cpu,0xf0)==b,"original ACC/B");
   must(direct_get(&cpu,0xd0)==expectedPSW&&direct_get(&cpu,0x81)==(gate?0xa2:0xa0),"original PSW.CY and RET stack");
   must(direct_get(&cpu,0x82)==0x34&&direct_get(&cpu,0x83)==0x12&&
        direct_get(&cpu,0x84)==0x54&&direct_get(&cpu,0x85)==0x76&&
        direct_get(&cpu,0x86)==seed,"original both DPTRs and DPS preserved");
   if(direct_get(&cpu,0xa8)!=expectedIE){
      fprintf(stderr,"ORIGINAL_E8_IE_ORACLE_MISMATCH root=%u bank=%u gate=%u bits=%u seed=%u bg=%u IE=%02X expected=%02X\n",root,bank,gate,bits,seed,bg,direct_get(&cpu,0xa8),expectedIE);exit(6);
   }
   must(direct_get(&cpu,0xe8)==initialE8,"unmodeled E8 unchanged before trap");
   fprintf(f,"%u\t%u\t%u\t%u\t%u\t%u\t%u\t%04X\t%02X\t%02X\t%02X\t%02X\t%04X\t%04X\t%02X\t%02X\t%02X\t%u\t",
     root,bank,gate,bits,seed,bg,n,(unsigned)cpu.pc,
     (unsigned)direct_get(&cpu,0xe0),(unsigned)direct_get(&cpu,0xf0),
     (unsigned)direct_get(&cpu,0xd0),(unsigned)direct_get(&cpu,0x81),
     (unsigned)(direct_get(&cpu,0x82)|(direct_get(&cpu,0x83)<<8)),
     (unsigned)(direct_get(&cpu,0x84)|(direct_get(&cpu,0x85)<<8)),
     (unsigned)direct_get(&cpu,0x86),(unsigned)direct_get(&cpu,0xa8),
     (unsigned)direct_get(&cpu,0xe8),gate);
   for(unsigned i=0;i<256;i++)fprintf(f,"%02X",(unsigned)cpu.iram[i]);
   fputc('\n',f);
   cases++;steps+=n;
 }
 must(fclose(f)==0,"trace fclose");
 printf("ORIGINAL_W2_D713_D724_E8_NATIVE_PASS cases=%u steps_before_frontier=%u atomic_SFR_E8_refusals=%u original_RET=%u\n",cases,steps,refusals,returns);
 return 0;
}
