/*
 * ORIGINAL W2 59F7 generic byte-read gate, R3=0: MOV A,@R1 IRAM;
 * R3=1: R1/R2->DPTR0 then MOVX A,@DPTR (selected DPS0/1);
 * R3=2: R1/R2->DPTR0 then MOVC A,@A+DPTR original CODE (DPS0/1).
 * R3=FE: STOP before original unmodeled MOVX A,@R1 at 5A07.
 * Source PC, RAM/XDATA inputs, DPS are synthetic, actual original bytes unchanged.
 */
#include "cpu.h"
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
enum {MODES=4,BANKS=4,DPS=2,SEEDS=2,EAS=2};
static const unsigned modes[MODES]={0,1,2,0xfe};
typedef struct {uint8_t x[0x200];unsigned reads,writes,invalid;uint16_t last_r;} Bus;
static void must(int ok,const char *label){
 if(!ok){fprintf(stderr,"W2_R1R2_NATIVE_FAIL %s\n",label);exit(3);}
}
static unsigned parity_local(unsigned a){return __builtin_parity(a);}
static int read_x(void *ctx,uint16_t addr,uint8_t *v){
 Bus *b=ctx;
 if(addr<0x3400||addr>=0x3600){b->invalid++;return -1;}
 b->reads++;b->last_r=addr;*v=b->x[addr-0x3400];return 0;
}
static int write_x(void *ctx,uint16_t addr,uint8_t v){
 Bus *b=ctx;(void)addr;(void)v;b->invalid++;return -1;
}
int main(int argc,char **argv){
 must(argc==3||(argc==4&&strcmp(argv[3],"--bad-oracle")==0),"arguments");
 unsigned bad=argc==4;
 FILE *f=fopen(argv[1],"rb");must(f!=NULL,"original private CODE input");
 uint8_t code[0xdf65];
 must(fread(code,1,sizeof code,f)==sizeof code&&fgetc(f)==EOF,"CODE original size");
 must(fclose(f)==0,"CODE fclose");
 must(!memcmp(code+0x59f7,"\xbb\x01\x06\x89\x82\x8a\x83\xe0\x22\x50\x02\xe7\x22\xbb\xfe\x02\xe3\x22\x89\x82\x8a\x83\xe4\x93\x22",25),"original 59F7..5A0F four source modes");
 f=fopen(argv[2],"wx");must(f!=NULL,"new trace destination");
 unsigned cases=0,steps=0,ext_reads=0,iram_reads=0,code_reads=0,frontiers=0;
 for(unsigned mi=0;mi<MODES;mi++)
 for(unsigned bank=0;bank<BANKS;bank++)
 for(unsigned dps=0;dps<DPS;dps++)
 for(unsigned bg=0;bg<SEEDS;bg++)
 for(unsigned ea=0;ea<EAS;ea++){
   unsigned mode=modes[mi],ptr=0x3431+bg*0x10u,ptr1=0x3510+bg*0x10u;
   unsigned ptrLow=ptr&255u;
   unsigned a=(19+17*mi+13*bg+7*bank+3*dps)&255;
   unsigned bb=0x5c^bg;
   unsigned psw=(a&0xe0)|(bank<<3)|parity_local(a);
   unsigned finalPC=mi==3?0x5a07:0xdf65;
   Bus bus={0};
   for(unsigned i=0;i<0x200;i++)bus.x[i]=(uint8_t)(i*13u+0x71u);
   w1_cpu cpu;emu_init(&cpu,code,sizeof code);
   cpu.ctx=&bus;cpu.xread=read_x;cpu.xwrite=write_x;
   cpu.pc=0x59f7;
   for(unsigned i=0;i<256;i++)cpu.iram[i]=(uint8_t)(i*11u+a);
   cpu.iram[0xa1]=0x65;cpu.iram[0xa2]=0xdf;
   unsigned bo=bank*8u;
   cpu.iram[bo+1]=(uint8_t)ptrLow;
   cpu.iram[bo+2]=(uint8_t)(ptr>>8);
   cpu.iram[bo+3]=(uint8_t)mode;
   uint8_t expected[256];memcpy(expected,cpu.iram,sizeof expected);
   unsigned address=dps?ptr1:ptr;
   unsigned finalA=mi==0?expected[ptrLow]:(mi==1?bus.x[address-0x3400]:(mi==2?code[address]:a));
   unsigned finalCY=(mi==0||mi==2)?1:0;
   unsigned finalPSW=mi==3?((psw&0x7e)|parity_local(a)):(psw&0x7e)|(finalCY<<7)|parity_local(finalA);
   if(bad&&mi==1&&bank==0&&dps==0&&bg==0&&ea==0)finalA^=1u;
   direct_put(&cpu,0xe0,(uint8_t)a);direct_put(&cpu,0xf0,(uint8_t)bb);
   direct_put(&cpu,0xd0,(uint8_t)psw);direct_put(&cpu,0x81,0xa2);
   direct_put(&cpu,0x82,0x44);direct_put(&cpu,0x83,0x12);
   direct_put(&cpu,0x84,(uint8_t)ptr1);direct_put(&cpu,0x85,(uint8_t)(ptr1>>8));
   direct_put(&cpu,0x86,(uint8_t)dps);
   direct_put(&cpu,0xa8,(uint8_t)(ea?0x84:0x04));
   unsigned n=0,readsite=0,code_site=0,iram_site=0;
   struct emu_fault fault;
   while(cpu.pc!=finalPC&&n<20){
     unsigned pc=cpu.pc;
     if(pc==0x59fe)readsite++;
     if(pc==0x5a0e)code_site++;
     if(pc==0x5a02)iram_site++;
     enum emu_reason why=emu_step_mapped_ie(&cpu,&fault,EMU_DUAL_DPTR_EXPERIMENTAL,0,NULL,1);
     if(why!=EMU_OK){fprintf(stderr,"W2_R1R2_NATIVE_TRAP mi=%u bank=%u dps=%u bg=%u ea=%u pc=%04X why=%d faultaddr=%04X\n",mi,bank,dps,bg,ea,pc,(int)why,fault.address);exit(4);}
     n++;
   }
   unsigned expectedSteps=mi==0?4:(mi==1?5:(mi==2?8:3));
   must(cpu.pc==finalPC&&n==expectedSteps&&readsite==(mi==1)&&code_site==(mi==2)&&iram_site==(mi==0),"original instruction flow branch gates, selected XDATA/CODE");
   must(bus.invalid==0&&bus.reads==(mi==1)&&bus.writes==0,"exact XDATA synthetic source event");
   if(mi==1)must(bus.last_r==address,"actual effective source XDATA pointer");
   must(memcmp(cpu.iram,expected,sizeof expected)==0,"no IRAM mutations");
   if(direct_get(&cpu,0xe0)!=finalA){
     fprintf(stderr,"ORIGINAL_R1R2_ACC_ORACLE_MISMATCH mi=%u bank=%u dps=%u bg=%u ea=%u got=%02X exp=%02X\n",mi,bank,dps,bg,ea,direct_get(&cpu,0xe0),finalA);exit(6);
   }
   if(direct_get(&cpu,0xf0)!=bb||direct_get(&cpu,0xd0)!=finalPSW){fprintf(stderr,"ORIGINAL_R1R2_PSW_MISMATCH mi=%u bank=%u dps=%u bg=%u ea=%u gotPSW=%02X expPSW=%02X gotB=%02X expB=%02X\n",mi,bank,dps,bg,ea,direct_get(&cpu,0xd0),finalPSW,direct_get(&cpu,0xf0),bb);exit(6);}
   must(direct_get(&cpu,0x81)==(mi==3?0xa2:0xa0),"original SP return or pre-unqualified frontier");
   must((unsigned)(direct_get(&cpu,0x82)|(direct_get(&cpu,0x83)<<8))==(mi==1||mi==2?ptr:0x1244),"R1/R2 to DPL/DPH only when source mode selects it");
   must((unsigned)(direct_get(&cpu,0x84)|(direct_get(&cpu,0x85)<<8))==ptr1,"selected DPTR1 not overwritten by SFR82/83");
   must(direct_get(&cpu,0x86)==dps&&direct_get(&cpu,0xa8)==(ea?0x84:0x04),"DPS EA unchanged");
   fprintf(f,"%u\t%u\t%u\t%u\t%u\t%u\t%04X\t%02X\t%02X\t%02X\t%02X\t%04X\t%04X\t%02X\t%02X\t%u\t%u\t%u\t%u\t",
     mi,bank,dps,bg,ea,n,(unsigned)cpu.pc,
     (unsigned)direct_get(&cpu,0xe0),(unsigned)direct_get(&cpu,0xf0),
     (unsigned)direct_get(&cpu,0xd0),(unsigned)direct_get(&cpu,0x81),
     (unsigned)(direct_get(&cpu,0x82)|(direct_get(&cpu,0x83)<<8)),
     (unsigned)(direct_get(&cpu,0x84)|(direct_get(&cpu,0x85)<<8)),
     (unsigned)direct_get(&cpu,0x86),(unsigned)direct_get(&cpu,0xa8),
     bus.reads,readsite,code_site,iram_site);
   for(unsigned i=0;i<256;i++)fprintf(f,"%02X",(unsigned)cpu.iram[i]);
   fputc('\n',f);
   cases++;steps+=n;ext_reads+=readsite;iram_reads+=iram_site;code_reads+=code_site;frontiers+=(mi==3);
 }
 must(fclose(f)==0,"trace fclose");
 printf("ORIGINAL_W2_R1R2_59F7_NATIVE_PASS cases=%u steps=%u XDATA_reads=%u CODE_reads=%u IRAM_reads=%u 5A07_frontiers=%u\n",cases,steps,ext_reads,code_reads,iram_reads,frontiers);
 return 0;
}
