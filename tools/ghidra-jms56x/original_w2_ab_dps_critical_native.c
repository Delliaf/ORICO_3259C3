/*
 * Unmodified original W2 AB00 and AB1C, two dual-DPTR copy routines.
 * Executes actual original 8051 C=EA; CLR EA; DPS0; INC DPS; MOVX/MOVC;
 * DEC DPS; MOVX; DJNZ R3; MOV EA,C; RET, with explicit virtual IE A8 byte.
 * No interrupt is injected; 8051 EA is a modeled enable bit, not silicon IRQ.
 */
#include "cpu.h"
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
enum { ROOTS=2,BANKS=4,EAS=2,DPS=2,COUNTS=4,SEEDS=2 };
static const unsigned lengths[COUNTS]={1,2,4,8};
typedef struct {
  uint8_t x[0x200];
  unsigned read_count,write_count,bad;
  uint16_t last_r,last_w;
} Bus;
static void must(int ok,const char *label){
  if(!ok){fprintf(stderr,"W2_AB_DPS_NATIVE_FAIL %s\n",label);exit(3);}
}
static unsigned parity_local(unsigned a){
  unsigned v=0;for(unsigned i=0;i<8;i++)v^=(a>>i)&1u;return v;
}
static int read_x(void *ctx,uint16_t addr,uint8_t *v){
  Bus *b=(Bus*)ctx;
  if(addr<0x3400||addr>=0x3600){b->bad++;return -1;}
  b->read_count++;b->last_r=addr;*v=b->x[addr-0x3400];return 0;
}
static int write_x(void *ctx,uint16_t addr,uint8_t v){
  Bus *b=(Bus*)ctx;
  if(addr<0x3400||addr>=0x3600){b->bad++;return -1;}
  b->write_count++;b->last_w=addr;b->x[addr-0x3400]=v;return 0;
}
int main(int argc,char **argv){
  must(argc==3||(argc==4&&strcmp(argv[3],"--bad-oracle")==0),"arguments");
  unsigned bad=argc==4;
  FILE *f=fopen(argv[1],"rb");must(f!=NULL,"original private CODE input");
  uint8_t code[0xdf65];
  must(fread(code,1,sizeof code,f)==sizeof code&&fgetc(f)==EOF,"CODE original size");
  must(fclose(f)==0,"CODE fclose");
  must(!memcmp(code+0xab00,"\xa2\xaf\xc2\xaf\x8c\x83\x8d\x82\x8e\x85\x8f\x84\x75\x86\x00\x05\x86",17),"AB00 critical prefix");
  must(!memcmp(code+0xab13,"\x15\x86\xf0\xa3\xdb\xf6\x92\xaf\x22",9),"AB00 critical suffix");
  must(!memcmp(code+0xab1c,"\xa2\xaf\xc2\xaf\x8c\x83\x8d\x82\x8e\x85\x8f\x84\x75\x86\x00\x05\x86",17),"AB1C critical prefix");
  must(!memcmp(code+0xab2b,"\x05\x86\xe4\x93\xa3\x15\x86\xf0\xa3\xdb\xf5\x92\xaf\x22",14),"AB1C critical suffix");
  f=fopen(argv[2],"wx");must(f!=NULL,"new trace destination");
  unsigned cases=0,steps=0,ea_off_dps1=0,ea_restored=0;
  for(unsigned root=0;root<ROOTS;root++)
  for(unsigned bank=0;bank<BANKS;bank++)
  for(unsigned ea=0;ea<EAS;ea++)
  for(unsigned dps=0;dps<DPS;dps++)
  for(unsigned ci=0;ci<COUNTS;ci++)
  for(unsigned bg=0;bg<SEEDS;bg++){
    unsigned count=lengths[ci];
    unsigned a=(19+17*ci+13*bg+7*bank+3*dps)&255;
    unsigned bb=0x5c^bg;
    unsigned psw=(a&0xe0)|(bank<<3)|parity_local(a);
    unsigned initialIE=(ea?0x84:0x04);
    unsigned src=root==0?0x3420+(bg*0x20):0x5600+(bg*0x20);
    unsigned dest=0x3500+(bg*0x20);
    unsigned finalA=root==0?((src+count-1u)*7u+0x31u)&255u:code[src+count-1u];
    unsigned finalPSW=(psw&0x7e)|(ea<<7)|parity_local(finalA);
    uint8_t expected[256],exp_x[0x200];
    Bus bus={0};
    for(unsigned i=0;i<0x200;i++)bus.x[i]=(uint8_t)((i*7u+0x31u)&255);
    memcpy(exp_x,bus.x,sizeof exp_x);
    for(unsigned i=0;i<count;i++){
      unsigned v=root==0?bus.x[src+i-0x3400]:code[src+i];
      exp_x[dest+i-0x3400]=(uint8_t)v;
    }
    w1_cpu cpu;emu_init(&cpu,code,sizeof code);
    cpu.ctx=&bus;cpu.xread=read_x;cpu.xwrite=write_x;
    cpu.pc=root==0?0xab00:0xab1c;
    for(unsigned i=0;i<256;i++)cpu.iram[i]=(uint8_t)(i*11u+a);
    cpu.iram[0xa1]=0x65;cpu.iram[0xa2]=0xdf;
    unsigned bo=bank*8u;
    cpu.iram[bo+3]=(uint8_t)count;
    cpu.iram[bo+4]=(uint8_t)(dest>>8);
    cpu.iram[bo+5]=(uint8_t)dest;
    cpu.iram[bo+6]=(uint8_t)(src>>8);
    cpu.iram[bo+7]=(uint8_t)src;
    memcpy(expected,cpu.iram,sizeof expected);
    expected[bo+3]=0;
    if(bad&&root==0&&bank==0&&ea==0&&dps==0&&ci==0&&bg==0)exp_x[dest-0x3400]^=1u;
    direct_put(&cpu,0xe0,(uint8_t)a);
    direct_put(&cpu,0xf0,(uint8_t)bb);
    direct_put(&cpu,0xd0,(uint8_t)psw);
    direct_put(&cpu,0x81,0xa2);
    direct_put(&cpu,0x82,0x34);direct_put(&cpu,0x83,0x12);
    direct_put(&cpu,0x84,0x54);direct_put(&cpu,0x85,0x76);
    direct_put(&cpu,0x86,(uint8_t)dps);
    direct_put(&cpu,0xa8,(uint8_t)initialIE);
    unsigned n=0,saw_dps1=0,saw_masked=0,saw_restore=0;
    struct emu_fault fault;
    while(cpu.pc!=0xdf65&&n<150){
      unsigned pc=cpu.pc;
      unsigned currentDps=direct_get(&cpu,0x86);
      unsigned currentIE=direct_get(&cpu,0xa8);
      if((root==0 && pc>=0xab11 && pc<=0xab13)||(root==1 && pc>=0xab2d && pc<=0xab30)){
         if(currentDps!=1){fprintf(stderr,"ORIGINAL_AB_DPS_GUARD_WINDOW_WRONG_SELECTOR pc=%04X DPS=%u\n",pc,currentDps);exit(6);}
         if((currentIE&0x80u)!=0){
           fprintf(stderr,"ORIGINAL_AB_DPS_EA_GUARD_FAIL root=%u pc=%04X dpSel=%u IE=%02X\n",root,pc,currentDps,currentIE);exit(6);
         }
         saw_dps1++;saw_masked++;
      }
      if(pc==(root==0?0xab19:0xab36))saw_restore++;
      enum emu_reason why=emu_step_mapped_ie(&cpu,&fault,EMU_DUAL_DPTR_EXPERIMENTAL,0,NULL,1);
      if(why!=EMU_OK){fprintf(stderr,"W2_AB_DPS_NATIVE_TRAP root=%u bank=%u ea=%u dps=%u ci=%u bg=%u pc=%04X reason=%d address=%04X\n",root,bank,ea,dps,ci,bg,pc,(int)why,fault.address);exit(4);}
      n++;
    }
    must(cpu.pc==0xdf65&&n<150&&saw_dps1==count*(root==0?3u:4u)&&saw_restore==1,"original CPU exited dual-DPTR loop/EA guard");
    must(bus.bad==0&&bus.read_count==(root==0?count:0)&&bus.write_count==count,"strict XDATA original read/write count");
    must(memcmp(bus.x,exp_x,sizeof exp_x)==0,"original full synthetic XDATA buffer copied");
    for(unsigned i=0;i<256;i++)if(cpu.iram[i]!=expected[i]){
      fprintf(stderr,"ORIGINAL_AB_DPS_IRAM_MISMATCH root=%u bank=%u ea=%u dps=%u ci=%u bg=%u at=%02X got=%02X exp=%02X\n",root,bank,ea,dps,ci,bg,i,cpu.iram[i],expected[i]);exit(6);
    }
    must(direct_get(&cpu,0xe0)==finalA&&direct_get(&cpu,0xf0)==bb,"ACC/B original");
    must(direct_get(&cpu,0xd0)==finalPSW&&direct_get(&cpu,0x81)==0xa0,"PSW carry overwritten EA, RET stack");
    must(direct_get(&cpu,0x82)==((dest+count)&255u)&&direct_get(&cpu,0x83)==((dest+count)>>8),"original DPTR0 last dest+count");
    must(direct_get(&cpu,0x84)==((src+count)&255u)&&direct_get(&cpu,0x85)==((src+count)>>8),"original DPTR1 last src+count");
    must(direct_get(&cpu,0x86)==0,"original DPS remains0 on return");
    must(direct_get(&cpu,0xa8)==initialIE,"original EA restored");
    fprintf(f,"%u\t%u\t%u\t%u\t%u\t%u\t%u\t%04X\t%02X\t%02X\t%02X\t%02X\t%04X\t%04X\t%02X\t%02X\t%u\t%u\t%u\t%u\t",
      root,bank,ea,dps,ci,bg,n,(unsigned)cpu.pc,
      (unsigned)direct_get(&cpu,0xe0),(unsigned)direct_get(&cpu,0xf0),
      (unsigned)direct_get(&cpu,0xd0),(unsigned)direct_get(&cpu,0x81),
      (unsigned)(direct_get(&cpu,0x82)|(direct_get(&cpu,0x83)<<8)),
      (unsigned)(direct_get(&cpu,0x84)|(direct_get(&cpu,0x85)<<8)),
      (unsigned)direct_get(&cpu,0x86),(unsigned)direct_get(&cpu,0xa8),
      bus.read_count,bus.write_count,saw_dps1,saw_restore);
    for(unsigned i=0;i<256;i++)fprintf(f,"%02X",(unsigned)cpu.iram[i]);
    fputc('\n',f);
    cases++;steps+=n;ea_off_dps1+=saw_masked;ea_restored+=saw_restore;
  }
  must(fclose(f)==0,"trace fclose");
  printf("ORIGINAL_W2_AB_DPS_CRITICAL_NATIVE_PASS cases=%u steps=%u selected_DPS1_guarded=%u EA_restored=%u\n",cases,steps,ea_off_dps1,ea_restored);
  return 0;
}
