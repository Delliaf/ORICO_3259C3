/*
 * Original W2 CPU 0003 -> 976A prologue -> 977D DPTR selected increment ->
 * status000F=0, status000E=0 -> 97CE five POP; stop BEFORE 97D8 RETI.
 * No IRQ controller or physical event; native explicit IRQ context absent.
 */
#include "cpu.h"
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
typedef struct {unsigned reads,writes,invalid;} Bus;
static void must(int ok,const char *label){
 if(!ok){fprintf(stderr,"W2_IRQ0003_RETURN_NATIVE_FAIL %s\n",label);exit(3);}
}
static unsigned parity_local(unsigned a){
 unsigned p=0;for(unsigned i=0;i<8;i++)p^=(a>>i)&1u;return p;
}
static int read_x(void *ctx,uint16_t addr,uint8_t *v){
 Bus *b=(Bus*)ctx;
 if(addr!=0x000e&&addr!=0x000f){b->invalid++;return -1;}
 b->reads++;*v=0;return 0;
}
static int write_x(void *ctx,uint16_t addr,uint8_t v){
 Bus *b=(Bus*)ctx;(void)addr;(void)v;b->invalid++;return -1;
}
int main(int argc,char **argv){
 must(argc==3||(argc==4&&strcmp(argv[3],"--bad-oracle")==0),"arguments");
 unsigned bad=argc==4;
 FILE *f=fopen(argv[1],"rb");must(f!=NULL,"original private CODE input");
 uint8_t code[0xdf65];
 must(fread(code,1,sizeof code,f)==sizeof code&&fgetc(f)==EOF,"CODE original size");must(fclose(f)==0,"CODE fclose");
 must(!memcmp(code+0x0003,"\x02\x97\x6a",3),"original vector");
 must(!memcmp(code+0x97ce,"\xd0\xd0\xd0\x82\xd0\x83\xd0\xf0\xd0\xe0\x32",11),"original five POP and RETI");
 f=fopen(argv[2],"wx");must(f!=NULL,"new trace destination");
 unsigned cases=0,steps=0,changed_selected=0;
 for(unsigned bank=0;bank<4;bank++)
 for(unsigned dps=0;dps<2;dps++)
 for(unsigned bg=0;bg<2;bg++)
 for(unsigned mask=0;mask<4;mask++){
    unsigned a=(13+41*mask+19*bg+7*bank+3*dps)&255u;
    unsigned b=0x53^bg;
    unsigned psw=(a&0xe0)|(bank<<3)|parity_local(a);
    Bus bus={0};
    w1_cpu cpu;emu_init(&cpu,code,sizeof code);
    cpu.ctx=&bus;cpu.xread=read_x;cpu.xwrite=write_x;
    cpu.pc=0x0003;
    for(unsigned i=0;i<256;i++)cpu.iram[i]=(uint8_t)(i*17u+a);
    cpu.iram[0x2e]|=4u;
    cpu.iram[0xa1]=0x65;cpu.iram[0xa2]=0xdf;
    uint8_t expected[256];memcpy(expected,cpu.iram,sizeof expected);
    expected[0xa3]=(uint8_t)a;expected[0xa4]=(uint8_t)b;
    expected[0xa5]=0x12;expected[0xa6]=0x34;expected[0xa7]=(uint8_t)psw;
    expected[0x32]=0;expected[0x33]=0;
    if(bad&&bank==0&&dps==0&&bg==0&&mask==0)expected[0xa5]^=1u;
    direct_put(&cpu,0xe0,(uint8_t)a);direct_put(&cpu,0xf0,(uint8_t)b);
    direct_put(&cpu,0xd0,(uint8_t)psw);direct_put(&cpu,0x81,0xa2);
    direct_put(&cpu,0x82,0x34);direct_put(&cpu,0x83,0x12);
    direct_put(&cpu,0x84,0x54);direct_put(&cpu,0x85,0x76);direct_put(&cpu,0x86,(uint8_t)dps);
    unsigned n=0,prologue=0,epilogue=0,reti=0;struct emu_fault fault;
    while(cpu.pc!=0x97d8 && n<60){
      unsigned pc=cpu.pc;
      if(pc==0x976a)prologue++;
      if(pc==0x97ce)epilogue++;
      if(pc==0x97d8)reti++;
      enum emu_reason why=emu_step_profile(&cpu,&fault,EMU_DUAL_DPTR_EXPERIMENTAL);
      if(why!=EMU_OK){fprintf(stderr,"W2_IRQ0003_RETURN_NATIVE_TRAP bank=%u dps=%u bg=%u mask=%u pc=%04X why=%d faultaddr=%04X\n",bank,dps,bg,mask,pc,(int)why,fault.address);exit(4);}
      n++;
    }
    must(cpu.pc==0x97d8&&prologue==1&&epilogue==1&&reti==0,"original vector prologue/epilogue at RETI frontier");
    must(bus.invalid==0&&bus.reads==2&&bus.writes==0,"original exactly two allowed status reads");
    for(unsigned i=0;i<256;i++)if(cpu.iram[i]!=expected[i]){
      fprintf(stderr,"ORIGINAL_IRQ_RETURN_IRAM_MISMATCH bank=%u dps=%u bg=%u mask=%u at=%02X got=%02X expected=%02X\n",bank,dps,bg,mask,i,cpu.iram[i],expected[i]);exit(6);
    }
    must(direct_get(&cpu,0xe0)==a&&direct_get(&cpu,0xf0)==b&&direct_get(&cpu,0xd0)==psw,"original ACC/B/PSW restored");
    must(direct_get(&cpu,0x81)==0xa2,"original SP restored before RETI with synthetic caller frame");
    must(direct_get(&cpu,0x82)==0x34&&direct_get(&cpu,0x83)==0x12,"original DPL0/DPH0 restored");
    must(direct_get(&cpu,0x84)==(dps?0x0f:0x54)&&direct_get(&cpu,0x85)==(dps?0x00:0x76),"DPTR1 clobber if Dps1");
    must(direct_get(&cpu,0x86)==dps,"DPS kept");
    fprintf(f,"%u\t%u\t%u\t%u\t%u\t%04X\t%02X\t%02X\t%02X\t%02X\t%04X\t%04X\t%02X\t%u\t%u\t%u\t%u\t",
      bank,dps,bg,mask,n,(unsigned)cpu.pc,
      (unsigned)direct_get(&cpu,0xe0),(unsigned)direct_get(&cpu,0xf0),
      (unsigned)direct_get(&cpu,0xd0),(unsigned)direct_get(&cpu,0x81),
      (unsigned)(direct_get(&cpu,0x82)|(direct_get(&cpu,0x83)<<8)),
      (unsigned)(direct_get(&cpu,0x84)|(direct_get(&cpu,0x85)<<8)),
      (unsigned)direct_get(&cpu,0x86),bus.reads,prologue,epilogue,reti);
    for(unsigned i=0;i<256;i++)fprintf(f,"%02X",(unsigned)cpu.iram[i]);
    fputc('\n',f);
    cases++;steps+=n;changed_selected+=(dps!=0);
 }
 must(fclose(f)==0,"trace fclose");
 printf("ORIGINAL_W2_IRQ0003_RETI_FRONTIER_NATIVE_PASS cases=%u steps=%u halted_before_RETI=%u dps1_DPTR1_clobbered=%u\n",cases,steps,cases,changed_selected);
 return 0;
}
