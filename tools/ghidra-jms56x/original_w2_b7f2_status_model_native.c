/*
 * Original W2 B7F2 -> LCALL DB7B sequential FF writes -> RET -> B7FF
 * reread 000F -> B800 JB ACC.4. RAM mirror vs hypothetical W1C.
 * No inferred physical XDATA status-source or scheduler event.
 */
#include "cpu.h"
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>

enum {STATUS_VALUES=4,BANKS=4,DPSEL=2,SEEDS=2,MODELS=2};
static const uint8_t statuses[STATUS_VALUES]={0x00,0x10,0x11,0xff};
typedef struct {
 uint8_t x[4]; /* synthetic 000C..000F */
 unsigned mode,reads,writes,bad;
 uint16_t last_r,last_w;
 uint8_t last_v;
} Bus;
static void must(int ok,const char *label){
 if(!ok){fprintf(stderr,"W2_B7F2_NATIVE_FAIL %s\n",label);exit(3);}
}
static unsigned parity_local(unsigned a){
 unsigned p=0;for(unsigned i=0;i<8;i++)p^=(a>>i)&1u;return p;
}
static int read_x(void *ctx,uint16_t addr,uint8_t *v){
 Bus *b=(Bus*)ctx;
 if(addr!=0x000f){b->bad++;return -1;}
 b->reads++;b->last_r=addr;*v=b->x[3];return 0;
}
static int write_x(void *ctx,uint16_t addr,uint8_t v){
 Bus *b=(Bus*)ctx;
 if(addr<0x000c||addr>0x000f||v!=0xff){b->bad++;return -1;}
 b->writes++;b->last_w=addr;b->last_v=v;
 if(b->mode)b->x[addr-0x000c]&=(uint8_t)~v;
 else b->x[addr-0x000c]=v;
 return 0;
}
int main(int argc,char **argv){
 must(argc==3||(argc==4&&strcmp(argv[3],"--bad-oracle")==0),"arguments");
 unsigned bad=argc==4;
 FILE *f=fopen(argv[1],"rb");must(f!=NULL,"original private CODE input");
 uint8_t code[0xdf65];
 must(fread(code,1,sizeof code,f)==sizeof code&&fgetc(f)==EOF,"CODE original size");
 must(fclose(f)==0,"CODE fclose");
 must(!memcmp(code+0xb7f2,"\x90\x00\x0f\xe0\x30\xe4\x30\x12\xdb\x7b\x90\x00\x0f\xe0\x20\xe4\x26",17),
     "B7F2 exact original test/call/reread/JB prefix");
 must(!memcmp(code+0xdb7b,"\x90\x00\x0c\x74\xff\xf0\xa3\xf0\xa3\xf0\xa3\xf0\x22",13),
     "DB7B exact original sequential write/RET");
 f=fopen(argv[2],"wx");must(f!=NULL,"new trace destination");
 unsigned cases=0,steps=0,with_call=0,different_branch=0;
 for(unsigned si=0;si<STATUS_VALUES;si++)
 for(unsigned bank=0;bank<BANKS;bank++)
 for(unsigned dps=0;dps<DPSEL;dps++)
 for(unsigned bg=0;bg<SEEDS;bg++)
 for(unsigned model=0;model<MODELS;model++){
   unsigned a=(13+41*si+19*bg+7*bank+3*dps)&255u;
   unsigned b=0x53^bg;
   unsigned psw=(a&0xe0)|(bank<<3)|parity_local(a);
   unsigned initial=statuses[si];
   unsigned bit4=(initial&0x10u)!=0;
   unsigned endpoint=bit4&&model?0xb803:0xb829;
   unsigned expected_a=bit4?(model?0u:0xffu):initial;
   unsigned expected_psw=(psw&~1u)|parity_local(expected_a);
   Bus bus={.x={0x6a,0xa6,0x3c,(uint8_t)initial},.mode=model};
   w1_cpu cpu;emu_init(&cpu,code,sizeof code);
   cpu.ctx=&bus;cpu.xread=read_x;cpu.xwrite=write_x;
   cpu.pc=0xb7f2;
   for(unsigned i=0;i<256;i++)cpu.iram[i]=(uint8_t)(i*17u+a);
   cpu.iram[0xa1]=0x65;cpu.iram[0xa2]=0xdf;
   uint8_t expected[256];memcpy(expected,cpu.iram,sizeof expected);
   uint8_t expected_bus[4]={0x6a,0xa6,0x3c,(uint8_t)initial};
   if(bit4){
      expected[0xa3]=0xfc;expected[0xa4]=0xb7;
      for(unsigned k=0;k<4;k++)expected_bus[k]=model?0:0xff;
   }
   if(bad&&si==1&&bank==0&&dps==0&&bg==0&&model==0)expected_bus[3]^=1u;
   direct_put(&cpu,0xe0,(uint8_t)a);direct_put(&cpu,0xf0,(uint8_t)b);
   direct_put(&cpu,0xd0,(uint8_t)psw);direct_put(&cpu,0x81,0xa2);
   direct_put(&cpu,0x82,0x34);direct_put(&cpu,0x83,0x12);
   direct_put(&cpu,0x84,0x54);direct_put(&cpu,0x85,0x76);direct_put(&cpu,0x86,(uint8_t)dps);
   unsigned n=0,called=0,retested=0;struct emu_fault fault;
   while(cpu.pc!=endpoint&&n<28){
      unsigned pc=cpu.pc;
      if(pc==0xb7f9)called++;
      if(pc==0xb7ff)retested++;
      enum emu_reason why=emu_step_profile(&cpu,&fault,EMU_DUAL_DPTR_EXPERIMENTAL);
      if(why!=EMU_OK){fprintf(stderr,"W2_B7F2_NATIVE_TRAP si=%u bank=%u dps=%u bg=%u model=%u pc=%04X reason=%d address=%04X\n",si,bank,dps,bg,model,pc,(int)why,fault.address);exit(4);}
      n++;
   }
   must(cpu.pc==endpoint&&n==(bit4?17u:3u),"expected original conditional frontier/step count");
   must(called==bit4&&retested==bit4,"exact original LCALL and B7FF re-read");
   must(bus.bad==0&&bus.reads==(bit4?2u:1u)&&bus.writes==(bit4?4u:0u),"exact original XDATA site/op ledger");
   must(!bit4||(bus.last_w==0x000f&&bus.last_v==0xff),"exact last original write");
   for(unsigned k=0;k<4;k++)if(bus.x[k]!=expected_bus[k]){
      fprintf(stderr,"ORIGINAL_B7F2_XDATA_ORACLE_MISMATCH si=%u bank=%u dps=%u bg=%u model=%u idx=%u got=%02X exp=%02X\n",si,bank,dps,bg,model,k,bus.x[k],expected_bus[k]);exit(6);
   }
   must(memcmp(cpu.iram,expected,sizeof expected)==0,"entire IRAM original nested call frame");
   must(direct_get(&cpu,0xe0)==expected_a&&direct_get(&cpu,0xf0)==b,"ACC/B original");
   must(direct_get(&cpu,0xd0)==expected_psw&&direct_get(&cpu,0x81)==0xa2,"PSW/SP after nested RET");
   must((dps?direct_get(&cpu,0x84)|(direct_get(&cpu,0x85)<<8):direct_get(&cpu,0x82)|(direct_get(&cpu,0x83)<<8))==0x000f,"selected DPTR");
   must((dps?direct_get(&cpu,0x82)|(direct_get(&cpu,0x83)<<8):direct_get(&cpu,0x84)|(direct_get(&cpu,0x85)<<8))==(int)(dps?0x1234:0x7654),"other DPTR intact");
   must(direct_get(&cpu,0x86)==dps,"DPS original");
   fprintf(f,"%u\t%u\t%u\t%u\t%u\t%u\t%04X\t%02X\t%02X\t%02X\t%02X\t%04X\t%04X\t%02X\t%u\t%u\t%u\t%u\t%02X\t%02X\t%02X\t%02X\t",
      si,bank,dps,bg,model,n,(unsigned)cpu.pc,
      (unsigned)direct_get(&cpu,0xe0),(unsigned)direct_get(&cpu,0xf0),
      (unsigned)direct_get(&cpu,0xd0),(unsigned)direct_get(&cpu,0x81),
      (unsigned)(direct_get(&cpu,0x82)|(direct_get(&cpu,0x83)<<8)),
      (unsigned)(direct_get(&cpu,0x84)|(direct_get(&cpu,0x85)<<8)),
      (unsigned)direct_get(&cpu,0x86),bus.reads,bus.writes,called,retested,
      bus.x[0],bus.x[1],bus.x[2],bus.x[3]);
   for(unsigned i=0;i<256;i++)fprintf(f,"%02X",(unsigned)cpu.iram[i]);
   fputc('\n',f);
   cases++;steps+=n;with_call+=called;if(bit4&&model)different_branch++;
 }
 must(fclose(f)==0,"trace fclose");
 printf("ORIGINAL_W2_B7F2_NATIVE_PASS cases=%u steps=%u actual_LCALL_DB7B=%u model_alt_branches=%u\n",cases,steps,with_call,different_branch);
 return 0;
}
