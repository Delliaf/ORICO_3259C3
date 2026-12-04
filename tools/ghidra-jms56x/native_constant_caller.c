/* Independent native core replay of selected constant return consumers.
 * Actual logical CALL/RET, synthetic memory, no external bus/device. */
#include "cpu.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
static uint8_t xdata[65536], code[0xdf65];
static unsigned allow_write, writes;
static int xread(void *ctx,uint16_t a,uint8_t *v){(void)ctx;*v=xdata[a];return 0;}
static int xwrite(void *ctx,uint16_t a,uint8_t v){(void)ctx;if(!allow_write)return -1;xdata[a]=v;writes++;return 0;}
static void need(int yes,const char *why){if(!yes){fprintf(stderr,"constant replay: %s\n",why);exit(1);}}
static unsigned parity8(unsigned a){unsigned p=0;for(;a;a>>=1)p^=a&1u;return p;}
static enum emu_reason step(w1_cpu *s,struct emu_fault *f,int w2){return emu_step_profile(s,f,w2?EMU_DUAL_DPTR_EXPERIMENTAL:EMU_FLAT);}
int main(int argc,char **argv){
    need(argc==4,"code, plan, new output required");
    FILE *f=fopen(argv[1],"rb");need(f!=NULL,"CODE open");size_t size=fread(code,1,sizeof code,f);need(fgetc(f)==EOF&&!ferror(f)&&!fclose(f),"CODE read");
    f=fopen(argv[2],"r");need(f!=NULL,"plan open");char line[256],view[8],digest[65];unsigned sites;
    need(fgets(line,sizeof line,f)!=NULL&&sscanf(line,"H\t%7s\t%64s\t%u",view,digest,&sites)==3,"header");
    int w2=!strcmp(view,"w2");
    need(w2?(size==0xdf65&&sites==4&&!strcmp(digest,"2efc016a0ee58c921b0f68f3a957df6b2e45bc2607f24a479aac29b30b6b7e54")):(!strcmp(view,"w1b0")&&size==44540&&sites==9&&!strcmp(digest,"1e29ef5e40ed9fb3a5573454978fed3a0f27862c315c8320b6b75d8a765f1dac")),"view identity");
    FILE *o=fopen(argv[3],"wx");need(o!=NULL,"new output");fprintf(o,"call\tbank\tdps\tseed\tcarry\tstatus\tvalue\tconsumer_pc\tconsumer_effect\tsteps\n");
    unsigned rows=0,total=0,passed=0,trapped=0,steps=0,site_pass=0;
    while(fgets(line,sizeof line,f)){
        unsigned call,target,ret,value;char loc[8];need(sscanf(line,"%u\t%u\t%u\t%7s\t%u",&call,&target,&ret,loc,&value)==5,"site row");
        need(call<size&&target<size&&ret+2<size,"site range");unsigned op=code[call],n=op==0x12?3:((op&31)==17?2:0);
        need(n&&ret==call+n,"call size");unsigned dst=n==3?((unsigned)code[call+1]<<8)|code[call+2]:(ret&0xf800)|((op&0xe0)<<3)|code[call+1];
        unsigned consumer=code[ret];need(dst==target&&(w2?(!strcmp(loc,"CY")&&(value==0||value==128)&&(consumer==0x40||consumer==0x50)):(!strcmp(loc,"ACC")&&value<=255&&(consumer==0xf0||consumer==0xf5))),"call and consumer shape");
        unsigned this_pass=0;rows++;
        static const unsigned seeds[]={0,0x35,0x80,0xff};
        for(unsigned bank=0;bank<4;bank++)for(unsigned dps=0;dps<(w2?2u:1u);dps++)for(unsigned si=0;si<4;si++)for(unsigned carry=0;carry<2;carry++){
            unsigned seed=seeds[si];w1_cpu s;emu_init(&s,code,size);s.pc=(uint16_t)call;
            for(unsigned i=0;i<256;i++)s.iram[i]=(uint8_t)(seed*29+i*17+(i>>2));
            for(unsigned i=128;i<256;i++)direct_put(&s,i,(uint8_t)(seed^i^0x5a));
            for(unsigned i=0;i<65536;i++)xdata[i]=(uint8_t)(seed+i*3+(i>>8));
            direct_put(&s,0xe0,(uint8_t)seed);direct_put(&s,0xf0,(uint8_t)(seed*3+0x73));
            direct_put(&s,0xd0,(uint8_t)(0x66|bank*8|carry*128|parity8(seed)));direct_put(&s,0x81,0xa0);dp_put(&s,(uint16_t)(0x1234+seed*257));
            if(w2){unsigned dp=(0x4321+seed*113)&65535;direct_put(&s,0x84,(uint8_t)dp);direct_put(&s,0x85,(uint8_t)(dp>>8));direct_put(&s,0x86,(uint8_t)dps);}
            s.xread=xread;s.xwrite=xwrite;allow_write=0;writes=0;struct emu_fault fault;enum emu_reason reason=step(&s,&fault,w2);unsigned used=1;
            need(reason==EMU_OK&&s.pc==target&&direct_get(&s,0x81)==0xa2&&s.iram[0xa1]==(ret&255)&&s.iram[0xa2]==ret>>8,"actual CALL frame");
            while(s.pc!=ret&&used<130){reason=step(&s,&fault,w2);if(reason!=EMU_OK)break;used++;}
            total++;
            if(reason==EMU_SFR&&fault.space==EMU_SFR_SPACE){fprintf(o,"%u\t%u\t%u\t%u\t%u\tstrict_sfr_excluded\t-\t-\t-\t%u\n",call,bank,dps,seed,carry,used);trapped++;continue;}
            need(reason==EMU_OK&&s.pc==ret&&direct_get(&s,0x81)==0xa0&&writes==0,"actual RET frame");
            unsigned got=w2?direct_get(&s,0xd0)&128:direct_get(&s,0xe0);need(got==value,"constant result mismatch");
            unsigned next,effect;
            if(w2){unsigned take=consumer==0x40?value!=0:value==0;next=(ret+2+(take?(int8_t)code[ret+1]:0))&65535;need(step(&s,&fault,w2)==EMU_OK&&writes==0,"branch consumer");effect=take;}
            else if(consumer==0xf0){unsigned addr=dp_get(&s);next=ret+1;allow_write=1;need(step(&s,&fault,w2)==EMU_OK&&writes==1,"MOVX consumer");effect=xdata[addr];need(effect==value,"MOVX value");}
            else{unsigned addr=code[ret+1];need(addr<128,"direct IRAM only");next=ret+2;need(step(&s,&fault,w2)==EMU_OK&&writes==0,"direct consumer");effect=s.iram[addr];need(effect==value,"direct value");}
            used++;need(s.pc==next,"consumer continuation");
            fprintf(o,"%u\t%u\t%u\t%u\t%u\tpass\t%u\t%u\t%u\t%u\n",call,bank,dps,seed,carry,got,next,effect,used);passed++;this_pass++;steps+=used;
        }
        if(this_pass)site_pass++;
    }
    need(!ferror(f)&&!fclose(f)&&!fclose(o),"close");need(rows==sites&&total==sites*4*(w2?2u:1u)*4*2&&passed+trapped==total,"coverage");
    printf("CONSTANT_CALLER_NATIVE_RESULT view=%s sites=%u completed_sites=%u cases=%u strict_sfr_excluded=%u total=%u steps=%u\n",view,sites,site_pass,passed,trapped,total,steps);return 0;
}
