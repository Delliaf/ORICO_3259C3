/* Original W2 event scan + real caller continuation. Read-only fixture except
 * one recorded logical XDATA write. No firmware patch, no device access. */
#include "cpu.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>
static unsigned input[4],first,reads,writes,result;
static int rd(void *ctx,uint16_t a,uint8_t *v){
    (void)ctx;assert(reads<4 && a==0x4b00+reads);
    *v=(uint8_t)input[reads++];return 0;
}
static int wr(void *ctx,uint16_t a,uint8_t v){
    (void)ctx;assert(a==0x4b08 && writes==0);
    writes++;result=v;return 0;
}
static unsigned word(w1_cpu *s,unsigned a){return direct_get(s,a)|((unsigned)direct_get(s,a+1)<<8);}
static void setword(w1_cpu *s,unsigned a,unsigned v){direct_put(s,a,(uint8_t)v);direct_put(s,a+1,(uint8_t)(v>>8));}
int main(int argc,char **argv){
    assert(argc==3);static uint8_t code[0xdf65];FILE *f=fopen(argv[1],"rb");assert(f);
    assert(fread(code,1,sizeof code,f)==sizeof code&&fgetc(f)==EOF);assert(!fclose(f));
    f=fopen(argv[2],"wx");assert(f);unsigned cases=0,steps=0,total_reads=0;
    for(unsigned bank=0;bank<4;bank++)for(unsigned dps=0;dps<2;dps++)for(unsigned mask=0;mask<16;mask++)for(unsigned pattern=0;pattern<4;pattern++){
        unsigned seed=mask*13+pattern;first=4;
        for(unsigned i=0;i<4;i++){input[i]=(mask&(1u<<i))?(pattern==0?1:pattern==1?128:pattern==2?255:37+i*29):0;if(input[i]&&first==4)first=i;}
        reads=writes=0;result=0x5a;
        w1_cpu cpu;emu_init(&cpu,code,sizeof code);cpu.pc=0x4500;cpu.xread=rd;cpu.xwrite=wr;
        for(unsigned i=0;i<256;i++)cpu.iram[i]=(uint8_t)(i*17+seed);
        direct_put(&cpu,0xe0,(uint8_t)seed);direct_put(&cpu,0xf0,0x53);
        direct_put(&cpu,0xd0,(uint8_t)((seed&0xe6)|(bank*8)));direct_put(&cpu,0x81,0xa0);
        setword(&cpu,0x82,0x1234);setword(&cpu,0x84,0x7654);direct_put(&cpu,0x86,(uint8_t)dps);
        struct emu_fault fault;unsigned n=0;
        while(cpu.pc!=0x450b&&cpu.pc!=0x450d&&n<64){assert(emu_step_profile(&cpu,&fault,EMU_DUAL_DPTR_EXPERIMENTAL)==EMU_OK);n++;}
        unsigned expected=first==4?255:first;
        assert(cpu.pc==(first==4?0x450b:0x450d)&&reads==(first==4?4:first+1)&&writes==1&&result==expected);
        assert(cpu.iram[bank*8+7]==expected&&direct_get(&cpu,0x81)==0xa0);
        assert(cpu.iram[0xa1]==3&&cpu.iram[0xa2]==0x45);
        assert(word(&cpu,dps?0x84:0x82)==0x4b08&&word(&cpu,dps?0x82:0x84)==(dps?0x1234:0x7654));
        fprintf(f,"%u\t%u\t%u\t%u\t%04X\t%u\t%02X\t%02X\t%02X\t%02X\t%04X\t%04X\t%02X\t%02X\t",bank,dps,mask,pattern,(unsigned)cpu.pc,n,(unsigned)direct_get(&cpu,0xe0),(unsigned)direct_get(&cpu,0xf0),(unsigned)direct_get(&cpu,0xd0),(unsigned)direct_get(&cpu,0x81),word(&cpu,0x82),word(&cpu,0x84),(unsigned)direct_get(&cpu,0x86),result);
        for(unsigned i=0;i<256;i++)fprintf(f,"%02X",(unsigned)cpu.iram[i]);
        fputc('\n',f);cases++;steps+=n;total_reads+=reads;
    }
    assert(!fclose(f));printf("EVENT_CALLER_NATIVE_PASS cases=%u steps=%u ordered_reads=%u writes=%u\n",cases,steps,total_reads,cases);return 0;
}
