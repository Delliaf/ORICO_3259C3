/* Original W2 carry-return helper regression on pinned native core.
 * Synthetic read-only XDATA; no physical semantics assigned.
 */
#include "cpu.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>
static unsigned input[4],reads,first;
static int rd(void *ctx,uint16_t a,uint8_t *v){
    (void)ctx;
    assert(reads<4 && a==0x4c07+reads && reads<=first);
    *v=(uint8_t)input[reads++];return 0;
}
static int wr(void *ctx,uint16_t a,uint8_t v){
    (void)ctx;(void)a;(void)v;return -1;
}
static unsigned word(w1_cpu *s,unsigned a){return direct_get(s,a)|((unsigned)direct_get(s,a+1)<<8);}
static void setword(w1_cpu *s,unsigned a,unsigned v){direct_put(s,a,(uint8_t)v);direct_put(s,a+1,(uint8_t)(v>>8));}
static unsigned cases,checks,steps;
static void check(int yes){assert(yes);checks++;}
static void run(const uint8_t *code,size_t size,unsigned t,unsigned bank,unsigned dps,unsigned seed){
    w1_cpu cpu;emu_init(&cpu,code,size);cpu.pc=(uint16_t)t;cpu.xread=rd;cpu.xwrite=wr;
    for(unsigned i=0;i<256;i++)cpu.iram[i]=(uint8_t)(i*17+seed);
    cpu.iram[0xa1]=0x65;cpu.iram[0xa2]=0xdf;
    uint8_t before[256];memcpy(before,cpu.iram,sizeof before);
    direct_put(&cpu,0xe0,(uint8_t)seed);direct_put(&cpu,0xf0,0x53);
    unsigned psw=(seed&0xe6)|(bank*8);
    direct_put(&cpu,0xd0,(uint8_t)psw);direct_put(&cpu,0x81,0xa2);
    setword(&cpu,0x82,0x1234);setword(&cpu,0x84,0x7654);direct_put(&cpu,0x86,(uint8_t)dps);
    first=0;while(first<4&&!input[first])first++;
    unsigned nz=first<4;unsigned last=nz?first:3;reads=0;
    struct emu_fault f;
    unsigned n=0;while(cpu.pc!=0xdf65&&n<64){check(emu_step_profile(&cpu,&f,EMU_DUAL_DPTR_EXPERIMENTAL)==EMU_OK);n++;}
    check(cpu.pc==0xdf65);check(reads==last+1);
    check((direct_get(&cpu,0xd0)&0x80)==(nz?0:0x80));check(direct_get(&cpu,0xe0)==(nz?0:255));
    check((direct_get(&cpu,0xd0)&0x18)==bank*8);check(direct_get(&cpu,0x81)==0xa0);
    check(direct_get(&cpu,0x86)==dps);check(direct_get(&cpu,0xf0)==0x53);
    check(word(&cpu,dps?0x84:0x82)==0x4c07+last);check(word(&cpu,dps?0x82:0x84)==(dps?0x1234:0x7654));
    before[bank*8+6]=0;before[bank*8+7]=(uint8_t)nz;
    check(memcmp(before,cpu.iram,256)==0);
    cases++;steps+=n;
}
int main(int argc,char **argv){
    assert(argc==2);static uint8_t code[0xdf65];FILE *f=fopen(argv[1],"rb");assert(f);
    assert(fread(code,1,sizeof code,f)==sizeof code&&fgetc(f)==EOF);assert(!fclose(f));
    unsigned targets[]={0xca3c,0xcaa2};
    for(unsigned t=0;t<2;t++)for(unsigned bank=0;bank<4;bank++)for(unsigned dps=0;dps<2;dps++){
        for(unsigned mask=0;mask<16;mask++)for(unsigned pattern=0;pattern<4;pattern++){
            for(unsigned i=0;i<4;i++)input[i]=(mask&(1u<<i))?(pattern==0?1:pattern==1?128:pattern==2?255:37+i*29):0;
            run(code,sizeof code,targets[t],bank,dps,mask*13+pattern);
        }
        for(unsigned i=0;i<4;i++)for(unsigned v=1;v<256;v++){
            memset(input,0,sizeof input);input[i]=v;run(code,sizeof code,targets[t],bank,dps,v);
        }
    }
    printf("CARRY_NATIVE_PASS cases=%u checks=%u steps=%u\n",cases,checks,steps);
    return 0;
}
