/* Strict ABI15 original fragments: retain unsupported SFR stops, no bypass.
 * Owner-local code only. Synthetic XDATA fixture; expected prefix side effects.
 */
#include "cpu.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>
static uint8_t x[65536],valid[65536];
static unsigned writes,reads;
static void seed(unsigned a,unsigned v){valid[a]=1;x[a]=(uint8_t)v;}
static int rd(void *ctx,uint16_t a,uint8_t *v){(void)ctx;assert(valid[a]);*v=x[a];reads++;return 0;}
static int wr(void *ctx,uint16_t a,uint8_t v){(void)ctx;assert(valid[a]);x[a]=v;writes++;return 0;}
int main(int argc,char **argv){
    assert(argc==2);static uint8_t code[44540];FILE *f=fopen(argv[1],"rb");assert(f);
    assert(fread(code,1,sizeof code,f)==sizeof code&&fgetc(f)==EOF);assert(!fclose(f));
    unsigned total=0,steps=0;
    for(unsigned mode=0;mode<2;mode++)for(unsigned bank=0;bank<4;bank++)for(unsigned si=0;si<2;si++)for(unsigned ctx=0;ctx<3;ctx++)for(unsigned k=0;k<2;k++){
        w1_cpu cpu;emu_init(&cpu,code,sizeof code);cpu.pc=mode?0x72c6:0x4330;cpu.xread=rd;cpu.xwrite=wr;
        unsigned sp=si?0xa0:0x5f,dst=0xe5a4+60*5*k;
        for(unsigned j=0;j<256;j++)cpu.iram[j]=(uint8_t)(j*17+0x35);
        direct_put(&cpu,0xd0,(uint8_t)(bank*8));direct_put(&cpu,0x81,(uint8_t)sp);
        direct_put(&cpu,0xe0,0x35);direct_put(&cpu,0xf0,0x66);dp_put(&cpu,0x1234);parity(&cpu);
        memset(valid,0,sizeof valid);reads=writes=0;
        if(!mode){
            direct_put(&cpu,0x29,(uint8_t)ctx);direct_put(&cpu,0x43,0xc8);direct_put(&cpu,0x44,0);
            direct_put(&cpu,0x46,0xc9);direct_put(&cpu,0x47,0);direct_put(&cpu,0x92,0xa5);
            seed(0xec81,255);seed(0xec18,0);seed(0xec19,0);seed(0xeb3d+ctx,5*k);
            for(unsigned j=0;j<60;j++)seed(dst+j,0x55);
        }else{
            direct_put(&cpu,0xb6,0x35);direct_put(&cpu,0x9b,(uint8_t)ctx);direct_put(&cpu,0x9c,(uint8_t)k);
            seed(0xf781,0);seed(0xe78c,0x25);
        }
        struct emu_fault fault;unsigned n=0;int stopped=0;
        for(;n<3000;n++){
            w1_cpu before=cpu;unsigned old_r=reads,old_w=writes;
            enum emu_reason rc=emu_step_profile(&cpu,&fault,EMU_FLAT);
            if(rc==EMU_OK)continue;
            assert(rc==EMU_SFR&&fault.space==EMU_SFR_SPACE&&!fault.write);
            assert(fault.pc==(mode?0xad69:0x788f)&&fault.address==(mode?0xb6:0x92));
            assert(!memcmp(cpu.iram,before.iram,256)&&!memcmp(cpu.sfr,before.sfr,128)&&cpu.pc==before.pc&&reads==old_r&&writes==old_w);
            stopped=1;break;
        }
        assert(stopped);
        if(mode){assert(writes==1&&reads==1&&x[0xf781]==1&&x[0xe78c]==0x25&&direct_get(&cpu,0x81)==sp+2);}
        else{assert(writes==45&&reads==6&&x[0xec81]==ctx&&x[0xec18]==(dst>>8)&&x[0xec19]==(dst&255));
            for(unsigned j=0;j<60;j++)assert(x[dst+j]==(j<40?32:0x55));
            assert(direct_get(&cpu,0x81)==sp+2);
        }
        total++;steps+=n;
    }
    printf("RAID_STRICT_STOPS_PASS cases=%u successful_prefix_steps=%u expected_sfr_traps=%u\n",total,steps,total);return 0;
}
