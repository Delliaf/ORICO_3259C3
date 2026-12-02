/* Execute original W1b0 inline switch dispatcher; no command or MMIO execution. */
#include "cpu.h"
#include <stdio.h>
#include <stdlib.h>
#include <assert.h>

static int rd(void *ctx,uint16_t a,uint8_t *v) { (void)ctx;(void)a;(void)v;return -1; }
static int wr(void *ctx,uint16_t a,uint8_t v) { (void)ctx;(void)a;(void)v;return -1; }
int main(int argc,char **argv) {
    assert(argc==2);
    static uint8_t code[0xae00];
    FILE *f=fopen(argv[1],"rb");assert(f);
    assert(fread(code,1,sizeof code,f)==sizeof code);assert(fgetc(f)==EOF);assert(fclose(f)==0);
    uint16_t targets[256]={0};
    unsigned p=0xe0a,n=0;
    for(;p+3<sizeof code;p+=3) {
        unsigned dest=((unsigned)code[p]<<8)|code[p+1];
        if(!dest)break;
        unsigned key=code[p+2];assert(!targets[key]);
        targets[key]=(uint16_t)dest;n++;
    }
    assert(p==0xe9a && n==48);
    uint16_t fallback=(uint16_t)(((unsigned)code[p+2]<<8)|code[p+3]);
    assert(fallback==0x1633);
    assert(targets[0xe0]==0x1208 && targets[0xe1]==0x11f9 && targets[0xe2]==0x1208 &&
           targets[0xe3]==0x11f9 && targets[0xe5]==0x11e1 && targets[0xe6]==0x128a);
    unsigned long long cases=0,steps=0;
    for(unsigned rb=0;rb<4;rb++)
    for(unsigned a=0;a<256;a++) {
        w1_cpu cpu;struct emu_fault fault;
        emu_init(&cpu,code,sizeof code);
        direct_put(&cpu,0xd0,(uint8_t)(rb<<3));
        direct_put(&cpu,0x81,0x6f);
        direct_put(&cpu,0xe0,(uint8_t)a);
        cpu.xread=rd;cpu.xwrite=wr;
        push_pc(&cpu,0xe0a);cpu.pc=0x7ce6;
        unsigned count=0;
        while(cpu.pc!=0x7d00 && count<1000) {
            assert(emu_step(&cpu,&fault)==EMU_OK);count++;
        }
        assert(cpu.pc==0x7d00 && emu_step(&cpu,&fault)==EMU_OK);
        assert(cpu.pc==(targets[a]?targets[a]:fallback));
        assert(direct_get(&cpu,0x81)==0x6f);
        cases++;steps+=count+1;
    }
    printf("{\"switch_cases\":%llu,\"instructions\":%llu,\"table_entries\":%u,\"sleep_target\":\"0x128A\",\"hardware_validated\":false}\n",cases,steps,n);
    return 0;
}
