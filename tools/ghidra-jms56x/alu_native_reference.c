/* Synthetic reference vectors from separately pinned native emulator.
 * Binary files are generated locally, never committed. */
#include "cpu.h"
#include <stdio.h>
#include <stdlib.h>
#include <assert.h>
static uint8_t code[0x820];
static unsigned count;
static unsigned odd(unsigned x){unsigned p=0;for(;x;x>>=1)p^=x&1;return p;}
static void row(FILE *f,unsigned pc,unsigned a,unsigned b,unsigned psw) {
    w1_cpu cpu;struct emu_fault fault;
    emu_init(&cpu,code,sizeof code);cpu.pc=(uint16_t)pc;
    direct_put(&cpu,0xe0,(uint8_t)a);direct_put(&cpu,0xf0,(uint8_t)b);direct_put(&cpu,0xd0,(uint8_t)psw);
    assert(emu_step(&cpu,&fault)==EMU_OK);
    uint8_t rec[]={pc>>8,pc&255,a,b,psw,direct_get(&cpu,0xe0),direct_get(&cpu,0xf0),direct_get(&cpu,0xd0),cpu.pc>>8,cpu.pc&255};
    assert(fwrite(rec,1,sizeof rec,f)==sizeof rec);count++;
}
int main(int argc,char **argv){
    if(argc!=3)return 2;
    static const unsigned ops[]={0x24,0x34,0x94};
    for(unsigned k=0;k<3;k++)for(unsigned b=0;b<256;b++){
        unsigned pc=k*0x200+b*2;code[pc]=(uint8_t)ops[k];code[pc+1]=(uint8_t)b;
    }
    code[0x600]=0xa4;code[0x601]=0x84;code[0x602]=0xd4;
    for(unsigned x=0;x<256;x++){code[0x620+2*x]=0x74;code[0x621+2*x]=(uint8_t)x;}
    FILE *f=fopen(argv[1],"wb");assert(f);assert(fwrite(code,1,sizeof code,f)==sizeof code);assert(!fclose(f));
    f=fopen(argv[2],"wb");assert(f);
    for(unsigned k=0;k<3;k++)for(unsigned a=0;a<256;a++)for(unsigned b=0;b<256;b++)for(unsigned cy=0;cy<2;cy++)
        row(f,k*0x200+b*2,a,0x73,0x22|(((a^b)&3)<<3)|(cy<<7)|odd(a));
    for(unsigned a=0;a<256;a++)for(unsigned b=0;b<256;b++){
        unsigned psw=0xe6|(((a^b)&3)<<3)|odd(a);
        row(f,0x600,a,b,psw);if(b)row(f,0x601,a,b,psw);
    }
    for(unsigned a=0;a<256;a++)for(unsigned cy=0;cy<2;cy++)for(unsigned ac=0;ac<2;ac++)
        row(f,0x602,a,0x73,0x26|(cy<<7)|(ac<<6)|odd(a));
    for(unsigned a=0;a<256;a++)for(unsigned b=0;b<256;b++)
        row(f,0x620+2*b,a,0x73,0xf6|odd(a));
    assert(!fclose(f));printf("NATIVE_ALU_REFERENCE cases=%u\n",count);return 0;
}
