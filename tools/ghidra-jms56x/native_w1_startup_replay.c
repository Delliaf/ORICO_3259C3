/* W1b0 original startup LCALLs and root-only dispatcher turn.
 * No firmware changes, hardware or physical mapping. */
#include "cpu.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>
static const unsigned slots[]={0xe7d9,0xe7da,0xe7db,0xe7dc,0xe7dd,0xe7de,0xe792,0xe793,0xf69d,0xf69f,0xe7c2,0xe7c3,0xf800,0xf900};
static const unsigned calls[]={0x93a5,0x93ab,0x93ae,0x93b1,0x93b4,0x93a5};
static const unsigned targets[]={0xa5d4,0xacd0,0xa999,0xad85,0xad8c,0xa5d4};
static const char *expected[]={"WE7DD:E7,WE7DE:D9,WE7DB:E7,WE7DC:D9,WE7D9:AD,WE7DA:A0,","WE792:AB,WE793:F1,","WF69D:32,WF69F:FA,WE7C2:AA,WE7C3:8D,","WF800:0F,","WF900:07,","WE7DD:E7,WE7DE:D9,WE7DB:E7,WE7DC:D9,WE7D9:AD,WE7DA:A0,RE7DB:E7,RE7DC:D9,RE7D9:AD,RE7DA:A0,"};
static uint8_t mem[14]; static char trace[512];static size_t used;
static unsigned slot(unsigned a){for(unsigned i=0;i<14;i++)if(slots[i]==a)return i;assert(0);return 0;}
static void event(char type,unsigned a,unsigned v){int n=snprintf(trace+used,sizeof trace-used,"%c%04X:%02X,",type,a,v);assert(n>0&&(size_t)n<sizeof trace-used);used+=(size_t)n;}
static int rd(void *ctx,uint16_t a,uint8_t *v){(void)ctx;*v=mem[slot(a)];event('R',a,*v);return 0;}
static int wr(void *ctx,uint16_t a,uint8_t v){(void)ctx;mem[slot(a)]=v;event('W',a,v);return 0;}
static void step(w1_cpu *cpu,unsigned *n,unsigned *peak){
    struct emu_fault f;
    assert(emu_step_mapped_ie(cpu,&f,EMU_FLAT,0,NULL,1)==EMU_OK);
    (*n)++;unsigned sp=direct_get(cpu,0x81);if(sp>*peak)*peak=sp;
}
int main(int argc,char **argv){
    assert(argc==3);static uint8_t code[44540];FILE *f=fopen(argv[1],"rb");assert(f);
    assert(fread(code,1,sizeof code,f)==sizeof code&&fgetc(f)==EOF);assert(!fclose(f));
    f=fopen(argv[2],"wx");assert(f);unsigned cases=0,steps=0;
    for(unsigned mode=0;mode<6;mode++)for(unsigned bank=0;bank<4;bank++)for(unsigned stack=0;stack<4;stack++)for(unsigned seed=0;seed<8;seed++){
        unsigned sp=(unsigned[]){0x3f,0x5f,0x7f,0xef}[stack],v=(unsigned[]){0,1,0x35,0x55,0x80,0xaa,0xfe,0xff}[seed];
        unsigned call=calls[mode];assert(code[call]==0x12&&((unsigned)code[call+1]*256+code[call+2])==targets[mode]);
        w1_cpu cpu;emu_init(&cpu,code,sizeof code);cpu.pc=(uint16_t)call;cpu.xread=rd;cpu.xwrite=wr;
        for(unsigned i=0;i<256;i++)cpu.iram[i]=(uint8_t)(i*17+v);
        for(unsigned i=0;i<14;i++)mem[i]=(uint8_t)(i*29+v);
        used=0;trace[0]=0;
        direct_put(&cpu,0xe0,(uint8_t)v);direct_put(&cpu,0xf0,(uint8_t)(v^0x53));
        direct_put(&cpu,0xd0,(uint8_t)((v&0xe6)|(bank*8)));parity(&cpu);
        direct_put(&cpu,0x81,(uint8_t)sp);direct_put(&cpu,0xa8,(uint8_t)(5|(seed&1?128:0)));dp_put(&cpu,0x1234);
        unsigned n=0,peak=sp;
        do{step(&cpu,&n,&peak);}while(cpu.pc!=call+3&&n<64);
        assert(cpu.pc==call+3&&direct_get(&cpu,0x81)==sp&&peak==sp+2);
        if(mode==5){cpu.pc=0x93c3;do{step(&cpu,&n,&peak);}while(cpu.pc!=0x93c3&&n<128);assert(cpu.pc==0x93c3&&direct_get(&cpu,0xa8)==0x85);}
        assert(direct_get(&cpu,0x81)==sp&&peak==sp+2&&strcmp(trace,expected[mode])==0);
        fprintf(f,"%u\t%u\t%u\t%u\t%04X\t%u\t%02X\t%02X\t%02X\t%02X\t%04X\t%02X\t%02X\t",mode,bank,stack,seed,(unsigned)cpu.pc,n,(unsigned)direct_get(&cpu,0xe0),(unsigned)direct_get(&cpu,0xf0),(unsigned)direct_get(&cpu,0xd0),(unsigned)direct_get(&cpu,0x81),(unsigned)dp_get(&cpu),(unsigned)direct_get(&cpu,0xa8),peak);
        for(unsigned i=0;i<256;i++)fprintf(f,"%02X",(unsigned)cpu.iram[i]);
        fputc('\t',f);for(unsigned i=0;i<14;i++)fprintf(f,"%02X",(unsigned)mem[i]);fprintf(f,"\t%s\n",trace);
        cases++;steps+=n;
    }
    assert(!fclose(f));printf("W1_STARTUP_NATIVE_PASS cases=%u steps=%u\n",cases,steps);return 0;
}
