/* Original W2 DADF and 7702 byte-exact bounded software/XDATA replay.
 * Native CPU interpreter is pinned; XDATA bus permits only original producer
 * write 7E20 and original alternative 3401 read/OR/write. No device I/O. */
#include "cpu.h"
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>

enum { SCENARIOS=3, BANKS=4, DPSEL=2, BITS=8, MODES=2 };
typedef struct {
    uint8_t x7e20,x3401,x7e1f,x7e21,x3400,x3402;
    unsigned nr,nw;
    uint16_t last_r,last_w;
    uint8_t last_v;
    unsigned bad_site;
} Bus;
static void must(int ok,const char *label){
    if(!ok){fprintf(stderr,"W2_GATEWAY_NATIVE_FAIL %s\n",label);exit(3);}
}
static unsigned bitparity(unsigned a){
    unsigned v=0;
    for(unsigned b=0;b<8;b++)v^=(a>>b)&1u;
    return v;
}
static int read_x(void *ctx,uint16_t addr,uint8_t *v){
    Bus *b=(Bus *)ctx;
    if(addr!=0x3401)return -1;
    b->nr++;b->last_r=addr;*v=b->x3401;return 0;
}
static int write_x(void *ctx,uint16_t addr,uint8_t v){
    Bus *b=(Bus *)ctx;
    if(addr!=0x7e20 && addr!=0x3401)return -1;
    b->nw++;b->last_w=addr;b->last_v=v;
    if(addr==0x7e20) b->x7e20=v;
    else b->x3401=v;
    return 0;
}
static unsigned seed(unsigned b,unsigned d,unsigned bits,unsigned mode) {
    return (13+41*bits+19*mode+7*b+3*d)&255u;
}
int main(int argc,char **argv){
    must(argc==3||(argc==4&&strcmp(argv[3],"--bad-oracle")==0),"arguments");
    unsigned bad=argc==4;
    FILE *f=fopen(argv[1],"rb");must(f!=NULL,"original code input");
    uint8_t code[0xdf65];
    must(fread(code,1,sizeof code,f)==sizeof code&&fgetc(f)==EOF,"CODE size");
    must(fclose(f)==0,"CODE close");
    must(!memcmp(code+0xdadf,"\x90\x7e\x20\x74\x5a\xf0\x75\x68\xc7\x75\x69\x46\x22",13),"producer CODE bytes");
    must(!memcmp(code+0x7702,"\x30\x72\x03\x02\xda\xdf\x90\x34\x01\xe0\x44\x20\xf0\x22",14),"branch CODE bytes");
    f=fopen(argv[2],"wx");must(f!=NULL,"new trace output");
    unsigned cases=0,steps=0;
    for(unsigned branch=0;branch<SCENARIOS;branch++)
    for(unsigned bank=0;bank<BANKS;bank++)
    for(unsigned dps=0;dps<DPSEL;dps++)
    for(unsigned bits=0;bits<BITS;bits++)
    for(unsigned mode=0;mode<MODES;mode++){
        unsigned a=seed(bank,dps,bits,mode);
        unsigned b=0x53^mode;
        unsigned psw=(a&0xe0)|(bank<<3)|bitparity(a);
        unsigned set=(branch==1 || (branch==0 && (bits&1u)))?1u:0u;
        Bus bus={.x7e20=(uint8_t)(a^0x2a),.x3401=(uint8_t)(a^0x35),
            .x7e1f=0x6a,.x7e21=0xa6,.x3400=0x5a,.x3402=0xa5};
        w1_cpu cpu;emu_init(&cpu,code,sizeof code);
        cpu.ctx=&bus;cpu.xread=read_x;cpu.xwrite=write_x;
        cpu.pc=(uint16_t)(branch==0?0xdadf:0x7702);
        for(unsigned i=0;i<256;i++)cpu.iram[i]=(uint8_t)(i*17u+a);
        cpu.iram[0x2e]=(uint8_t)((cpu.iram[0x2e]&~4u)|(set?4u:0u));
        cpu.iram[0xa1]=0x65;cpu.iram[0xa2]=0xdf;
        uint8_t expected[256];memcpy(expected,cpu.iram,sizeof expected);
        unsigned expected_a=branch==2?bus.x3401|0x20:0x5a;
        unsigned expected_psw=(psw&~1u)|bitparity(expected_a);
        unsigned expect_dptr=branch==2?0x3401:0x7e20;
        unsigned other_dptr=dps?0x1234:0x7654;
        if(branch!=2){expected[0x68]=0xc7;expected[0x69]=0x46;}
        if(bad&&branch==0&&bank==0&&dps==0&&bits==0&&mode==0)expected[0x68]^=1u;
        direct_put(&cpu,0xe0,(uint8_t)a);
        direct_put(&cpu,0xf0,(uint8_t)b);
        direct_put(&cpu,0xd0,(uint8_t)psw);
        direct_put(&cpu,0x81,0xa2);
        direct_put(&cpu,0x82,0x34);direct_put(&cpu,0x83,0x12);
        direct_put(&cpu,0x84,0x54);direct_put(&cpu,0x85,0x76);
        direct_put(&cpu,0x86,(uint8_t)dps);
        unsigned n=0;
        struct emu_fault fault;
        while(cpu.pc!=0xdf65&&n<16){
            enum emu_reason why=emu_step_profile(&cpu,&fault,EMU_DUAL_DPTR_EXPERIMENTAL);
            if(why!=EMU_OK){fprintf(stderr,"W2_GATEWAY_NATIVE_TRAP %04X branch=%u dps=%u op=%d pc=%04X addr=%04X\n",cpu.pc,branch,dps,(int)why,fault.pc,fault.address);exit(4);}
            n++;
        }
        must(cpu.pc==0xdf65&&n==(branch==1?8:6),"bounded RET/steps");
        must(memcmp(cpu.iram,expected,sizeof expected)==0,"full IRAM independent oracle");
        must(direct_get(&cpu,0xe0)==expected_a&&direct_get(&cpu,0xf0)==b,"ACC/B");
        must(direct_get(&cpu,0xd0)==expected_psw&&direct_get(&cpu,0x81)==0xa0,"PSW/SP");
        must((dps?direct_get(&cpu,0x84)|(direct_get(&cpu,0x85)<<8):direct_get(&cpu,0x82)|(direct_get(&cpu,0x83)<<8))==(int)expect_dptr,"selected DPTR");
        must((dps?direct_get(&cpu,0x82)|(direct_get(&cpu,0x83)<<8):direct_get(&cpu,0x84)|(direct_get(&cpu,0x85)<<8))==(int)other_dptr,"other DPTR preserved");
        must(direct_get(&cpu,0x86)==dps,"DPS preserved");
        must(bus.nr==(branch==2?1u:0u) && bus.nw==1u,"exact read/write count");
        must(bus.last_w==(branch==2?0x3401:0x7e20) && bus.last_v==expected_a,"exact XDATA write");
        must(branch==2?(bus.x7e20==(uint8_t)(a^0x2a) && bus.x3401==expected_a):(bus.x7e20==0x5a && bus.x3401==(uint8_t)(a^0x35)),"XDATA exact values");
        must(bus.x7e1f==0x6a&&bus.x7e21==0xa6&&bus.x3400==0x5a&&bus.x3402==0xa5,"XDATA neighbor sentinels");
        fprintf(f,"%u\t%u\t%u\t%u\t%u\t%u\t%04X\t%02X\t%02X\t%02X\t%02X\t%04X\t%04X\t%02X\t%u\t%u\t%04X\t%04X\t%02X\t%02X\t%02X\t%02X\t%02X\t%02X\t",
            branch,bank,dps,bits,mode,n,(unsigned)cpu.pc,
            (unsigned)direct_get(&cpu,0xe0),(unsigned)direct_get(&cpu,0xf0),
            (unsigned)direct_get(&cpu,0xd0),(unsigned)direct_get(&cpu,0x81),
            (unsigned)(direct_get(&cpu,0x82)|(direct_get(&cpu,0x83)<<8)),
            (unsigned)(direct_get(&cpu,0x84)|(direct_get(&cpu,0x85)<<8)),dps,
            bus.nr,bus.nw,bus.last_r,bus.last_w,bus.x7e20,bus.x3401,
            bus.x7e1f,bus.x7e21,bus.x3400,bus.x3402);
        for(unsigned i=0;i<256;i++)fprintf(f,"%02X",(unsigned)cpu.iram[i]);
        fputc('\n',f);
        cases++;steps+=n;
    }
    must(fclose(f)==0,"trace close");
    printf("ORIGINAL_W2_GATEWAY_NATIVE_PASS paths=3 cases=%u steps=%u\n",cases,steps);
    return 0;
}
