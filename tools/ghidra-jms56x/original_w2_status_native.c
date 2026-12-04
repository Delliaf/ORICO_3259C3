/* Original W2 70A1/714E software status path, optional original C746 ingress.
 * Bounded explicit synthetic XDATA000F input (0/1/10/20); unknown 5008
 * is refused by the native bus. No hardware status producer implied. */
#include "cpu.h"
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
enum { FAMILIES=7, BANKS=4, DPSEL=2, BITS=8, MODES=2 };
typedef struct {
    uint8_t x000f,x7e20,sent0,sent1;
    unsigned nr,nw,read_000f,read_7e20,write_000f,denied_5008;
    uint16_t last_r,last_w;
    uint8_t last_v;
} Bus;
static void must(int ok,const char *label) {
    if(!ok){fprintf(stderr,"ORIGINAL_W2_STATUS_NATIVE_FAIL %s\n",label);exit(3);}
}
static unsigned bitparity(unsigned a){
    unsigned v=0;for(unsigned i=0;i<8;i++)v^=(a>>i)&1u;return v;
}
static int read_x(void *ctx,uint16_t addr,uint8_t *v){
    Bus *b=(Bus*)ctx;
    if(addr==0x000f){b->nr++;b->read_000f++;b->last_r=addr;*v=b->x000f;return 0;}
    if(addr==0x7e20){b->nr++;b->read_7e20++;b->last_r=addr;*v=b->x7e20;return 0;}
    if(addr==0x5008){b->denied_5008++;return -1;}
    return -1;
}
static int write_x(void *ctx,uint16_t addr,uint8_t v){
    Bus *b=(Bus*)ctx;
    if(addr!=0x000f || v!=1)return -1;
    b->nw++;b->write_000f++;b->last_w=addr;b->last_v=v;b->x000f=v;return 0;
}
static unsigned seed(unsigned bank,unsigned dps,unsigned bits,unsigned mode) {
    return (13+41*bits+19*mode+7*bank+3*dps)&255u;
}
int main(int argc,char **argv){
    must(argc==3||(argc==4&&strcmp(argv[3],"--bad-oracle")==0),"arguments");
    unsigned bad=argc==4;
    FILE *f=fopen(argv[1],"rb");must(f!=NULL,"original code input");
    uint8_t code[0xdf65];must(fread(code,1,sizeof code,f)==sizeof code&&fgetc(f)==EOF,"CODE size");must(fclose(f)==0,"CODE close");
    must(!memcmp(code+0x70a1,"\x20\x00\x03\x02\x71\x2c\x90\x50\x08\xe0",10),"70A1 input gate bytes");
    must(!memcmp(code+0x712c,"\x90\x00\x0f\xe0\x30\xe4\x11",7),"712C status first read/branch bytes");
    must(!memcmp(code+0x7144,"\x90\x00\x0f\xe0\x30\xe0\x0a\x74\x01\xf0\xc2\x72",12),"7144/714E status write and bit clear bytes");
    must(!memcmp(code+0xc768,"\x12\x70\xa1\x22",4),"original C746 nested 70A1 call and return bytes");
    f=fopen(argv[2],"wx");must(f!=NULL,"new trace output");
    unsigned cases=0,steps=0,denied=0;
    for(unsigned family=0;family<FAMILIES;family++)
    for(unsigned bank=0;bank<BANKS;bank++)
    for(unsigned dps=0;dps<DPSEL;dps++)
    for(unsigned bits=0;bits<BITS;bits++)
    for(unsigned mode=0;mode<MODES;mode++){
        unsigned a=seed(bank,dps,bits,mode);
        unsigned b=0x53^mode;
        unsigned psw=(a&0xe0)|(bank<<3)|bitparity(a);
        unsigned initial_status=(family==0||family==5)?1:(family==2?0x10:(family==3?0x20:0));
        unsigned from_c746=family>=5;
        unsigned is_5008=family==4;
        Bus bus={.x000f=(uint8_t)initial_status,.x7e20=0x5a,.sent0=0x6a,.sent1=0xa6};
        w1_cpu cpu;emu_init(&cpu,code,sizeof code);
        cpu.ctx=&bus;cpu.xread=read_x;cpu.xwrite=write_x;
        cpu.pc=(uint16_t)(from_c746?0xc746:0x70a1);
        for(unsigned i=0;i<256;i++)cpu.iram[i]=(uint8_t)(i*17u+a);
        cpu.iram[0x20]&=(uint8_t)~1u;
        if(is_5008)cpu.iram[0x20]|=1u;
        cpu.iram[0x2e]|=4u; /* software bit72 begins set */
        cpu.iram[0xa1]=0x65;cpu.iram[0xa2]=0xdf;
        uint8_t expected[256];memcpy(expected,cpu.iram,sizeof expected);
        unsigned exp_a=is_5008?a:initial_status;
        unsigned status1=(family==0||family==5);
        if(status1){exp_a=1; expected[0x2e]&=(uint8_t)~4u;expected[bank*8+7]=0x4c;}
        unsigned expected_psw=(psw&~1u)|bitparity(exp_a);
        unsigned expect_dp=is_5008?0x5008:0x000f;
        unsigned other_dp=dps?0x1234:0x7654;
        unsigned endpoint=family==0||family==5?0xdcd9:
                          family==1||family==6?0xdf65:
                          family==2?0x7133:
                          family==3?0x715c:0x70aa;
        if(from_c746){expected[0xa3]=0x6b;expected[0xa4]=0xc7;}
        if(bad&&family==0&&bank==0&&dps==0&&bits==0&&mode==0)expected[0x2e]^=4u;
        direct_put(&cpu,0xe0,(uint8_t)a);direct_put(&cpu,0xf0,(uint8_t)b);
        direct_put(&cpu,0xd0,(uint8_t)psw);direct_put(&cpu,0x81,0xa2);
        direct_put(&cpu,0x82,0x34);direct_put(&cpu,0x83,0x12);
        direct_put(&cpu,0x84,0x54);direct_put(&cpu,0x85,0x76);direct_put(&cpu,0x86,(uint8_t)dps);
        unsigned n=0;struct emu_fault fault;
        while(cpu.pc!=endpoint && n<40){
            enum emu_reason why=emu_step_profile(&cpu,&fault,EMU_DUAL_DPTR_EXPERIMENTAL);
            if(why!=EMU_OK){fprintf(stderr,"W2_STATUS_NATIVE_TRAP family=%u pc=%04X op=%d address=%04X\n",family,fault.pc,(int)why,fault.address);exit(4);}
            n++;
        }
        must(cpu.pc==endpoint,"expected original control-flow frontier");
        if(is_5008){
            w1_cpu previous=cpu;
            Bus previous_bus=bus;
            enum emu_reason why=emu_step_profile(&cpu,&fault,EMU_DUAL_DPTR_EXPERIMENTAL);
            must(why==EMU_XDATA&&fault.pc==0x70aa&&fault.address==0x5008,"unqualified MMIO5008 fail-closed");
            /* Bus records attempted denied read, no successful memory mutation. */
            must(!memcmp(&cpu,&previous,sizeof cpu),"trap preserved CPU state");
            must(bus.nr==previous_bus.nr&&bus.nw==previous_bus.nw&&bus.denied_5008==previous_bus.denied_5008+1,"trap bus atomic");
            denied++;
        }
        for(unsigned i=0;i<256;i++)if(cpu.iram[i]!=expected[i]){fprintf(stderr,"IRAM mismatch family=%u bank=%u dps=%u bits=%u mode=%u pc=%04X at=%02X observed=%02X expected=%02X n=%u\n",family,bank,dps,bits,mode,cpu.pc,i,cpu.iram[i],expected[i],n);exit(6);} 
        must(direct_get(&cpu,0xe0)==exp_a&&direct_get(&cpu,0xf0)==b,"ACC/B");
        must(direct_get(&cpu,0xd0)==expected_psw&&direct_get(&cpu,0x81)==(family==1||family==6?0xa0:from_c746?0xa4:0xa2),"PSW/SP");
        must((dps?direct_get(&cpu,0x84)|(direct_get(&cpu,0x85)<<8):direct_get(&cpu,0x82)|(direct_get(&cpu,0x83)<<8))==(int)expect_dp,"selected DPTR");
        must((dps?direct_get(&cpu,0x82)|(direct_get(&cpu,0x83)<<8):direct_get(&cpu,0x84)|(direct_get(&cpu,0x85)<<8))==(int)other_dp,"other DPTR preserved");
        must(direct_get(&cpu,0x86)==dps,"DPS preserved");
        must(bus.read_7e20==(from_c746?1u:0u),"C746 read provenance");
        must(bus.read_000f==(family==0||family==5?2u:family==1||family==6?3u:family==2?1u:family==3?3u:0u),"exact status read count");
        must(bus.write_000f==(status1?1u:0u)&&bus.nw==(status1?1u:0u),"exact status write count");
        must(bus.x000f==(uint8_t)(status1?1u:initial_status)&&bus.x7e20==0x5a,"status and producer unchanged if no write");
        must(bus.sent0==0x6a&&bus.sent1==0xa6,"XDATA sentinels");
        fprintf(f,"%u\t%u\t%u\t%u\t%u\t%u\t%04X\t%02X\t%02X\t%02X\t%02X\t%04X\t%04X\t%02X\t%u\t%u\t%u\t%u\t%u\t%02X\t%02X\t",
            family,bank,dps,bits,mode,n,(unsigned)cpu.pc,
            (unsigned)direct_get(&cpu,0xe0),(unsigned)direct_get(&cpu,0xf0),
            (unsigned)direct_get(&cpu,0xd0),(unsigned)direct_get(&cpu,0x81),
            (unsigned)(direct_get(&cpu,0x82)|(direct_get(&cpu,0x83)<<8)),
            (unsigned)(direct_get(&cpu,0x84)|(direct_get(&cpu,0x85)<<8)),dps,
            bus.nr,bus.nw,bus.read_000f,bus.read_7e20,bus.write_000f,bus.x000f,bus.x7e20);
        for(unsigned i=0;i<256;i++)fprintf(f,"%02X",(unsigned)cpu.iram[i]);
        fputc('\n',f);
        cases++;steps+=n;
    }
    must(fclose(f)==0,"trace close");
    printf("ORIGINAL_W2_STATUS_NATIVE_PASS families=7 cases=%u steps=%u blocked5008=%u\n",cases,steps,denied);
    return 0;
}
