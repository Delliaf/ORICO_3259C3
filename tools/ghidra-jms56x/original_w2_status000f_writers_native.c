/*
 * Exact original W2 byte-backed 000F literal writer family and DB7B multi-byte.
 * Mirrors real original native 8051 machine code; strict XDATA bus has either
 * RAM-mirror or explicitly counterfactual write-one-to-clear semantics.
 * No physical register meaning or normal entry event is assumed.
 */
#include "cpu.h"
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>

enum {WRITERS=5, STATUS_VALUES=4, BANKS=4, DPSEL=2, SEEDS=2, MODES=2};
static const uint16_t entries[WRITERS]={0x7144,0x9166,0x97a7,0xce9c,0xdb7b};
static const uint8_t statuses[STATUS_VALUES]={0x00,0x10,0x11,0xff};
typedef struct {
    uint8_t x[4]; /* 000C, 000D, 000E, 000F */
    unsigned mode; /* 0 is RAM mirror; 1 is hypothetical W1C */
    unsigned reads,writes,reads000f,writes000f;
    unsigned bad;
    uint16_t last_r,last_w;
    uint8_t last_v;
} Bus;
static void must(int ok,const char *label){
    if(!ok){fprintf(stderr,"W2_STATUS000F_WRITER_NATIVE_FAIL %s\n",label);exit(3);}
}
static unsigned parity_local(unsigned a){
    unsigned v=0;for(unsigned i=0;i<8;i++)v^=(a>>i)&1u;return v;
}
static int read_x(void *ctx,uint16_t addr,uint8_t *v){
    Bus *b=(Bus*)ctx;
    if(addr!=0x000f){b->bad++;return -1;}
    b->reads++;b->reads000f++;b->last_r=addr;*v=b->x[3];return 0;
}
static int write_x(void *ctx,uint16_t addr,uint8_t value){
    Bus *b=(Bus*)ctx;
    if(addr<0x000c||addr>0x000f){b->bad++;return -1;}
    b->writes++;b->last_w=addr;b->last_v=value;
    if(addr==0x000f)b->writes000f++;
    unsigned i=addr-0x000c;
    if(b->mode)b->x[i]=(uint8_t)(b->x[i]&~value);
    else b->x[i]=value;
    return 0;
}
static unsigned seed(unsigned bank,unsigned dps,unsigned initial,unsigned background){
    return (13+41*initial+19*background+7*bank+3*dps)&255u;
}
int main(int argc,char **argv){
    must(argc==3||(argc==4&&strcmp(argv[3],"--bad-oracle")==0),"arguments");
    unsigned bad=argc==4;
    FILE *f=fopen(argv[1],"rb");must(f!=NULL,"original private CODE input");
    uint8_t code[0xdf65];
    must(fread(code,1,sizeof code,f)==sizeof code&&fgetc(f)==EOF,"CODE original size");
    must(fclose(f)==0,"CODE fclose");
    must(!memcmp(code+0x7144,"\x90\x00\x0f\xe0\x30\xe0\x0a\x74\x01\xf0",10),"7144 conditional writer original");
    must(!memcmp(code+0x9166,"\x90\x00\x0f\xe0\x30\xe0\x10\x74\x01\xf0",10),"9166 conditional writer original");
    must(!memcmp(code+0x97a7,"\x90\x00\x0f\x74\x01\xf0",6),"97A7 original writer");
    must(!memcmp(code+0xce9c,"\x90\x00\x0f\x74\x20\xf0",6),"CE9C original writer");
    must(!memcmp(code+0xdb7b,"\x90\x00\x0c\x74\xff\xf0\xa3\xf0\xa3\xf0\xa3\xf0\x22",13),"DB7B original sequential writer");
    f=fopen(argv[2],"wx");must(f!=NULL,"new trace destination");
    unsigned cases=0,steps=0,mirror=0,counter=0,writecnt=0;
    for(unsigned w=0;w<WRITERS;w++)
    for(unsigned si=0;si<STATUS_VALUES;si++)
    for(unsigned bank=0;bank<BANKS;bank++)
    for(unsigned dps=0;dps<DPSEL;dps++)
    for(unsigned bg=0;bg<SEEDS;bg++)
    for(unsigned model=0;model<MODES;model++){
        unsigned a=seed(bank,dps,si,bg);
        unsigned b=0x53^bg;
        unsigned psw=(a&0xe0)|(bank<<3)|parity_local(a);
        unsigned status=statuses[si];
        unsigned cond=(status&1u)!=0;
        unsigned endpoint=w==0?(cond?0x714e:0x7155):
                          w==1?(cond?0x9170:0x917d):
                          w==2?0x97ad:
                          w==3?0xcea2:0xdb87;
        Bus bus={.x={0x6a,0xa6,0x3c,(uint8_t)status},.mode=model};
        w1_cpu cpu;emu_init(&cpu,code,sizeof code);
        cpu.ctx=&bus;cpu.xread=read_x;cpu.xwrite=write_x;
        cpu.pc=entries[w];
        for(unsigned i=0;i<256;i++)cpu.iram[i]=(uint8_t)(i*17u+a);
        cpu.iram[0xa1]=0x65;cpu.iram[0xa2]=0xdf;
        uint8_t expected[256];memcpy(expected,cpu.iram,sizeof expected);
        unsigned exp_a=(w<2&&!cond)?status:(w==3?0x20:w==4?0xff:1);
        unsigned exp_psw=(psw&~1u)|parity_local(exp_a);
        unsigned exp_dp=(w==4?0x000f:0x000f);
        unsigned other_dp=dps?0x1234:0x7654;
        uint8_t expected_bus[4]={0x6a,0xa6,0x3c,(uint8_t)status};
        uint8_t written=w==3?0x20:w==4?0xff:1;
        unsigned exp_reads=w<2?1u:0u;
        unsigned exp_writes=w==4?4u:(w<2&&!cond?0u:1u);
        if(exp_writes){
            unsigned from=w==4?0:3;
            for(unsigned k=from;k<4;k++){
                if(model)expected_bus[k]=(uint8_t)(expected_bus[k]&~written);
                else expected_bus[k]=written;
            }
        }
        if(bad&&w==0&&si==0&&bank==0&&dps==0&&bg==0&&model==0)expected_bus[3]^=1u;
        direct_put(&cpu,0xe0,(uint8_t)a);direct_put(&cpu,0xf0,(uint8_t)b);
        direct_put(&cpu,0xd0,(uint8_t)psw);direct_put(&cpu,0x81,0xa2);
        direct_put(&cpu,0x82,0x34);direct_put(&cpu,0x83,0x12);
        direct_put(&cpu,0x84,0x54);direct_put(&cpu,0x85,0x76);direct_put(&cpu,0x86,(uint8_t)dps);
        unsigned n=0;struct emu_fault fault;
        while(cpu.pc!=endpoint&&n<20){
            unsigned pc=cpu.pc;
            enum emu_reason why=emu_step_profile(&cpu,&fault,EMU_DUAL_DPTR_EXPERIMENTAL);
            if(why!=EMU_OK){fprintf(stderr,"W2_STATUS000F_WRITER_NATIVE_TRAP writer=%u model=%u site=%04X reason=%d address=%04X\n",w,model,pc,(int)why,fault.address);exit(4);}
            n++;
        }
        must(cpu.pc==endpoint,"original expected branch boundary");
        must(memcmp(cpu.iram,expected,sizeof expected)==0,"full software IRAM unchanged");
        must(direct_get(&cpu,0xe0)==exp_a&&direct_get(&cpu,0xf0)==b,"ACC/B original");
        must(direct_get(&cpu,0xd0)==exp_psw&&direct_get(&cpu,0x81)==0xa2,"PSW/SP original");
        must((dps?direct_get(&cpu,0x84)|(direct_get(&cpu,0x85)<<8):direct_get(&cpu,0x82)|(direct_get(&cpu,0x83)<<8))==(int)exp_dp,"selected DPTR");
        must((dps?direct_get(&cpu,0x82)|(direct_get(&cpu,0x83)<<8):direct_get(&cpu,0x84)|(direct_get(&cpu,0x85)<<8))==(int)other_dp,"other DPTR retained");
        must(direct_get(&cpu,0x86)==dps,"DPS retained");
        must(bus.bad==0&&bus.reads==exp_reads&&bus.reads000f==exp_reads&&bus.writes==exp_writes&&bus.writes000f==(exp_writes?1u:0u),"XDATA site/value operation count");
        for(unsigned k=0;k<4;k++)if(bus.x[k]!=expected_bus[k]){
            fprintf(stderr,"ORIGINAL_WRITER_XDATA_ORACLE_MISMATCH writer=%u si=%u bank=%u dps=%u bg=%u model=%u idx=%u got=%02X exp=%02X\n",w,si,bank,dps,bg,model,k,bus.x[k],expected_bus[k]);exit(6);
        }
        fprintf(f,"%u\t%u\t%u\t%u\t%u\t%u\t%u\t%04X\t%02X\t%02X\t%02X\t%02X\t%04X\t%04X\t%02X\t%u\t%u\t%u\t%u\t%02X\t%02X\t%02X\t%02X\t",
            w,si,bank,dps,bg,model,n,(unsigned)cpu.pc,
            (unsigned)direct_get(&cpu,0xe0),(unsigned)direct_get(&cpu,0xf0),
            (unsigned)direct_get(&cpu,0xd0),(unsigned)direct_get(&cpu,0x81),
            (unsigned)(direct_get(&cpu,0x82)|(direct_get(&cpu,0x83)<<8)),
            (unsigned)(direct_get(&cpu,0x84)|(direct_get(&cpu,0x85)<<8)),
            (unsigned)direct_get(&cpu,0x86),bus.reads,bus.writes,bus.writes000f,bus.bad,
            bus.x[0],bus.x[1],bus.x[2],bus.x[3]);
        for(unsigned i=0;i<256;i++)fprintf(f,"%02X",(unsigned)cpu.iram[i]);
        fputc('\n',f);
        cases++;steps+=n;writecnt+=bus.writes;if(model)counter++;else mirror++;
    }
    must(fclose(f)==0,"trace fclose");
    printf("ORIGINAL_W2_STATUS000F_WRITERS_NATIVE_PASS cases=%u steps=%u mirror=%u w1c=%u writes=%u\n",cases,steps,mirror,counter,writecnt);
    return 0;
}
