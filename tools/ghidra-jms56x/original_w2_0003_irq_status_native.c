/*
 * Original W2 CPU vector 0003 -> 976A with original five-register PUSH
 * prologue, original MOV DPTR,#000E -> read000E -> INC DPTR -> read000F
 * at 977E, and original 97AC conditional status write on status bit0.
 * Synthetic vector PC plus caller IRQ frame; NO actual hardware IRQ injected.
 * Fail closed before helper DE95/CE9C/DCE4 and before 97B4 unknown tail.
 */
#include "cpu.h"
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
enum { STATUS_N=6,BANK_N=4,DPS_N=2,SEED_N=2,MODE_N=2 };
static const uint8_t statuses[STATUS_N]={0x00,0x01,0x10,0x20,0x11,0xff};
typedef struct {
    uint8_t e,f; /* synthetic external XDATA 000E/000F */
    unsigned model,reads,writes,r000e,r000f,w000f,bad;
} Bus;
static void must(int ok,const char *label){
    if(!ok){fprintf(stderr,"W2_IRQ0003_NATIVE_FAIL %s\n",label);exit(3);}
}
static unsigned parity_local(unsigned a){
    unsigned v=0;for(unsigned i=0;i<8;i++)v^=(a>>i)&1u;return v;
}
static int read_x(void *ctx,uint16_t addr,uint8_t *v){
    Bus *b=(Bus*)ctx;
    if(addr==0x000e){b->reads++;b->r000e++;*v=b->e;return 0;}
    if(addr==0x000f){b->reads++;b->r000f++;*v=b->f;return 0;}
    b->bad++;return -1;
}
static int write_x(void *ctx,uint16_t addr,uint8_t v){
    Bus *b=(Bus*)ctx;
    if(addr!=0x000f||v!=1){b->bad++;return -1;}
    b->writes++;b->w000f++;
    b->f=b->model?(uint8_t)(b->f&~v):v;
    return 0;
}
int main(int argc,char **argv){
    must(argc==3||(argc==4&&strcmp(argv[3],"--bad-oracle")==0),"arguments");
    unsigned bad=argc==4;
    FILE *f=fopen(argv[1],"rb");must(f!=NULL,"original private CODE input");
    uint8_t code[0xdf65];
    must(fread(code,1,sizeof code,f)==sizeof code&&fgetc(f)==EOF,"CODE original size");
    must(fclose(f)==0,"CODE fclose");
    must(!memcmp(code+0x0003,"\x02\x97\x6a",3),"original vector 0003 LJMP 976A");
    must(!memcmp(code+0x976a,"\xc0\xe0\xc0\xf0\xc0\x83\xc0\x82\xc0\xd0\x75\xd0\x08\x90\x00\x0e\xe0\xf5\x32\xa3\xe0\xf5\x33",23),"original 976A..977F push/read/increment bytes");
    must(!memcmp(code+0x97a7,"\x90\x00\x0f\x74\x01\xf0\xc2\x72\x7f\x4c",10),"original 97A7..97AF writer and bit72");
    f=fopen(argv[2],"wx");must(f!=NULL,"new trace destination");
    unsigned cases=0,steps=0,writer_hits=0,reader_hits=0;
    for(unsigned si=0;si<STATUS_N;si++)
    for(unsigned bank=0;bank<BANK_N;bank++)
    for(unsigned dps=0;dps<DPS_N;dps++)
    for(unsigned bg=0;bg<SEED_N;bg++)
    for(unsigned mode=0;mode<MODE_N;mode++){
        unsigned a=(13+41*si+19*bg+7*bank+3*dps)&255u;
        unsigned b=0x53^bg;
        unsigned psw=(a&0xe0)|(bank<<3)|parity_local(a);
        unsigned status=statuses[si];
        unsigned seed_e=(bg?0x80u:0x00u);
        unsigned next=status==0?0x97b4:(status&0x10u)?0x978a:(status&0x20u)?0x9798:0x97b1;
        unsigned status_write=(next==0x97b1);
        unsigned expected_a=status_write?1:status;
        unsigned expected_psw=0x08u|parity_local(expected_a);
        Bus bus={.e=(uint8_t)seed_e,.f=(uint8_t)status,.model=mode};
        w1_cpu cpu;emu_init(&cpu,code,sizeof code);
        cpu.ctx=&bus;cpu.xread=read_x;cpu.xwrite=write_x;
        cpu.pc=0x0003;
        for(unsigned i=0;i<256;i++)cpu.iram[i]=(uint8_t)(i*17u+a);
        cpu.iram[0x2e]|=4u;
        cpu.iram[0xa1]=0x65;cpu.iram[0xa2]=0xdf; /* synthetic interrupted PC */
        uint8_t expected[256];memcpy(expected,cpu.iram,sizeof expected);
        expected[0xa3]=(uint8_t)a;expected[0xa4]=(uint8_t)b;
        expected[0xa5]=0x12;expected[0xa6]=0x34;expected[0xa7]=(uint8_t)psw;
        expected[0x32]=(uint8_t)seed_e;expected[0x33]=(uint8_t)status;
        if(status_write){expected[0x2e]&=(uint8_t)~4u;expected[0x0f]=0x4c;}
        unsigned expected_xf=status_write?(mode?(status&~1u):1u):status;
        if(bad&&si==1&&bank==0&&dps==0&&bg==0&&mode==0)expected[0x33]^=1u;
        direct_put(&cpu,0xe0,(uint8_t)a);direct_put(&cpu,0xf0,(uint8_t)b);
        direct_put(&cpu,0xd0,(uint8_t)psw);direct_put(&cpu,0x81,0xa2);
        direct_put(&cpu,0x82,0x34);direct_put(&cpu,0x83,0x12);
        direct_put(&cpu,0x84,0x54);direct_put(&cpu,0x85,0x76);direct_put(&cpu,0x86,(uint8_t)dps);
        unsigned n=0,r977e=0,w97ac=0;struct emu_fault fault;
        while(cpu.pc!=next&&n<60){
            unsigned pc=cpu.pc;
            if(pc==0x977e)r977e++;
            if(pc==0x97ac)w97ac++;
            enum emu_reason why=emu_step_profile(&cpu,&fault,EMU_DUAL_DPTR_EXPERIMENTAL);
            if(why!=EMU_OK){fprintf(stderr,"W2_IRQ0003_NATIVE_TRAP si=%u bank=%u dps=%u bg=%u mode=%u pc=%04X reason=%d address=%04X\n",si,bank,dps,bg,mode,pc,(int)why,fault.address);exit(4);}
            n++;
        }
        must(cpu.pc==next && r977e==1 && w97ac==status_write,"original vector path / dynamic 000F read and write sites");
        must(bus.bad==0&&bus.r000e==1&&bus.r000f==1&&bus.w000f==status_write,"exact two source reads and conditional write");
        must(bus.e==seed_e&&bus.f==expected_xf,"original XDATA model contents");
        for(unsigned i=0;i<256;i++)if(cpu.iram[i]!=expected[i]){
            fprintf(stderr,"ORIGINAL_IRQ0003_IRAM_ORACLE_MISMATCH si=%u bank=%u dps=%u bg=%u mode=%u pc=%04X addr=%02X got=%02X expected=%02X n=%u\n",si,bank,dps,bg,mode,cpu.pc,i,cpu.iram[i],expected[i],n);exit(6);
        }
        must(direct_get(&cpu,0xe0)==expected_a&&direct_get(&cpu,0xf0)==b,"original ACC/B");
        must(direct_get(&cpu,0xd0)==expected_psw&&direct_get(&cpu,0x81)==0xa7,"PSW bank1+parity and 5 PUSH stack");
        unsigned selected= status_write?0x000f:0x000f;
        must((dps?direct_get(&cpu,0x84)|(direct_get(&cpu,0x85)<<8):direct_get(&cpu,0x82)|(direct_get(&cpu,0x83)<<8))==(int)selected,"selected original DPTR after INC");
        must((dps?direct_get(&cpu,0x82)|(direct_get(&cpu,0x83)<<8):direct_get(&cpu,0x84)|(direct_get(&cpu,0x85)<<8))==(int)(dps?0x1234:0x7654),"other DPTR intact");
        must(direct_get(&cpu,0x86)==dps,"DPS original");
        fprintf(f,"%u\t%u\t%u\t%u\t%u\t%u\t%04X\t%02X\t%02X\t%02X\t%02X\t%04X\t%04X\t%02X\t%u\t%u\t%u\t%u\t%02X\t%02X\t",
            si,bank,dps,bg,mode,n,(unsigned)cpu.pc,
            (unsigned)direct_get(&cpu,0xe0),(unsigned)direct_get(&cpu,0xf0),
            (unsigned)direct_get(&cpu,0xd0),(unsigned)direct_get(&cpu,0x81),
            (unsigned)(direct_get(&cpu,0x82)|(direct_get(&cpu,0x83)<<8)),
            (unsigned)(direct_get(&cpu,0x84)|(direct_get(&cpu,0x85)<<8)),
            (unsigned)direct_get(&cpu,0x86),bus.reads,bus.writes,r977e,w97ac,bus.e,bus.f);
        for(unsigned i=0;i<256;i++)fprintf(f,"%02X",(unsigned)cpu.iram[i]);
        fputc('\n',f);
        cases++;steps+=n;reader_hits+=r977e;writer_hits+=w97ac;
    }
    must(fclose(f)==0,"trace fclose");
    printf("ORIGINAL_W2_IRQ0003_NATIVE_PASS cases=%u steps=%u dynamic_977E_reads=%u conditional_97AC_writes=%u\n",cases,steps,reader_hits,writer_hits);
    return 0;
}
