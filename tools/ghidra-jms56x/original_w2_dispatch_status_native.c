/* Original W2 producer DADF -> manually selected 7CD0 real computed callback
 * JMP @A+DPTR -> C746 -> nested 70A1 software status. No invented IRQ. */
#include "cpu.h"
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
typedef struct {
    uint8_t x000f,x7e20;
    unsigned nr,nw,r000f,r7e20,w000f,w7e20;
    uint16_t last_pc;
} Bus;
static void must(int ok,const char *label){
    if(!ok){fprintf(stderr,"W2_DISPATCH_STATUS_NATIVE_FAIL %s\n",label);exit(3);}
}
static unsigned parity_local(unsigned a){
    unsigned v=0;for(unsigned i=0;i<8;i++)v^=(a>>i)&1u;return v;
}
static int read_x(void *ctx,uint16_t addr,uint8_t *v){
    Bus *b=(Bus*)ctx;
    if(addr==0x000f){b->nr++;b->r000f++;*v=b->x000f;return 0;}
    if(addr==0x7e20){b->nr++;b->r7e20++;*v=b->x7e20;return 0;}
    return -1;
}
static int write_x(void *ctx,uint16_t addr,uint8_t v){
    Bus *b=(Bus*)ctx;
    if(addr==0x000f&&v==1){b->nw++;b->w000f++;b->x000f=v;return 0;}
    if(addr==0x7e20&&v==0x5a){b->nw++;b->w7e20++;b->x7e20=v;return 0;}
    return -1;
}
int main(int argc,char **argv){
    must(argc==3||(argc==4&&strcmp(argv[3],"--bad-oracle")==0),"arguments");
    unsigned bad=argc==4;
    FILE *f=fopen(argv[1],"rb");must(f!=NULL,"original input");
    uint8_t code[0xdf65];
    must(fread(code,1,sizeof code,f)==sizeof code&&fgetc(f)==EOF,"CODE original size");
    must(fclose(f)==0,"CODE fclose");
    must(!memcmp(code+0xdadf,"\x90\x7e\x20\x74\x5a\xf0\x75\x68\xc7\x75\x69\x46\x22",13),"DADF original source");
    must(!memcmp(code+0x7cd0,"\x85\x68\x66\x85\x69\x67\xaa\x66\xa9\x67\x12\x5a\xe6",13),"7CD0 original callback copy and LCALL");
    must(!memcmp(code+0x5ae6,"\x8a\x83\x89\x82\xe4\x73",6),"5AE6 computed JMP original");
    f=fopen(argv[2],"wx");must(f!=NULL,"new trace");
    unsigned cases=0,steps=0,dispatch_hits=0;
    for(unsigned status=0;status<2;status++)
    for(unsigned bank=0;bank<4;bank++)
    for(unsigned bits=0;bits<8;bits++)
    for(unsigned mode=0;mode<2;mode++){
        unsigned a=(19+17*bits+13*mode+7*bank)&255u;
        unsigned b=0x53^mode;
        unsigned psw=(a&0xe0)|(bank<<3)|parity_local(a);
        Bus bus={.x000f=(uint8_t)status,.x7e20=(uint8_t)(a^0x2a)};
        w1_cpu cpu;emu_init(&cpu,code,sizeof code);
        cpu.ctx=&bus;cpu.xread=read_x;cpu.xwrite=write_x;
        cpu.pc=0xdadf;
        for(unsigned i=0;i<256;i++)cpu.iram[i]=(uint8_t)(i*17u+a);
        cpu.iram[0x20]&=(uint8_t)~1u;
        cpu.iram[0x2e]|=4u;
        cpu.iram[0xa1]=0x65;cpu.iram[0xa2]=0xdf;
        uint8_t expected[256];memcpy(expected,cpu.iram,sizeof expected);
        expected[0x68]=0xc7;expected[0x69]=0x46;
        expected[0x66]=0xc7;expected[0x67]=0x46;
        expected[bank*8+2]=0xc7;expected[bank*8+1]=0x46;
        expected[0xa3]=0xdd;expected[0xa4]=0x7c;
        expected[0xa5]=0x6b;expected[0xa6]=0xc7;
        if(status==1){expected[0x2e]&=(uint8_t)~4u;expected[bank*8+7]=0x4c;}
        if(bad&&status==0&&bank==0&&bits==0&&mode==0)expected[0x68]^=1u;
        direct_put(&cpu,0xe0,(uint8_t)a);direct_put(&cpu,0xf0,(uint8_t)b);
        direct_put(&cpu,0xd0,(uint8_t)psw);direct_put(&cpu,0x81,0xa2);
        direct_put(&cpu,0x82,0x34);direct_put(&cpu,0x83,0x12);
        direct_put(&cpu,0x84,0x54);direct_put(&cpu,0x85,0x76);direct_put(&cpu,0x86,0);
        unsigned n=0,source_steps=0;struct emu_fault fault;
        while(cpu.pc!=0xdf65&&n<20){
            unsigned pc=cpu.pc;
            enum emu_reason why=emu_step_profile(&cpu,&fault,EMU_DUAL_DPTR_EXPERIMENTAL);
            if(why!=EMU_OK){fprintf(stderr,"W2_DISPATCH_STATUS_NATIVE_TRAP source pc=%04X why=%d\n",pc,(int)why);exit(4);}
            n++;
        }
        must(cpu.pc==0xdf65 && n==6,"original DADF machine source returned");
        must(cpu.iram[0x68]==0xc7&&cpu.iram[0x69]==0x46&&bus.x7e20==0x5a,"original DADF source effects");
        must(direct_get(&cpu,0x81)==0xa0,"original initial source RET");
        source_steps=n;
        /* Explicit scheduler admission fixture: original CPU+IRAM+SFR+XDATA
         * retained, but this PC/SP selection is NOT a natural IRQ proof. */
        cpu.pc=0x7cd0;
        direct_put(&cpu,0x81,0xa2);
        const unsigned endpoint=status?0xdcd9:0x7cdd;
        unsigned callback_seen=0,computed_seen=0;
        while(cpu.pc!=endpoint&&n<70){
            unsigned pc=cpu.pc;
            if(pc==0x5aeb)computed_seen++;
            if(pc==0xc746)callback_seen++;
            enum emu_reason why=emu_step_profile(&cpu,&fault,EMU_DUAL_DPTR_EXPERIMENTAL);
            if(why!=EMU_OK){fprintf(stderr,"W2_DISPATCH_STATUS_NATIVE_TRAP computed pc=%04X status=%u why=%d address=%04X\n",pc,status,(int)why,fault.address);exit(4);}
            n++;
        }
        must(cpu.pc==endpoint&&computed_seen==1&&callback_seen==1,"original computed callback and target");
        must(bus.x7e20==0x5a&&bus.x000f==(uint8_t)status,"original software XDATA producer/status");
        must(bus.w7e20==1&&bus.r7e20==1&&bus.r000f==(status?2u:3u)&&bus.w000f==(status?1u:0u),"original exact XDATA op ledger");
        for(unsigned i=0;i<256;i++)if(cpu.iram[i]!=expected[i]){
            fprintf(stderr,"ORIGINAL_DISPATCH_IRAM_MISMATCH status=%u bank=%u bits=%u mode=%u at=%02X got=%02X expected=%02X pc=%04X\n",status,bank,bits,mode,i,cpu.iram[i],expected[i],cpu.pc);exit(6);
        }
        must(direct_get(&cpu,0xe0)==status&&direct_get(&cpu,0xf0)==b,"ACC/B final");
        must(direct_get(&cpu,0xd0)==((psw&~1u)|parity_local(status)),"PSW/bank/parity");
        must(direct_get(&cpu,0x81)==(status?0xa6:0xa2),"nested LCALL stacks");
        must(direct_get(&cpu,0x82)==0x0f&&direct_get(&cpu,0x83)==0x00,"original selected DPTR0 after software status");
        must(direct_get(&cpu,0x84)==0x54&&direct_get(&cpu,0x85)==0x76&&direct_get(&cpu,0x86)==0,"DPTR1/DPS untouched");
        fprintf(f,"%u\t%u\t%u\t%u\t%u\t%u\t%04X\t%02X\t%02X\t%02X\t%02X\t%04X\t%04X\t%02X\t%u\t%u\t%u\t%u\t%u\t%u\t%02X\t%02X\t",
            status,bank,bits,mode,n,source_steps,(unsigned)cpu.pc,
            (unsigned)direct_get(&cpu,0xe0),(unsigned)direct_get(&cpu,0xf0),
            (unsigned)direct_get(&cpu,0xd0),(unsigned)direct_get(&cpu,0x81),
            (unsigned)(direct_get(&cpu,0x82)|(direct_get(&cpu,0x83)<<8)),
            (unsigned)(direct_get(&cpu,0x84)|(direct_get(&cpu,0x85)<<8)),
            (unsigned)direct_get(&cpu,0x86),bus.nr,bus.nw,bus.r000f,bus.r7e20,bus.w000f,bus.w7e20,bus.x000f,bus.x7e20);
        for(unsigned i=0;i<256;i++)fprintf(f,"%02X",(unsigned)cpu.iram[i]);
        fputc('\n',f);
        cases++;steps+=n;dispatch_hits+=computed_seen;
    }
    must(fclose(f)==0,"trace fclose");
    printf("ORIGINAL_W2_DISPATCH_STATUS_NATIVE_PASS cases=%u steps=%u sources=%u computed=%u\n",cases,steps,cases,dispatch_hits);
    return 0;
}
