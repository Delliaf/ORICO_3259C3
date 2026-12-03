/* Original W2 indexed JMP @A+DPTR arithmetic table byte execution.
 * All targets and bounded case indices are derived from original classified
 * CODE, NOT from decompiled function wrappers or invented computed edges. */
#include "cpu.h"
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
static const struct { unsigned setup,table,count,short_path; } tables[]={
    {0x0c79,0x0c87,8,0},{0x0fa4,0x0fb2,9,0},
    {0x1bc0,0x1bc7,8,1},{0x43a2,0x43b0,13,0},
    {0x5dc1,0x5dcf,11,0},{0x7735,0x7743,13,0},
    {0x8006,0x8014,12,0},{0x81bb,0x81c9,9,0},
    {0x9540,0x954e,12,0}
};
static void must(int ok,const char *label) {
    if(!ok){fprintf(stderr,"ARITH_TABLE_NATIVE_FAIL %s\n",label);exit(3);}
}
static unsigned local_parity(unsigned a) {
    unsigned v=0;
    for(unsigned b=0;b<8;b++)v^=(a>>b)&1u;
    return v;
}
int main(int argc,char **argv){
    must(argc==3||(argc==4&&strcmp(argv[3],"--bad-oracle")==0),"arguments");
    unsigned bad=argc==4;
    FILE *f=fopen(argv[1],"rb");must(f!=NULL,"original code input");
    uint8_t code[0xdf65];
    must(fread(code,1,sizeof code,f)==sizeof code&&fgetc(f)==EOF,"exact CODE size");
    must(fclose(f)==0,"CODE fclose");
    f=fopen(argv[2],"wx");must(f!=NULL,"private output already exists");
    unsigned cases=0,steps=0;
    for(size_t ti=0;ti<sizeof tables/sizeof tables[0];ti++){
        unsigned setup=tables[ti].setup,base=tables[ti].table,ncase=tables[ti].count;
        for(unsigned idx=0;idx<ncase;idx++)
        for(unsigned bank=0;bank<4;bank++)
        for(unsigned mode=0;mode<2;mode++){
            unsigned stub=base+3*idx,expected=(code[stub+1]<<8)|code[stub+2];
            must(code[stub]==0x02,"original LJMP stub");
            unsigned seed=(idx*31+mode*19+bank*7+17)&255u;
            unsigned psw=(seed&0xe0)|(bank<<3)|local_parity(idx);
            w1_cpu cpu;emu_init(&cpu,code,sizeof code);
            for(unsigned i=0;i<256;i++)cpu.iram[i]=(uint8_t)(i*17u+seed);
            cpu.pc=(uint16_t)setup;
            direct_put(&cpu,0xe0,(uint8_t)idx);
            direct_put(&cpu,0xf0,(uint8_t)(seed^0x53u));
            direct_put(&cpu,0xd0,(uint8_t)psw);
            direct_put(&cpu,0x81,0xa2);
            direct_put(&cpu,0x82,0x34);direct_put(&cpu,0x83,0x12);
            direct_put(&cpu,0x84,0x54);direct_put(&cpu,0x85,0x76);
            direct_put(&cpu,0x86,0);
            unsigned n=tables[ti].short_path?6:8;
            struct emu_fault fault;
            for(unsigned i=0;i<n;i++){
                enum emu_reason why=emu_step_profile(&cpu,&fault,EMU_DUAL_DPTR_EXPERIMENTAL);
                if(why!=EMU_OK){fprintf(stderr,"ARITH_TABLE_NATIVE_TRAP %04X idx=%u step=%u reason=%d at=%04X\n",setup,idx,i,(int)why,fault.pc);exit(4);}
            }
            if(bad&&ti==0&&idx==0&&bank==0&&mode==0)expected^=1;
            must(cpu.pc==expected,"computed jump lands at exact original classified LJMP target");
            must(direct_get(&cpu,0x86)==0,"DPS stayed DPTR0");
            fprintf(f,"%04X\t%04X\t%02X\t%u\t%u\t%u\t%04X\t%02X\t%02X\t%02X\t%02X\t%04X\t%04X\t%02X\t",
                    setup,stub,idx,bank,mode,n,(unsigned)cpu.pc,
                    (unsigned)direct_get(&cpu,0xe0),(unsigned)direct_get(&cpu,0xf0),
                    (unsigned)direct_get(&cpu,0xd0),(unsigned)direct_get(&cpu,0x81),
                    (unsigned)(direct_get(&cpu,0x82)|(direct_get(&cpu,0x83)<<8)),
                    (unsigned)(direct_get(&cpu,0x84)|(direct_get(&cpu,0x85)<<8)),
                    (unsigned)direct_get(&cpu,0x86));
            for(unsigned i=0;i<256;i++)fprintf(f,"%02X",(unsigned)cpu.iram[i]);
            fputc('\n',f);
            cases++;steps+=n;
        }
    }
    must(fclose(f)==0,"trace fclose");
    printf("ARITH_TABLE_NATIVE_PASS tables=9 stubs=95 cases=%u steps=%u\n",cases,steps);
    return 0;
}
