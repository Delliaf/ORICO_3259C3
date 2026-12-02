/* Offline original/built W2 VPD-B1 differential; no hardware semantics. */
#include "cpu.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <assert.h>

typedef struct {
    uint8_t uasp_lun, flags[2], rpm[4], response[3];
    unsigned reads, writes;
} fixture;
static int rd(void *ctx,uint16_t a,uint8_t *v) {
    fixture *f=ctx;
    if(a==0x780d) *v=f->uasp_lun;
    else if(a>=0x3fa9 && a<=0x3faa) *v=f->flags[a-0x3fa9];
    else if(a>=0x4c00 && a<=0x4c03) *v=f->rpm[a-0x4c00];
    else return -1;
    f->reads++; return 0;
}
static int wr(void *ctx,uint16_t a,uint8_t v) {
    fixture *f=ctx;
    if(a<0x3a03 || a>0x3a05) return -1;
    f->response[a-0x3a03]=v; f->writes++; return 0;
}
static unsigned run(w1_cpu *cpu,uint16_t start,uint16_t end) {
    struct emu_fault fault;
    unsigned n=0; cpu->pc=start;
    while(cpu->pc!=end && n<100) {
        if(emu_step(cpu,&fault)!=EMU_OK) {
            fprintf(stderr,"trap pc=%04x addr=%04x reason=%d\n",fault.pc,fault.address,fault.reason);
            exit(2);
        }
        n++;
    }
    assert(cpu->pc==end);return n;
}
static void load(const char *path,uint8_t *buf) {
    FILE *f=fopen(path,"rb");assert(f);
    assert(fread(buf,1,524288,f)==524288);assert(fgetc(f)==EOF);assert(fclose(f)==0);
}
int main(int argc,char **argv) {
    assert(argc==3);
    static uint8_t original[524288],candidate[524288];
    load(argv[1],original);load(argv[2],candidate);
    static const unsigned rpm[]={0,1,2,0x400,0x401,5400,7200,0xfffe,0xffff};
    unsigned long long cases=0,steps=0,old_wrong=0,new_wrong=0,alternate=0,reserved=0;
    for(unsigned bank=0;bank<2;bank++)
    for(unsigned rb=0;rb<4;rb++)
    for(unsigned lun=0;lun<2;lun++)
    for(unsigned swap=0;swap<2;swap++)
    for(unsigned flags=0;flags<4;flags++)
    for(unsigned i=0;i<sizeof rpm/sizeof rpm[0];i++)
    for(unsigned j=0;j<sizeof rpm/sizeof rpm[0];j++)
    for(unsigned seed=0;seed<2;seed++)
    for(unsigned mode=0;mode<2;mode++) {
        const unsigned port=lun^swap, v[2]={rpm[i],rpm[j]};
        unsigned results[2];
        for(unsigned patched=0;patched<2;patched++) {
            fixture f={0};w1_cpu c;
            f.uasp_lun=(uint8_t)((lun<<5)|0x15);
            f.flags[0]=flags&1;f.flags[1]=(flags>>1)&1;
            f.rpm[0]=(uint8_t)(v[0]>>8);f.rpm[1]=(uint8_t)v[0];
            f.rpm[2]=(uint8_t)(v[1]>>8);f.rpm[3]=(uint8_t)v[1];
            memset(f.response,seed?0xa5:0,sizeof f.response);
            emu_init(&c,(patched?candidate:original)+0x10000+0x20000*bank,0xfff0);
            c.ctx=&f;c.xread=rd;c.xwrite=wr;
            direct_put(&c,0xd0,(uint8_t)(rb<<3));
            c.iram[0x4a]=(uint8_t)swap;c.iram[0x4b]=(uint8_t)(1^swap);
            c.iram[0x47]=mode?0x0e:0x00;
            steps+=run(&c,0x55d1,0x55e4);
            assert(c.iram[0x40]==lun && c.iram[0x43]==port);
            assert(f.reads==1 && f.writes==0);
            steps+=run(&c,0x2096,0x20fa);
            assert(f.response[0]==0x3c);
            results[patched]=((unsigned)f.response[1]<<8)|f.response[2];
            if(mode) {
                unsigned expected=patched?v[port]:(f.flags[lun]?((seed?0xa500:0)|1):v[lun]);
                assert(results[patched]==expected);
                assert(f.writes==(patched||!f.flags[lun]?3u:2u));
                if(!patched && results[patched]!=v[port]) old_wrong++;
                if(patched && results[patched]!=v[port]) new_wrong++;
                /* Reserved ATA/SCSI rotation encodings passed through, not normalized. */
                if(patched && ((v[port]>=2 && v[port]<=0x400)||v[port]==0xffff)) reserved++;
            } else {
                assert(results[patched]==(v[0]==v[1]?v[0]:0));
                assert(f.writes==3);
                alternate++;
            }
            assert(c.iram[0x40]==lun && c.iram[0x43]==port);
            cases++;
        }
        if(!mode) assert(results[0]==results[1]);
    }
    assert(new_wrong==0);
    printf("{\"native_cases\":%llu,\"instructions\":%llu,\"stock_port_oracle_mismatches\":%llu,\"candidate_port_oracle_mismatches\":%llu,\"alternate_mode_cases\":%llu,\"candidate_reserved_passthrough_cases\":%llu}\n",cases,steps,old_wrong,new_wrong,alternate,reserved);
    return 0;
}
