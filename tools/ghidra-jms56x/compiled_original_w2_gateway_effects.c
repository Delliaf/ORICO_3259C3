/* Host-compiled original Ghidra C bodies with strictly reversible XDATA/DPS
 * fixture substitutions only (adapt_original_w2_gateway_c.py).
 * NOT exact unmodified firmware C, and no ACC/DPTR/PSW/SP equivalence implied. */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
typedef uint8_t byte;
typedef uint8_t undefined1;
static uint8_t fixture_iram[256];
static uint8_t fixture_xdata[65536];
static unsigned fixture_dps;
#define bINTMEM2e fixture_iram[0x2e]
#define DAT_INTMEM_68 fixture_iram[0x68]
#define DAT_INTMEM_69 fixture_iram[0x69]
static byte jms_unknown_dps(char v) {
    fprintf(stderr,"W2_GATEWAY_COMPILED_C_BAD_DPS %d\n",(int)v);
    exit(4);
}
#include "7702_adapted.c"
#include "DADF_adapted.c"

static void must(int ok,const char *label) {
    if(!ok){fprintf(stderr,"W2_GATEWAY_COMPILED_C_FAIL %s\n",label);exit(3);}
}
static unsigned seed(unsigned b,unsigned d,unsigned bits,unsigned mode) {
    return (13+41*bits+19*mode+7*b+3*d)&255u;
}
int main(int argc,char **argv){
    must(argc==2||(argc==3&&strcmp(argv[2],"--bad-oracle")==0),"arguments");
    unsigned bad=argc==3;
    FILE *f=fopen(argv[1],"wx");must(f!=NULL,"trace destination exists");
    unsigned cases=0;
    for(unsigned branch=0;branch<3;branch++)
    for(unsigned bank=0;bank<4;bank++)
    for(unsigned dps=0;dps<2;dps++)
    for(unsigned bits=0;bits<8;bits++)
    for(unsigned mode=0;mode<2;mode++){
        unsigned a=seed(bank,dps,bits,mode);
        unsigned set=(branch==1 || (branch==0 && (bits&1u)))?1u:0u;
        memset(fixture_xdata,0xaa,sizeof fixture_xdata);
        for(unsigned i=0;i<256;i++)fixture_iram[i]=(uint8_t)(i*17u+a);
        fixture_iram[0x2e]=(uint8_t)((fixture_iram[0x2e]&~4u)|(set?4u:0u));
        fixture_iram[0xa1]=0x65;fixture_iram[0xa2]=0xdf;
        fixture_xdata[0x7e20]=(uint8_t)(a^0x2a);
        fixture_xdata[0x3401]=(uint8_t)(a^0x35);
        fixture_xdata[0x7e1f]=0x6a;fixture_xdata[0x7e21]=0xa6;
        fixture_xdata[0x3400]=0x5a;fixture_xdata[0x3402]=0xa5;
        fixture_dps=dps;
        if(branch==0)candidate_dadf(NULL);
        else candidate_7702(NULL);
        if(bad&&branch==0&&bank==0&&dps==0&&bits==0&&mode==0)fixture_iram[0x68]^=1u;
        fprintf(f,"%u\t%u\t%u\t%u\t%u\t%02X\t%02X\t%02X\t%02X\t%02X\t%02X\t",
                branch,bank,dps,bits,mode,
                fixture_xdata[0x7e20],fixture_xdata[0x3401],
                fixture_xdata[0x7e1f],fixture_xdata[0x7e21],
                fixture_xdata[0x3400],fixture_xdata[0x3402]);
        for(unsigned i=0;i<256;i++)fprintf(f,"%02X",(unsigned)fixture_iram[i]);
        fputc('\n',f);
        cases++;
    }
    must(fclose(f)==0,"trace fclose");
    printf("W2_GATEWAY_COMPILED_SCOPED_C_PASS entries=2 cases=%u iram_bytes=256 xdata_sites=6\n",cases);
    return 0;
}
