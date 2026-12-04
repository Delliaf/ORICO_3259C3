/* Compile the *actual* seven saved Ghidra C outputs as included private
 * source files. Macro bindings expose only the proven IRAM byte cells.
 * This deliberately does not pretend to model PSW, stack or hardware.
 * No generated C content is copied to the repository. */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static uint8_t iram[256];
#define DAT_INTMEM_68 iram[0x68]
#define DAT_INTMEM_69 iram[0x69]
#define DAT_INTMEM_6c iram[0x6c]
#define DAT_INTMEM_6d iram[0x6d]
#define DAT_INTMEM_5c iram[0x5c]
#define DAT_INTMEM_5d iram[0x5d]
#define DAT_INTMEM_54 iram[0x54]
#define DAT_INTMEM_55 iram[0x55]
#define DAT_INTMEM_58 iram[0x58]
#define DAT_INTMEM_59 iram[0x59]
#define DAT_INTMEM_60 iram[0x60]
#define DAT_INTMEM_61 iram[0x61]
#define bINTMEM21 iram[0x21]
#define bINTMEM22 iram[0x22]
#include "DEEC.c"
#include "DEF3.c"
#include "DD7C.c"
#include "DDA4.c"
#include "DE40.c"
#include "DE49.c"
#include "D6B9.c"

static void must(int ok,const char *reason) {
    if(!ok){fprintf(stderr,"GENERATED_C_CALLBACK_FAIL %s\n",reason);exit(3);}
}
static unsigned seed_for(unsigned bank,unsigned dps,unsigned bits,unsigned mode) {
    return (bits*41+mode*19+bank*7+dps*3+13)&255u;
}
static void invoke(unsigned entry) {
    switch(entry) {
        case 0xdeec:candidate_deec();return;
        case 0xdef3:candidate_def3();return;
        case 0xdd7c:candidate_dd7c();return;
        case 0xdda4:candidate_dda4();return;
        case 0xde40:candidate_de40();return;
        case 0xde49:candidate_de49();return;
        case 0xd6b9:candidate_d6b9();return;
    }
    must(0,"unexpected entry");
}
int main(int argc,char **argv) {
    must(argc==2||(argc==3&&strcmp(argv[2],"--bad-oracle")==0),"arguments");
    unsigned bad=argc==3;
    FILE *f=fopen(argv[1],"wx");must(f!=NULL,"trace destination must be new");
    const unsigned roots[]={0xdeec,0xdef3,0xdd7c,0xdda4,0xde40,0xde49,0xd6b9};
    unsigned cases=0;
    for(unsigned ri=0;ri<sizeof roots/sizeof roots[0];ri++) {
        unsigned entry=roots[ri];
        for(unsigned bank=0;bank<4;bank++)
        for(unsigned dps=0;dps<2;dps++)
        for(unsigned bits=0;bits<8;bits++)
        for(unsigned mode=0;mode<2;mode++) {
            unsigned seed=seed_for(bank,dps,bits,mode);
            for(unsigned i=0;i<256;i++)iram[i]=(uint8_t)(i*17u+seed);
            iram[0x22]=(uint8_t)((iram[0x22]&~0x09u)|((bits&1u)?1u:0u)|((bits&2u)?8u:0u));
            iram[0x21]=(uint8_t)((iram[0x21]&~0x10u)|((bits&4u)?0x10u:0u));
            iram[0xa1]=0x65;iram[0xa2]=0xdf;
            invoke(entry);
            if(bad&&entry==0xdeec&&bank==0&&dps==0&&bits==0&&mode==0)iram[0x68]^=1u;
            fprintf(f,"%04X\t%u\t%u\t%u\t%u\t",entry,bank,dps,bits,mode);
            for(unsigned i=0;i<256;i++)fprintf(f,"%02X",(unsigned)iram[i]);
            fputc('\n',f);
            cases++;
        }
    }
    must(fclose(f)==0,"trace close");
    printf("GENERATED_C_CALLBACK_PASS entries=7 cases=%u full_iram_bytes=256\n",cases);
    return 0;
}
