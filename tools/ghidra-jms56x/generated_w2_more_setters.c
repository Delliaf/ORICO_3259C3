/* Compile the *actual* thirteen saved Ghidra C outputs as included private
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
#define bINTMEM2e iram[0x2e]
#define bINTMEM2f iram[0x2f]
#define DAT_INTMEM_41 iram[0x41]
#define DAT_INTMEM_64 iram[0x64]
#define DAT_INTMEM_65 iram[0x65]
#include "D600.c"
#include "DCCE.c"
#include "DC81.c"
#include "DF2D.c"
#include "DED7.c"
#include "DE52.c"
#include "DE37.c"
#include "DDDD.c"
#include "DDD4.c"
#include "DEFA.c"
#include "DEE5.c"
#include "DEBB.c"
#include "DF48.c"

static void must(int ok,const char *reason) {
    if(!ok){fprintf(stderr,"GENERATED_MORE_C_FAIL %s\n",reason);exit(3);}
}
static unsigned seed_for(unsigned bank,unsigned dps,unsigned bits,unsigned mode) {
    return (bits*41+mode*19+bank*7+dps*3+13)&255u;
}
static void invoke(unsigned entry) {
    switch(entry) {
        case 0xd600:candidate_d600();return;
        case 0xdcce:candidate_dcce();return;
        case 0xdc81:candidate_dc81();return;
        case 0xdf2d:candidate_df2d();return;
        case 0xded7:candidate_ded7();return;
        case 0xde52:candidate_de52();return;
        case 0xde37:candidate_de37();return;
        case 0xdddd:candidate_dddd();return;
        case 0xddd4:candidate_ddd4();return;
        case 0xdefa:candidate_defa();return;
        case 0xdee5:candidate_dee5();return;
        case 0xdebb:candidate_debb();return;
        case 0xdf48:candidate_df48();return;
    }
    must(0,"unexpected entry");
}
int main(int argc,char **argv) {
    must(argc==2||(argc==3&&strcmp(argv[2],"--bad-oracle")==0),"arguments");
    unsigned bad=argc==3;
    FILE *f=fopen(argv[1],"wx");must(f!=NULL,"trace destination must be new");
    const unsigned roots[]={0xd600,0xdcce,0xdc81,0xdf2d,0xded7,0xde52,0xde37,0xdddd,0xddd4,0xdefa,0xdee5,0xdebb,0xdf48};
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
            if(bad&&entry==0xd600&&bank==0&&dps==0&&bits==0&&mode==0)iram[0x58]^=1u;
            fprintf(f,"%04X\t%u\t%u\t%u\t%u\t",entry,bank,dps,bits,mode);
            for(unsigned i=0;i<256;i++)fprintf(f,"%02X",(unsigned)iram[i]);
            fputc('\n',f);
            cases++;
        }
    }
    must(fclose(f)==0,"trace close");
    printf("GENERATED_MORE_C_PASS entries=13 cases=%u full_iram_bytes=256\n",cases);
    return 0;
}
