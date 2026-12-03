/* Original W2 machine-code callback setter entries, strict offline native
 * architectural replay against an independent byte-level effect oracle.
 * The caller supplies owner-private original CODE; no device interaction.
 * This is not execution of, or equivalence proof for, the Ghidra C output. */
#include "cpu.h"
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>

static const unsigned roots[] = {0xd600,0xdcce,0xdc81,0xdf2d,0xded7,0xde52,0xde37,
                                  0xdddd,0xddd4,0xdefa,0xdee5,0xdebb,0xdf48};
static unsigned cases,steps;

static void must(int ok,const char *why){
    if (!ok) { fprintf(stderr,"CALLBACK_MORE_NATIVE_FAIL %s\n",why); exit(3); }
}
static unsigned bitparity(unsigned a) {
    unsigned v=0;
    for(unsigned i=0;i<8;i++)v^=(a>>i)&1u;
    return v;
}
static unsigned seed_for(unsigned bank,unsigned dps,unsigned bits,unsigned mode) {
    return (bits*41+mode*19+bank*7+dps*3+13)&255u;
}
static unsigned expected_steps(unsigned root) {
    switch(root) {
      case 0xd600:return 7;
      case 0xdcce:case 0xdc81:return 5;
      case 0xdf2d:case 0xded7:case 0xde52:case 0xde37:
      case 0xdddd:case 0xddd4:return 4;
      case 0xdefa:case 0xdee5:case 0xdebb:return 3;
      case 0xdf48:return 2;
      default:must(0,"unexpected entry");return 0;
    }
}
static void expected_state(unsigned root,uint8_t *ram) {
    switch(root) {
      case 0xd600:
        ram[0x58]=0xc0;ram[0x59]=0x41;ram[0x5c]=0x55;ram[0x5d]=0x1c;
        ram[0x54]=0xdf;ram[0x55]=0x5e;break;
      case 0xdcce:
        ram[0x22]|=0x02;ram[0x21]&=(uint8_t)~0x10;
        ram[0x54]=0xbb;ram[0x55]=0x55;break;
      case 0xdc81:
        ram[0x2e]&=(uint8_t)~0x02;ram[0x22]|=0x08;
        ram[0x60]=0xdd;ram[0x61]=0x90;break;
      case 0xdf2d:
        ram[0x41]=0;ram[0x21]&=(uint8_t)~0x10;break;
      case 0xded7:
        ram[0x2f]&=(uint8_t)~0x30;ram[0x2e]&=(uint8_t)~0x20;break;
      case 0xde52:case 0xdddd:
        ram[0x22]&=(uint8_t)~0x04;ram[0x64]=0xdf;ram[0x65]=0x61;break;
      case 0xde37:
        ram[0x22]&=(uint8_t)~0x01;ram[0x6c]=0xdf;ram[0x6d]=0x5c;break;
      case 0xddd4:
        ram[0x22]&=(uint8_t)~0x08;ram[0x60]=0xdf;ram[0x61]=0x5a;break;
      case 0xdefa:ram[0x58]=0xdf;ram[0x59]=0x63;break;
      case 0xdee5:ram[0x58]=0xc0;ram[0x59]=0x41;break;
      case 0xdebb:ram[0x68]=0xdf;ram[0x69]=0x57;break;
      case 0xdf48:ram[0x22]&=(uint8_t)~0x04;break;
      default:must(0,"unexpected entry");
    }
}
int main(int argc,char **argv){
    must(argc==3 || (argc==4 && strcmp(argv[3],"--bad-oracle")==0),"arguments");
    unsigned bad=argc==4;
    uint8_t code[0xdf65];
    FILE *f=fopen(argv[1],"rb");must(f!=NULL,"original code input");
    must(fread(code,1,sizeof code,f)==sizeof code && fgetc(f)==EOF,"exact CODE size");
    must(fclose(f)==0,"CODE close");
    f=fopen(argv[2],"wx");must(f!=NULL,"trace destination must be new");
    for(size_t ri=0;ri<sizeof roots/sizeof roots[0];ri++){
        unsigned entry=roots[ri];
        for(unsigned bank=0;bank<4;bank++)
        for(unsigned dps=0;dps<2;dps++)
        for(unsigned bits=0;bits<8;bits++)
        for(unsigned mode=0;mode<2;mode++){
            unsigned a=seed_for(bank,dps,bits,mode);
            unsigned psw=(a&0xe0)|(bank<<3)|bitparity(a);
            unsigned expected_acc=entry==0xdf2d?0:a;
            unsigned expected_psw=entry==0xdf2d?(psw&~1u):psw;
            unsigned b=0x53^mode;
            w1_cpu cpu;emu_init(&cpu,code,sizeof code);cpu.pc=(uint16_t)entry;
            for(unsigned i=0;i<256;i++)cpu.iram[i]=(uint8_t)(i*17u+a);
            cpu.iram[0x22]=(uint8_t)((cpu.iram[0x22]&~0x09u)|((bits&1)?1u:0u)|((bits&2)?8u:0u));
            cpu.iram[0x21]=(uint8_t)((cpu.iram[0x21]&~0x10u)|((bits&4)?0x10u:0u));
            cpu.iram[0xa1]=0x65;cpu.iram[0xa2]=0xdf;
            uint8_t expected[256];memcpy(expected,cpu.iram,sizeof expected);
            expected_state(entry,expected);
            if(bad && entry==0xd600 && bank==0 && dps==0 && bits==0 && mode==0)
                expected[0x58]^=1u;
            direct_put(&cpu,0xe0,(uint8_t)a);
            direct_put(&cpu,0xf0,(uint8_t)b);
            direct_put(&cpu,0xd0,(uint8_t)psw);
            direct_put(&cpu,0x81,0xa2);
            direct_put(&cpu,0x82,0x34);direct_put(&cpu,0x83,0x12);
            direct_put(&cpu,0x84,0x54);direct_put(&cpu,0x85,0x76);
            direct_put(&cpu,0x86,(uint8_t)dps);
            unsigned n=0;struct emu_fault fault;
            while(cpu.pc!=0xdf65 && n<16){
                enum emu_reason why=emu_step_profile(&cpu,&fault,EMU_DUAL_DPTR_EXPERIMENTAL);
                if(why!=EMU_OK){fprintf(stderr,"native trap %04X %d at %04X\n",entry,(int)why,fault.pc);exit(4);}
                n++;
            }
            must(cpu.pc==0xdf65&&n==expected_steps(entry),"return/step");
            must(memcmp(cpu.iram,expected,256)==0,"independent IRAM oracle");
            must(direct_get(&cpu,0xe0)==expected_acc&&direct_get(&cpu,0xf0)==b,"ACC/B preserved");
            must(direct_get(&cpu,0xd0)==expected_psw&&direct_get(&cpu,0x81)==0xa0,"PSW/bank/SP preserved");
            must(direct_get(&cpu,0x82)==0x34&&direct_get(&cpu,0x83)==0x12&&
                 direct_get(&cpu,0x84)==0x54&&direct_get(&cpu,0x85)==0x76&&
                 direct_get(&cpu,0x86)==dps,"both DPTRs and DPS preserved");
            fprintf(f,"%04X\t%u\t%u\t%u\t%u\t%u\t%04X\t%02X\t%02X\t%02X\t%02X\t%04X\t%04X\t%02X\t",
                    entry,bank,dps,bits,mode,n,(unsigned)cpu.pc,
                    (unsigned)direct_get(&cpu,0xe0),(unsigned)direct_get(&cpu,0xf0),
                    (unsigned)direct_get(&cpu,0xd0),(unsigned)direct_get(&cpu,0x81),
                    (unsigned)(direct_get(&cpu,0x82)|(direct_get(&cpu,0x83)<<8)),
                    (unsigned)(direct_get(&cpu,0x84)|(direct_get(&cpu,0x85)<<8)),dps);
            for(unsigned i=0;i<256;i++)fprintf(f,"%02X",(unsigned)cpu.iram[i]);
            fputc('\n',f);
            cases++;steps+=n;
        }
    }
    must(fclose(f)==0,"trace close");
    printf("CALLBACK_MORE_NATIVE_PASS entries=13 cases=%u steps=%u oracle=byte_exact\n",cases,steps);
    return 0;
}
