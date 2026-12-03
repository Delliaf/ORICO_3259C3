/* Original W2 machine-code callback setter entries, strict offline native
 * architectural replay against an independent byte-level effect oracle.
 * The caller supplies owner-private original CODE; no device interaction.
 * This is not execution of, or equivalence proof for, the Ghidra C output. */
#include "cpu.h"
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>

static const unsigned roots[] = {0xdeec,0xdef3,0xdd7c,0xdda4,0xde40,0xde49,0xd6b9};
static unsigned cases,steps;

static void must(int ok,const char *why){
    if (!ok) { fprintf(stderr,"CALLBACK_SETTER_NATIVE_FAIL %s\n",why); exit(3); }
}
static unsigned bitparity(unsigned a) {
    unsigned v=0;
    for(unsigned i=0;i<8;i++)v^=(a>>i)&1u;
    return v;
}
static unsigned seed_for(unsigned bank,unsigned dps,unsigned bits,unsigned mode) {
    return (bits*41+mode*19+bank*7+dps*3+13)&255u;
}
static unsigned expected_steps(unsigned root,unsigned bits){
    if(root==0xdd7c || root==0xdda4) return (bits&1u)?2u:4u;
    if(root==0xd6b9) return (bits&1u)?2u:7u;
    if(root==0xdeec || root==0xdef3) return 3;
    return 4;
}
static void expected_state(unsigned root,uint8_t *ram){
    unsigned guard=ram[0x22]&1;
    switch(root){
        case 0xdeec: ram[0x68]=0xd8;ram[0x69]=0x63;break;
        case 0xdef3: ram[0x6c]=0xd8;ram[0x6d]=0x83;break;
        case 0xdd7c: if(!guard){ram[0x5c]=0x9c;ram[0x5d]=0x0d;}break;
        case 0xdda4: if(!guard){ram[0x54]=0xdf;ram[0x55]=0x45;}break;
        case 0xde40: ram[0x21]&=(uint8_t)~0x10;ram[0x58]=0xdf;ram[0x59]=0x58;break;
        case 0xde49: ram[0x22]&=(uint8_t)~0x08;ram[0x60]=0xdf;ram[0x61]=0x5b;break;
        case 0xd6b9: if(!guard){ram[0x22]|=0x01;ram[0x6c]=0xbd;ram[0x6d]=0xe2;ram[0x5c]=0xdd;ram[0x5d]=0x7c;}break;
        default:must(0,"unexpected root");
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
            unsigned b=0x53^mode;
            w1_cpu cpu;emu_init(&cpu,code,sizeof code);cpu.pc=(uint16_t)entry;
            for(unsigned i=0;i<256;i++)cpu.iram[i]=(uint8_t)(i*17u+a);
            cpu.iram[0x22]=(uint8_t)((cpu.iram[0x22]&~0x09u)|((bits&1)?1u:0u)|((bits&2)?8u:0u));
            cpu.iram[0x21]=(uint8_t)((cpu.iram[0x21]&~0x10u)|((bits&4)?0x10u:0u));
            cpu.iram[0xa1]=0x65;cpu.iram[0xa2]=0xdf;
            uint8_t expected[256];memcpy(expected,cpu.iram,sizeof expected);
            expected_state(entry,expected);
            if(bad && entry==0xdeec && bank==0 && dps==0 && bits==0 && mode==0)
                expected[0x68]^=1u;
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
            must(cpu.pc==0xdf65&&n==expected_steps(entry,bits),"return/step");
            must(memcmp(cpu.iram,expected,256)==0,"independent IRAM oracle");
            must(direct_get(&cpu,0xe0)==a&&direct_get(&cpu,0xf0)==b,"ACC/B preserved");
            must(direct_get(&cpu,0xd0)==psw&&direct_get(&cpu,0x81)==0xa0,"PSW/bank/SP preserved");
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
    printf("CALLBACK_SETTER_NATIVE_PASS entries=7 cases=%u steps=%u oracle=byte_exact\n",cases,steps);
    return 0;
}
