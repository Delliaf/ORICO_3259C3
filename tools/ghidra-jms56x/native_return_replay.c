/* Original W2 return-mask replay on pinned independent native core.
 * Strict experimental dual-DPTR; no unknown SFR permission or real bus.
 */
#include "cpu.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <assert.h>

static unsigned seed;
static int read_xdata(void *ctx,uint16_t addr,uint8_t *v){
    (void)ctx;*v=(uint8_t)(seed+addr*3u+(addr>>8));return 0;
}
static int deny_write(void *ctx,uint16_t addr,uint8_t v){
    (void)ctx;(void)addr;(void)v;return -1;
}
static unsigned parity8(unsigned a){
    unsigned p=0;for(;a;a>>=1)p^=a&1u;return p;
}
static unsigned hexbyte(const char *s){
    char b[3]={s[0],s[1],0};return (unsigned)strtoul(b,NULL,16);
}
static unsigned word(const w1_cpu *s,unsigned a){
    return direct_get(s,a)|((unsigned)direct_get(s,a+1)<<8);
}
static void putword(w1_cpu *s,unsigned a,unsigned v){
    direct_put(s,a,(uint8_t)v);direct_put(s,a+1,(uint8_t)(v>>8));
}
static int masked(const char *text,unsigned actual,unsigned size){
    char *end;unsigned expect=(unsigned)strtoul(text,&end,16);
    unsigned mask=*end=='/'?(unsigned)strtoul(end+1,&end,16):(size==2?65535u:255u);
    return *end==0&&(actual&mask)==expect;
}
int main(int argc,char **argv){
    if(argc!=3)return 2;
    static uint8_t code[0xdf65];FILE *f=fopen(argv[1],"rb");assert(f);
    assert(fread(code,1,sizeof code,f)==sizeof code&&fgetc(f)==EOF);assert(!fclose(f));
    f=fopen(argv[2],"r");assert(f);
    char line[2048],digest[65];unsigned total_expected;
    assert(fgets(line,sizeof line,f));
    assert(sscanf(line,"H\t%64s\t%u",digest,&total_expected)==2);
    assert(!strcmp(digest,"2efc016a0ee58c921b0f68f3a957df6b2e45bc2607f24a479aac29b30b6b7e54"));
    unsigned total=0,passed=0,trapped=0,steps=0,checks=0,targets=0;
    uint8_t seen[65536]={0};
    unsigned fault_addresses[256]={0};
    while(fgets(line,sizeof line,f)){
        char *fields[13];unsigned nf=0;
        for(char *t=strtok(line,"\t\r\n");t;t=strtok(NULL,"\t\r\n")){
            assert(nf<13);fields[nf++]=t;
        }
        assert(nf==13);
        unsigned target=(unsigned)strtoul(fields[0],NULL,10),bank=(unsigned)strtoul(fields[2],NULL,10),dps=(unsigned)strtoul(fields[3],NULL,10);
        seed=(unsigned)strtoul(fields[1],NULL,10);
        assert(target<sizeof code&&bank<4&&dps<2&&seed<256);
        w1_cpu cpu;emu_init(&cpu,code,sizeof code);cpu.pc=(uint16_t)target;
        for(unsigned i=0;i<256;i++)cpu.iram[i]=(uint8_t)(seed*29+i*17+(i>>2));
        for(unsigned i=128;i<256;i++)direct_put(&cpu,i,(uint8_t)(seed^i^0x5a));
        cpu.iram[0xa1]=0x65;cpu.iram[0xa2]=0xdf;
        direct_put(&cpu,0xe0,(uint8_t)seed);direct_put(&cpu,0xf0,(uint8_t)(seed*3+0x73));
        direct_put(&cpu,0xd0,(uint8_t)((0xe6&~24)|(bank*8)|parity8(seed)));
        direct_put(&cpu,0x81,0xa2);putword(&cpu,0x82,0x1234+seed*257);putword(&cpu,0x84,0x7654-seed*129);
        direct_put(&cpu,0x86,(uint8_t)dps);cpu.xread=read_xdata;cpu.xwrite=deny_write;
        struct emu_fault fault;enum emu_reason reason=EMU_OK;unsigned n=0;
        while(cpu.pc!=0xdf65&&n<256){
            reason=emu_step_profile(&cpu,&fault,EMU_DUAL_DPTR_EXPERIMENTAL);
            if(reason!=EMU_OK)break;
            n++;
        }
        total++;
        if(reason!=EMU_OK){
            if(reason!=EMU_SFR||fault.space!=EMU_SFR_SPACE||fault.address>255){
                fprintf(stderr,"unexpected native trap target=%04X pc=%04X reason=%d address=%04X\n",target,cpu.pc,reason,fault.address);return 1;
            }
            fault_addresses[fault.address]++;trapped++;continue;
        }
        if(cpu.pc!=0xdf65){fprintf(stderr,"return mismatch target=%04X pc=%04X\n",target,cpu.pc);return 1;}
        unsigned actual[]={direct_get(&cpu,0xe0),direct_get(&cpu,0xf0),direct_get(&cpu,0xd0),direct_get(&cpu,0x81),word(&cpu,0x82),word(&cpu,0x84),direct_get(&cpu,0x86)};
        for(unsigned i=0;i<7;i++){
            if(!masked(fields[4+i],actual[i],i==4||i==5?2:1)){
                fprintf(stderr,"native mask mismatch target=%04X seed=%02X bank=%u dps=%u reg=%u got=%04X expected=%s\n",target,seed,bank,dps,i,actual[i],fields[4+i]);return 1;
            }
            checks++;
        }
        assert(strlen(fields[11])==512&&strlen(fields[12])==512);
        for(unsigned i=0;i<256;i++){
            unsigned v=hexbyte(fields[11]+2*i),m=hexbyte(fields[12]+2*i);
            if((cpu.iram[i]&m)!=v){fprintf(stderr,"native IRAM mask mismatch target=%04X addr=%02X\n",target,i);return 1;}
            checks++;
        }
        passed++;steps+=n;if(!seen[target]){seen[target]=1;targets++;}
    }
    assert(!ferror(f));assert(!fclose(f));assert(total==total_expected&&total==passed+trapped&&passed>0);
    printf("NATIVE_RETURN_MASK_PASS cases=%u targets=%u checks=%u steps=%u strict_sfr_traps=%u total=%u\n",passed,targets,checks,steps,trapped,total);
    for(unsigned i=0;i<256;i++)if(fault_addresses[i])printf("STRICT_SFR_TRAP %02X count=%u\n",i,fault_addresses[i]);
    return 0;
}
