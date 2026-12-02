/* Original vs SDCC-generated W2 status dispatcher, both banks.
 * No hardware. Actual unchanged CCAC executed on a bounded synthetic bus.
 */
#include "cpu.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#define START 0xa178u
#define JOIN 0xa1cdu
#define RET 0xa1d0u
#define STOP 0xe000u
#define SIZE 0xdf65u
#define CHECK(x) do { if (!(x)) { fprintf(stderr,"FAIL line %d bank=%u regbank=%u st=%u err=%u bit=%u index=%u\n",__LINE__,bank,rb,st,err,bit,idx); return 1; } } while (0)
struct bus { unsigned reads,writes; uint16_t addr; uint8_t value; };
static int read_bus(void *p,uint16_t a,uint8_t *v) {
    (void)a;(void)v;((struct bus *)p)->reads++;return -1;
}
static int write_bus(void *p,uint16_t a,uint8_t v) {
    struct bus *b=p;
    if (b->writes || a<0x3488 || a>=0x3497) return -1;
    b->writes++;b->addr=a;b->value=v;return 0;
}
static unsigned run(w1_cpu *s,unsigned stop1,unsigned stop2) {
    for(unsigned n=0;n<64;n++) {
        struct emu_fault f;
        if(s->pc==stop1||s->pc==stop2)return n;
        if(emu_step_profile(s,&f,EMU_DUAL_DPTR_EXPERIMENTAL)!=EMU_OK)return 0;
    }
    return 0;
}
static int same(const w1_cpu *a,const w1_cpu *b) {
    return a->pc==b->pc&&!memcmp(a->iram,b->iram,256)&&!memcmp(a->sfr,b->sfr,128);
}
/* Independent high-priority-bit oracle, separate from C/ASM implementation. */
static unsigned expected(unsigned status,unsigned error,unsigned bit) {
    static const unsigned codes[8]={0x2e,1,0x28,0x27,3,0x20,0x23,0x2b};
    if(status&128)return 0x2c;
    if(status&32)return 0x26;
    if(!(status&1))return 0;
    for(int i=7;i>=1;i--)if(error&(1u<<i))return i==6&&bit?0x15:codes[i];
    return 0x2e;
}
static int read_exact(const char *p,uint8_t *b,size_t n) {
    FILE *f=fopen(p,"rb");
    if(!f)return 0;
    int ok=fread(b,1,n,f)==n&&fgetc(f)==EOF;
    fclose(f);return ok;
}
int main(int argc,char **argv) {
    static uint8_t orig[SIZE],mod[SIZE],patch[JOIN-START];
    unsigned bank=0,rb=0,st=0,err=0,bit=0,idx=0;
    unsigned long long cases=0,oldsteps=0,newsteps=0,writes=0,skips=0,invalid=0;
    CHECK(argc==4);
    CHECK(read_exact(argv[3],patch,sizeof patch));
    for(bank=0;bank<2;bank++) {
        CHECK(read_exact(argv[bank+1],orig,SIZE));
        memcpy(mod,orig,SIZE);memcpy(mod+START,patch,sizeof patch);
        for(rb=0;rb<4;rb++)for(st=0;st<256;st++)for(err=0;err<256;err++)for(bit=0;bit<2;bit++) {
            w1_cpu a,b;struct bus ab={0},bb={0};
            unsigned seed=(st*73u+err*151u+rb*17u+bit*31u+bank*53u)&255u;
            idx=(st*3u+err*5u+rb*7u+bit+bank)&255u;
            emu_init(&a,orig,SIZE);
            for(unsigned i=0;i<256;i++)a.iram[i]=(uint8_t)(seed+i*37u);
            for(unsigned i=0;i<128;i++)a.sfr[i]=(uint8_t)(seed+i*19u);
            direct_put(&a,0xd0,(uint8_t)((seed&0xe6)|(rb<<3)));
            direct_put(&a,0x86,0); /* selector 0, not physical map proof */
            direct_put(&a,0xa8,0); /* interrupts disabled in fixture */
            direct_put(&a,0x81,(uint8_t)(0x70+seed%0x80));
            direct_put(&a,0x40,(uint8_t)idx);
            bit_put(&a,0x02,bit);rn_put(&a,7,(uint8_t)st);rn_put(&a,5,(uint8_t)err);
            parity(&a);push_pc(&a,STOP);a.pc=START;
            b=a;b.code=mod;
            a.ctx=&ab;a.xread=read_bus;a.xwrite=write_bus;
            b.ctx=&bb;b.xread=read_bus;b.xwrite=write_bus;
            unsigned n=run(&a,JOIN,RET),m=run(&b,JOIN,RET);
            CHECK(n&&m&&same(&a,&b));
            CHECK(!ab.reads&&!ab.writes&&!bb.reads&&!bb.writes);
            unsigned e=expected(st,err,bit);
            CHECK(a.pc==(e?JOIN:RET));
            CHECK(rn_get(&a,7)==(e?e:st));
            unsigned n2=run(&a,STOP,STOP),m2=run(&b,STOP,STOP);
            CHECK(n2&&m2&&same(&a,&b));
            CHECK(!ab.reads&&!bb.reads&&ab.writes==bb.writes&&ab.addr==bb.addr&&ab.value==bb.value);
            CHECK(ab.writes==(e&&idx<15?1u:0u));
            if(ab.writes)CHECK(ab.addr==0x3488+idx&&ab.value==e);
            if(e)CHECK(a.iram[0x41]==3&&a.iram[0x42]==1);
            if(!e)skips++;else if(idx>=15)invalid++;
            CHECK(direct_get(&a,0x81)==0x70+seed%0x80);
            oldsteps+=n+n2;newsteps+=m+m2;writes+=ab.writes;cases++;
        }
    }
    printf("{\"cases\":%llu,\"original_steps\":%llu,\"replacement_steps\":%llu,\"xdata_writes\":%llu,\"no_error_paths\":%llu,\"invalid_index_paths\":%llu,\"bank_count\":2,\"register_banks\":4,\"full_iram_sfr_match\":true,\"original_ccac_executed\":true}\n",cases,oldsteps,newsteps,writes,skips,invalid);
    return 0;
}
