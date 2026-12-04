/* W08.3: first-nonzero scan and composed scan/status fragment qualification.
 * Explicit synthetic read-only scan addresses; fail closed at denied reads.
 * No inferred physical meaning or timing of these addresses. */
#include "cpu.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#define SIZE 0xdf65u
#define SCAN 0xc685u
#define STATUS 0xa178u
#define STOP 0xe000u
#define CHECK(x) do { if(!(x)) { fprintf(stderr,"failure line %d case %llu\n",__LINE__,cases);return 1; } } while(0)
struct bus { uint8_t input[4]; unsigned count,deny,writes; uint16_t addr[4],waddr; uint8_t value[4],wvalue; };
static int rd(void *ctx,uint16_t addr,uint8_t *v) {
    struct bus *b=ctx;
    if(addr!=0x4b00+b->count || b->count>=4 || b->count==b->deny)return -1;
    b->addr[b->count]=addr;*v=b->input[b->count];b->value[b->count++]=*v;return 0;
}
static int wr(void *ctx,uint16_t addr,uint8_t v) {
    struct bus *b=ctx;
    if(b->writes||addr<0x3488||addr>=0x3497)return -1;
    b->writes++;b->waddr=addr;b->wvalue=v;return 0;
}
static int execute(w1_cpu *s,struct emu_fault *f,unsigned *steps) {
    *steps=0;
    for(unsigned i=0;i<64;i++){
        if(s->pc==STOP)return EMU_OK;
        int r=emu_step_profile(s,f,EMU_DUAL_DPTR_EXPERIMENTAL);
        if(r!=EMU_OK)return r;
        ++*steps;
    }
    return -99;
}
static int same(const w1_cpu *a,const w1_cpu *b,int compare_pc) {
    return (!compare_pc||a->pc==b->pc)&&!memcmp(a->iram,b->iram,256)&&!memcmp(a->sfr,b->sfr,128);
}
static int same_bus(const struct bus *a,const struct bus *b) {
    return a->count==b->count&&!memcmp(a->addr,b->addr,sizeof a->addr)&&
        !memcmp(a->value,b->value,sizeof a->value)&&a->writes==b->writes&&a->waddr==b->waddr&&a->wvalue==b->wvalue;
}
static int read_exact(const char *p,uint8_t *b,size_t n) {
    FILE *f=fopen(p,"rb");if(!f)return 0;
    int ok=fread(b,1,n,f)==n&&fgetc(f)==EOF;fclose(f);return ok;
}
int main(int argc,char **argv) {
    static uint8_t orig[SIZE],mod[SIZE];
    static const uint8_t alphabet[16]={0,1,2,3,4,7,8,15,16,31,32,63,64,127,128,255};
    unsigned long long cases=0,returns=0,traps=0,composed=0,reads=0,oldsteps=0,newsteps=0;
    CHECK(argc==5);
    for(unsigned bank=0;bank<2;bank++) {
        CHECK(read_exact(argv[1+bank],orig,SIZE));CHECK(read_exact(argv[3+bank],mod,SIZE));
        for(unsigned rb=0;rb<4;rb++)for(unsigned selector=0;selector<2;selector++) {
            /* Exhaustive alphabet^4 plus exhaustive nonzero byte at each first-hit
             * position, and all four deliberate read-denial positions. */
            for(unsigned k=0;k<65536+1024+4;k++) {
                struct bus ab={0},bb;ab.deny=4;
                if(k<65536)for(unsigned j=0;j<4;j++)ab.input[j]=alphabet[(k>>(4*j))&15u];
                else if(k<65536+1024) {
                    unsigned n=k-65536;
                    ab.input[n/256]=(uint8_t)n;
                    for(unsigned j=n/256+1;j<4;j++)ab.input[j]=0xa5;
                } else ab.deny=k-65536-1024;
                bb=ab;
                unsigned seed=(k*73+rb*17+selector*31+bank*53)&255u;
                w1_cpu a,b;emu_init(&a,orig,SIZE);
                for(unsigned j=0;j<256;j++)a.iram[j]=(uint8_t)(seed+j*37);
                for(unsigned j=0;j<128;j++)a.sfr[j]=(uint8_t)(seed+j*19);
                direct_put(&a,0xd0,(uint8_t)((seed&0xe6)|(rb<<3)));
                direct_put(&a,0x86,(uint8_t)selector);
                direct_put(&a,0xa8,0);direct_put(&a,0x81,0x6f);
                parity(&a);push_pc(&a,STOP);a.pc=SCAN;b=a;b.code=mod;
                a.ctx=&ab;a.xread=rd;a.xwrite=wr;b.ctx=&bb;b.xread=rd;b.xwrite=wr;
                struct emu_fault af,bf;unsigned n,m;
                int ar=execute(&a,&af,&n),br=execute(&b,&bf,&m);
                CHECK(ar==br&&same(&a,&b,ar==EMU_OK)&&same_bus(&ab,&bb));
                CHECK(!ab.writes);
                if(k>=65536+1024) {
                    CHECK(ar==EMU_XDATA&&af.address==bf.address&&af.address==0x4b00+ab.deny);
                    CHECK(!af.write&&!bf.write&&ab.count==ab.deny);
                    traps++;
                } else {
                    unsigned hit=0;while(hit<4&&!ab.input[hit])hit++;
                    CHECK(ar==EMU_OK&&rn_get(&a,7)==(hit<4?hit:255));
                    CHECK(ab.count==(hit<4?hit+1:4));
                    CHECK(direct_get(&a,0xe0)==(hit<4?ab.input[hit]:0));
                    CHECK(direct_get(&a,0x81)==0x6f);
                    returns++;
                    /* Run the other module immediately afterwards on the same
                     * CPU state, not just independently compiled fixtures. */
                    /* CCAC uses direct DPL/DPH; prior status contract only selector 0. */
                    if(selector==0) {
                    unsigned status=(k>>4)&255u,error=k&255u;
                    rn_put(&a,7,(uint8_t)status);rn_put(&b,7,(uint8_t)status);
                    rn_put(&a,5,(uint8_t)error);rn_put(&b,5,(uint8_t)error);
                    bit_put(&a,2,k&1);bit_put(&b,2,k&1);
                    direct_put(&a,0x40,k&15);direct_put(&b,0x40,k&15);
                    push_pc(&a,STOP);push_pc(&b,STOP);a.pc=b.pc=STATUS;
                    unsigned n2,m2;ar=execute(&a,&af,&n2);br=execute(&b,&bf,&m2);
                    CHECK(ar==EMU_OK&&br==EMU_OK&&same(&a,&b,1)&&same_bus(&ab,&bb));
                    oldsteps+=n2;newsteps+=m2;composed++;
                    }
                }
                reads+=ab.count;oldsteps+=n;newsteps+=m;cases++;
            }
        }
    }
    printf("{\"cases\":%llu,\"returns\":%llu,\"denied_read_traps\":%llu,\"composed_status_calls\":%llu,\"reads\":%llu,\"original_steps\":%llu,\"replacement_steps\":%llu,\"full_state_match\":true,\"ordered_bus_match\":true}\n",
        cases,returns,traps,composed,reads,oldsteps,newsteps);
    return 0;
}
