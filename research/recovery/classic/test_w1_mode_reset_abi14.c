/* W1 host/device mode transitions and reset escalation.
 * Actual decoded W1b0, native ABI14, explicit register observations.
 * No assumed port identity, electrical semantics or successful reset. */
#include "cpu.h"
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
typedef struct {uint8_t x[65536];unsigned n,logs;uint16_t log[8];unsigned writes_f1f4,writes_f3f4;} fixture;
static int ok(unsigned a){return a==0xf69d||a==0xf2fc||a==0xf3fc||a==0xf211||a==0xf311||
 a==0xf100||a==0xf300||a==0xf1f4||a==0xf3f4||a==0xf111||a==0xf1dc||a==0xf3dc||
 a==0xf19f||a==0xfa0d||a==0xec8b||a==0xfcda;}
static int rd(void *ctx,uint16_t a,uint8_t *v){fixture *f=ctx;if(!ok(a))return -1;*v=f->x[a];f->n++;return 0;}
static int wr(void *ctx,uint16_t a,uint8_t v){fixture *f=ctx;if(!ok(a))return -1;f->x[a]=v;f->n++;f->writes_f1f4+=a==0xf1f4;f->writes_f3f4+=a==0xf3f4;return 0;}
static unsigned run(w1_cpu *c,fixture *f,unsigned pc,unsigned stop){
    struct emu_fault fault;unsigned n=0;c->pc=(uint16_t)pc;push_pc(c,0xeff0);
    while(c->pc!=0xeff0&&c->pc!=stop&&n<500){
        if(c->pc==0x9cea){assert(f->logs<8);f->log[f->logs++]=(uint16_t)((rn_get(c,6)<<8)|rn_get(c,7));c->pc=pop_pc(c);continue;}
        enum emu_reason rc=emu_step_mapped_ie(c,&fault,EMU_FLAT,0,NULL,1);
        if(rc!=EMU_OK){fprintf(stderr,"trap %04x/%04x/%d\n",fault.pc,fault.address,rc);exit(2);}n++;
    }
    assert(n<500);if(c->pc==0xeff0)assert(direct_get(c,0x81)==0x6f);
    return n;
}
static unsigned cb(w1_cpu *c){return ((unsigned)c->iram[0x3f]<<8)|c->iram[0x40];}
static void init(w1_cpu *c,fixture *f,const uint8_t *code,unsigned rb){
    emu_init(c,code,0xae00);c->ctx=f;c->xread=rd;c->xwrite=wr;
    direct_put(c,0x81,0x6f);direct_put(c,0xd0,(uint8_t)(rb<<3));direct_put(c,0xa8,0x80);
    c->iram[0x3f]=0x12;c->iram[0x40]=0x34;f->x[0xf1f4]=0xa5;f->x[0xf3f4]=0xa5;
}
int main(int argc,char **argv){
    assert(argc==2);static uint8_t code[0xae00];FILE *in=fopen(argv[1],"rb");assert(in);
    assert(fread(code,1,sizeof code,in)==sizeof code&&fgetc(in)==EOF);assert(!fclose(in));
    unsigned long long cases=0,mode1=0,mode3=0,esc=0,notesc=0,disabled=0,steps=0;
    for(unsigned rb=0;rb<4;rb++)for(unsigned route=0;route<2;route++)
    for(unsigned armed=0;armed<2;armed++)for(unsigned flags=0;flags<16;flags++)
    for(unsigned pending=0;pending<2;pending++){
        fixture f={0};w1_cpu c;init(&c,&f,code,rb);
        f.x[0xf69d]=(uint8_t)armed;f.x[0xf2fc]=(uint8_t)(flags&1);f.x[0xf211]=(uint8_t)(flags&2);
        f.x[0xf3fc]=(uint8_t)(flags&4);f.x[0xf311]=(uint8_t)(flags&8);
        f.x[0xf111]=1;f.x[0xf19f]=(uint8_t)pending;f.x[0xec8b]=1;f.x[0xfcda]=0xff;
        unsigned fail=((flags&3)==3)||((flags&12)==12);
        if(route){
            /* Actual AC0F schedules A0FB and clears F69D. It cannot
               execute the mode body until a new explicit nonzero observation. */
            steps+=run(&c,&f,0xac0f,0);
            assert(c.pc==0xeff0&&f.x[0xf69d]==0);
            if(armed){assert(cb(&c)==0xa0fb);steps+=run(&c,&f,0xad44,0);
                assert(c.pc==0xeff0&&cb(&c)==0xa0fb&&f.writes_f3f4==0);
                f.x[0xf69d]=1;steps+=run(&c,&f,0xad44,0);}
        }else steps+=run(&c,&f,0x95a5,0);
        assert(c.pc==0xeff0);
        if(!armed){assert(cb(&c)==0x1234&&f.writes_f1f4==0&&f.writes_f3f4==0);disabled++;cases++;continue;}
        assert(cb(&c)==0x7dc5&&f.x[0xf69d]==0x19&&bit_get(&c,0xaf));
        if(route){assert(f.writes_f3f4==1&&f.x[0xf3f4]==0&&f.x[0xf300]==0x93);
            assert(f.x[0xf3dc]==((flags&8)?0x81:0));mode3++;}
        else{assert(f.writes_f1f4==!fail);if(!fail){assert(f.x[0xf1f4]==0&&f.x[0xf100]==0x93&&f.x[0xf1dc]==0x81);mode1++;}}
        /* Original AD44 dispatch into 7DC5 (not direct entry).
           Stop at first reset instruction or the non-fault continuation. */
        steps+=run(&c,&f,0xad44,fail?0x9a62:0x7df6);
        assert(c.pc==(fail?0x9a62:0x7df6));
        assert(f.x[0xfcda]==(fail?0x7f:0xff));
        if(pending)assert(f.x[0xf19f]==0x0a&&f.x[0xfa0d]==((flags&10)?0x18:8));
        if(fail){assert(f.logs&&f.log[f.logs-1]==0x3d8f);esc++;}else notesc++;
        cases++;
    }
    printf("{\"cases\":%llu,\"s1_register_transition\":%llu,\"s3_register_transition\":%llu,\"reset_entries\":%llu,\"nonfault_boundaries\":%llu,\"disabled_entries\":%llu,\"instructions\":%llu}\n",cases,mode1,mode3,esc,notesc,disabled,steps);return 0;
}
