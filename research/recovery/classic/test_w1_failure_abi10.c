/* W1 FD failure markers: actual producers, consumers and reset-entry boundary.
 * No assumed scheduler routing, no execution beyond common reset entry. */
#include "cpu.h"
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
typedef struct {uint16_t a;uint8_t v;} event;
typedef struct {uint8_t x[65536];event reads[32];unsigned n,logs;uint16_t logptr;} fixture;
static int rd(void *ctx,uint16_t a,uint8_t *v){
    fixture *f=ctx;
    if(a!=0xfd38&&a!=0xfdcb&&a!=0xfdc3&&a!=0xfdca&&a!=0xd20c&&a!=0xd40c)return -1;
    assert(f->n<32);*v=f->x[a];f->reads[f->n++]=(event){a,*v};return 0;
}
static int wr(void *ctx,uint16_t a,uint8_t v){(void)ctx;(void)a;(void)v;return -1;}
static unsigned pair(w1_cpu *c,unsigned p){return ((unsigned)c->iram[p]<<8)|c->iram[p+1];}
static void setpair(w1_cpu *c,unsigned p,unsigned x){c->iram[p]=(uint8_t)(x>>8);c->iram[p+1]=(uint8_t)x;}
static unsigned run(w1_cpu *c,fixture *f,unsigned start,unsigned stop){
    c->pc=(uint16_t)start;unsigned n=0;struct emu_fault fault;
    while(c->pc!=stop&&n<200){
        if(c->pc==0x9cea){f->logs++;f->logptr=(uint16_t)((rn_get(c,6)<<8)|rn_get(c,7));c->pc=pop_pc(c);continue;}
        if(emu_step_mapped_dispatch(c,&fault,EMU_FLAT,0,NULL,1,0,1,1,1)!=EMU_OK){
            fprintf(stderr,"trap %04x/%04x/%d\n",fault.pc,fault.address,fault.reason);exit(2);}n++;
    }
    assert(c->pc==stop);return n;
}
static unsigned call(w1_cpu *c,fixture *f,unsigned start,unsigned stop){
    uint8_t sp=direct_get(c,0x81);push_pc(c,0xeff0);
    unsigned n=run(c,f,start,stop);
    if(stop==0xeff0)assert(direct_get(c,0x81)==sp);
    return n;
}
static void init(w1_cpu *c,fixture *f,const uint8_t *code,unsigned rb){
    emu_init(c,code,0xae00);c->ctx=f;c->xread=rd;c->xwrite=wr;
    direct_put(c,0x81,0x6f);direct_put(c,0xd0,(uint8_t)(rb<<3));
}
static void load(const char *p,uint8_t *b){FILE *f=fopen(p,"rb");assert(f);assert(fread(b,1,0xae00,f)==0xae00&&fgetc(f)==EOF);assert(fclose(f)==0);}
int main(int argc,char **argv){
    assert(argc==3);static uint8_t code[2][0xae00];load(argv[1],code[0]);load(argv[2],code[1]);
    const unsigned entries[]={0x75c1,0x7782,0x9819,0x9b57};
    const unsigned success[]={0x75e3,0x77a4,0x9838,0x9b76};
    const unsigned pending[]={0x76a5,0x7856,0xeff0,0x9b90};
    const unsigned gate[]={0xa9b0,0x9dc7,0x9e9f,0xa26c};
    const unsigned nongate[]={0xeff0,0x9de7,0x9eb8,0xa285};
    const unsigned logptr[]={0x9593,0xa982,0x6020,0x6004};
    const unsigned val[]={0,1,255};
    unsigned long long cases=0,failed=0,accepted=0,waiting=0,local=0,escalated=0,steps=0;
    for(unsigned rb=0;rb<4;rb++)for(unsigned ctx=0;ctx<2;ctx++)
    for(unsigned a=0;a<3;a++)for(unsigned b=0;b<3;b++)for(unsigned d=0;d<3;d++)for(unsigned e=0;e<3;e++)
    for(unsigned route=0;route<4;route++)for(unsigned g=0;g<4;g++){
        const unsigned mark=val[a]?0xad99:val[b]?0xabe1:val[d]&&!val[e]?0xadab:0xad99;
        fixture f[2]={0};w1_cpu c[2];
        for(unsigned v=0;v<2;v++){
            init(&c[v],&f[v],code[v],rb);setpair(&c[v],0x41,0xabe1);setpair(&c[v],0x56,0x1234);
            c[v].iram[0x1a]=(uint8_t)(ctx?0xd4:0xd2);c[v].iram[0x1b]=0;
            f[v].x[0xd20c]=0;f[v].x[0xd40c]=1;
            f[v].x[0xfd38]=(uint8_t)val[a];f[v].x[0xfdcb]=(uint8_t)val[b];
            f[v].x[0xfdc3]=(uint8_t)val[d];f[v].x[0xfdca]=(uint8_t)val[e];
            steps+=call(&c[v],&f[v],0xa430,0xeff0);assert(pair(&c[v],0x41)==mark);
            unsigned n=val[a]?1:val[b]?2:val[d]?4:3;assert(f[v].n==n);
            /* Explicit scheduler choice among four actual consumers. */
            steps+=call(&c[v],&f[v],entries[route],mark==0xad99?0xeff0:mark==0xadab?success[route]:pending[route]);
            assert(pair(&c[v],0x56)==(mark==0xad99?0xada7:0x1234));
            /* Independent gate fixture: no assumption that the scheduler connects
               every consumer to every gate. Stop before error escalation body. */
            direct_put(&c[v],0x81,0x6f);
            steps+=call(&c[v],&f[v],gate[g],mark==0xad99?0x9a62:nongate[g]);
            assert(f[v].logs==(mark==0xad99));
            if(mark==0xad99)assert(f[v].logptr==logptr[g]);
            assert(pair(&c[v],0x41)==mark);
        }
        assert(c[0].pc==c[1].pc&&memcmp(c[0].iram,c[1].iram,256)==0&&memcmp(c[0].sfr,c[1].sfr,128)==0);
        assert(f[0].n==f[1].n&&f[0].logs==f[1].logs&&f[0].logptr==f[1].logptr);
        for(unsigned i=0;i<f[0].n;i++)assert(f[0].reads[i].a==f[1].reads[i].a&&f[0].reads[i].v==f[1].reads[i].v);
        cases++;if(mark==0xad99){failed++;escalated++;}else if(mark==0xadab)accepted++;else waiting++;
        /* Same original FD marker selects local failure entry in 76A6. */
        for(unsigned v=0;v<2;v++){
            fixture q={0};w1_cpu x;init(&x,&q,code[v],rb);
            setpair(&x,0x41,mark);x.iram[0x1a]=(uint8_t)(ctx?0xd4:0xd2);q.x[0xd40c]=1;
            steps+=call(&x,&q,0x76a6,mark==0xad99?0x76bc:mark==0xadab?0x76d4:0x7781);
            assert(q.n==1&&direct_get(&x,0x96)==ctx&&q.logs==0);
        }
        local+=mark==0xad99;
    }
    printf("{\"pairs\":%llu,\"fd_failure_pairs\":%llu,\"fd_success_pairs\":%llu,\"fd_pending_pairs\":%llu,\"shared_reset_entry_pairs\":%llu,\"local_failure_entry_pairs\":%llu,\"instructions_both\":%llu}\n",cases,failed,accepted,waiting,escalated,local,steps);
    return 0;
}
