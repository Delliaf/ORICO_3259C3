/* Minimal W1 recovery eligibility test. No SFR A6 model or hardware assumption. */
#include "cpu.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>
typedef struct {uint8_t x[65536]; uint16_t node; unsigned reads,writes;} fixture;
static int ok(fixture *f,uint16_t a){
    return a==0xe7c9||a==0xfcd8||a==(uint16_t)(0xecab+(f->node-0xec8c)/6)||
           (a>=f->node&&a<f->node+6)||(a>=0xea91&&a<0xea97)||(a>=0xec20&&a<0xec26);
}
static int rd(void *ctx,uint16_t a,uint8_t *v){fixture *f=ctx;if(!ok(f,a))return -1;*v=f->x[a];f->reads++;return 0;}
static int wr(void *ctx,uint16_t a,uint8_t v){fixture *f=ctx;if(!ok(f,a)||a==0xe7c9||a==0xfcd8)return -1;f->x[a]=v;f->writes++;return 0;}
static void ptr(fixture *f,unsigned a,unsigned p){f->x[a]=(uint8_t)(p>>8);f->x[a+1]=(uint8_t)p;}
static unsigned get(fixture *f,unsigned a){return ((unsigned)f->x[a]<<8)|f->x[a+1];}
static void init(w1_cpu *c,fixture *f,const uint8_t *code,size_t n,unsigned rb){
    emu_init(c,code,n);c->ctx=f;c->xread=rd;c->xwrite=wr;
    direct_put(c,0x81,0x6f);direct_put(c,0xd0,(uint8_t)(rb<<3));
}
static enum emu_reason step(w1_cpu *c,struct emu_fault *fault){
    return emu_step_mapped_integrity(c,fault,EMU_FLAT,0,NULL,1,0,0xab,1,1,0);
}
static void load(const char *p,uint8_t *b,size_t n){FILE *f=fopen(p,"rb");assert(f);assert(fread(b,1,n,f)==n&&fgetc(f)==EOF);assert(fclose(f)==0);}
int main(int argc,char **argv){
    assert(argc==3);static uint8_t w0[0xae00],w1[0x2800];load(argv[1],w0,sizeof w0);load(argv[2],w1,sizeof w1);
    unsigned long long cases=0,skip=0,unlink=0,inittrap=0,steps=0;
    for(unsigned rb=0;rb<4;rb++)for(unsigned sel=0;sel<4;sel++)for(unsigned head=0;head<2;head++)
    for(unsigned ie=0;ie<2;ie++)for(unsigned busy=0;busy<2;busy++)for(unsigned seed=0;seed<2;seed++){
        fixture f={0};w1_cpu c;struct emu_fault fault;init(&c,&f,w0,sizeof w0,rb);
        f.node=(uint16_t)(0xec8c+sel*6);f.x[0xe7c9]=busy?255:0;f.x[0xfcd8]=seed?255:0;
        f.x[0xecab+sel]=0x5a;
        ptr(&f,f.node+2,0xea91);ptr(&f,f.node+4,0xec20);
        ptr(&f,0xea91+4,f.node);ptr(&f,0xec20+2,f.node);
        unsigned h=head?f.node:0xea91;
        c.iram[0x2c]=(uint8_t)(h>>8);c.iram[0x2d]=(uint8_t)h;
        direct_put(&c,0x96,(uint8_t)sel);bit_put(&c,0xaf,ie);
        push_pc(&c,0xeff0);c.pc=0xad3a;
        unsigned n=0;
        while(c.pc!=(busy?0xeff0:0x9cc4)&&n<150){
            enum emu_reason e=step(&c,&fault);
            if(e!=EMU_OK){fprintf(stderr,"trap %04x/%04x/%d\n",fault.pc,fault.address,e);return 2;}n++;
        }
        assert(c.pc==(busy?0xeff0:0x9cc4));steps+=n;cases++;
        if(busy){
            assert(f.reads==1&&f.writes==0&&f.x[0xecab+sel]==0x5a&&bit_get(&c,0xaf)==ie);skip++;
        }else{
            assert(f.writes==5&&f.x[0xecab+sel]==0&&get(&f,0xec20+2)==0xea91&&get(&f,0xea91+4)==0xec20);
            assert(get(&f,f.node+2)==0xea91&&get(&f,f.node+4)==0xec20);
            assert(((unsigned)c.iram[0x2c]<<8|c.iram[0x2d])==(head?0xec20:0xea91));
            assert(bit_get(&c,0xaf)==1&&f.x[0xfcd8]==(seed?255:0));
            w1_cpu before=c;unsigned rd0=f.reads,wr0=f.writes;
            assert(step(&c,&fault)==EMU_SFR&&fault.address==0xa6&&fault.pc==0x9cc4&&!fault.write);
            assert(c.pc==before.pc&&memcmp(c.iram,before.iram,256)==0&&memcmp(c.sfr,before.sfr,128)==0&&f.reads==rd0&&f.writes==wr0);
            unlink++;
        }
    }
    for(unsigned b=0;b<2;b++)for(unsigned rb=0;rb<4;rb++){
        fixture f={0};w1_cpu c;struct emu_fault fault;
        const uint8_t *code=b?w1:w0;unsigned pc=b?0x147d:0x6c74;
        assert(code[pc]==0x75&&code[pc+1]==0xa6&&code[pc+2]==0xb4);
        init(&c,&f,code,b?sizeof w1:sizeof w0,rb);c.pc=(uint16_t)pc;
        w1_cpu before=c;
        assert(step(&c,&fault)==EMU_SFR&&fault.pc==pc&&fault.address==0xa6&&fault.write);
        assert(c.pc==before.pc&&memcmp(c.iram,before.iram,256)==0&&memcmp(c.sfr,before.sfr,128)==0);
        inittrap++;
    }
    printf("{\"gate_cases\":%llu,\"skipped\":%llu,\"unlink_to_a6_trap\":%llu,\"a6_init_write_traps\":%llu,\"instructions\":%llu}\n",cases,skip,unlink,inittrap,steps);
    return 0;
}
