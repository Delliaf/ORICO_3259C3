/* Fixed standby policy: real MODE SELECT page parser and MODE SENSE report.
 * ATA execution and physical USB/status delivery are not modeled. */
#include "cpu.h"
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
typedef struct { uint8_t x[65536]; uint16_t p; unsigned n; } fixture;
static int ok(fixture *f,uint16_t a,int w){
    if(a>=f->p&&a<f->p+40)return !w;
    return a==0x3457||(a>=0x351e&&a<=0x3521)||(a>=0x4c53&&a<=0x4c57)||
        a==0x4e0e||(a>=0x3488&&a<=0x3496)||(a>=0x70b0&&a<=0x70ba)||a==0x70c0;
}
static int rd(void *ctx,uint16_t a,uint8_t *v){fixture *f=ctx;if(!ok(f,a,0))return -1;*v=f->x[a];f->n++;return 0;}
static int wr(void *ctx,uint16_t a,uint8_t v){fixture *f=ctx;if(!ok(f,a,1))return -1;f->x[a]=v;f->n++;return 0;}
static unsigned run(w1_cpu *c,unsigned pc){
    struct emu_fault f;unsigned n=0;c->pc=(uint16_t)pc;push_pc(c,0xeff0);
    while(c->pc!=0xeff0&&n<1000){
        if(emu_step_mapped_ie(c,&f,EMU_DUAL_DPTR_EXPERIMENTAL,0,NULL,1)!=EMU_OK){
            fprintf(stderr,"trap pc=%04x addr=%04x reason=%d\n",f.pc,f.address,f.reason);exit(2);
        }n++;
    }
    assert(c->pc==0xeff0&&direct_get(c,0x81)==0x6f);return n;
}
static void load(const char *p,uint8_t *b){FILE *f=fopen(p,"rb");assert(f);assert(fread(b,1,524288,f)==524288&&fgetc(f)==EOF);assert(!fclose(f));}
int main(int argc,char **argv){
    assert(argc==3);static uint8_t image[2][524288];load(argv[1],image[0]);load(argv[2],image[1]);
    const unsigned timer[]={0,599,600,18000,0xffffffffu};
    unsigned long long cases=0,newrej=0,accepted=0,invalid=0,steps=0;
    for(unsigned b=0;b<2;b++)for(unsigned rb=0;rb<4;rb++)for(unsigned lun=0;lun<2;lun++)
    for(unsigned fl=0;fl<256;fl++)for(unsigned t=0;t<5;t++)for(unsigned r=0;r<3;r++)for(unsigned bad=0;bad<4;bad++){
        fixture f[2]={0};w1_cpu c[2];unsigned p=0x3af7;
        unsigned origbad=(fl&14)||bad,newbad=origbad||(fl&1);
        for(unsigned v=0;v<2;v++){
            f[v].p=(uint16_t)p;f[v].x[p]=0x1a;f[v].x[p+1]=(uint8_t)(bad==1?0x25:0x26);
            f[v].x[p+2]=(uint8_t)(bad==2);f[v].x[p+3]=(uint8_t)fl;
            for(unsigned k=0;k<4;k++)f[v].x[p+8+k]=(uint8_t)(timer[t]>>(24-8*k));
            f[v].x[0x3457]=2;f[v].x[0x351e]=(uint8_t)(p>>8);f[v].x[0x351f]=(uint8_t)p;
            f[v].x[0x3521]=(uint8_t)(bad==3?39:40);
            memset(f[v].x+0x4c53,0xa5,5);f[v].x[0x4e0e]=0x40;f[v].x[0x70c0]=(uint8_t)r;
            f[v].x[0x3488+lun]=0x99;
            emu_init(&c[v],image[v]+0x10000+0x20000*b,0xfff0);c[v].ctx=&f[v];c[v].xread=rd;c[v].xwrite=wr;
            direct_put(&c[v],0x81,0x6f);direct_put(&c[v],0xd0,(uint8_t)(rb<<3));c[v].iram[0x40]=(uint8_t)lun;
            steps+=run(&c[v],0x995);
            if(v?newbad:origbad){
                assert(bit_get(&c[v],0xd7));assert(f[v].x[0x3488+lun]==(bad==3?0x1c:6));
                assert(c[v].iram[0x41]==3&&c[v].iram[0x42]==1);
                for(unsigned k=0;k<5;k++)assert(f[v].x[0x4c53+k]==0xa5);
                assert(f[v].x[0x70b6]==0&&f[v].x[0x4e0e]==0x40);
            }else{
                assert(!bit_get(&c[v],0xd7));assert(f[v].x[0x3488+lun]==0x99);
                assert(f[v].x[0x4c53]==(fl&1));assert(f[v].x[0x3520]==0&&f[v].x[0x3521]==0);
                assert(f[v].x[0x351e]==(uint8_t)((p+40)>>8)&&f[v].x[0x351f]==(uint8_t)(p+40));
            }
        }
        if(origbad||!(fl&1)){
            assert(!memcmp(f[0].x,f[1].x,65536)&&f[0].n==f[1].n);
            assert(!memcmp(c[0].iram,c[1].iram,256)&&!memcmp(c[0].sfr,c[1].sfr,128));
        }
        cases++;if(origbad)invalid++;else if(fl&1)newrej++;else accepted++;
    }
    printf("{\"pairs\":%llu,\"unchanged_invalid\":%llu,\"unchanged_accepted\":%llu,\"new_enable_rejections\":%llu,\"instructions\":%llu}\n",cases,invalid,accepted,newrej,steps);
    return 0;
}
