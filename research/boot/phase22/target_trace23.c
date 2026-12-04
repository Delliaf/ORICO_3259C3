/* Synthetic target-only executable, never deploy to hardware. */
#include <stdint.h>
#include <string.h>
#ifndef __SDCC
#include <stdio.h>
static uint8_t mem[65536];
#define XDATA
#else
#define XDATA __xdata
#endif
typedef struct {uint16_t next;uint8_t state,mode,owner,flag22,flag20,flag21,flag2e,status;} jm_response;
typedef struct {jm_response response;uint8_t ie,e8,s6e,s6f;} jm_pipeline;
typedef struct {jm_pipeline p;uint16_t sata;uint8_t route_owner;} jm_extended;
typedef struct {uint16_t next;uint8_t depth;} jm_query;
typedef struct {uint16_t next;uint8_t mode,index,state,flags,count,contexts[3];} jm_context_publish;
extern uint8_t jm_extended_step(jm_extended*);
extern void jm_discovery_query(jm_query*);
extern void jm_context_finalize(jm_context_publish*);
static XDATA jm_extended x;
static XDATA jm_query q;
static XDATA jm_context_publish c;
static XDATA uint32_t hash;
static XDATA uint16_t checks;
static XDATA uint8_t error;
static XDATA uint16_t trace_n;
static XDATA uint8_t trace_overflow;
static uint8_t peek(uint16_t a){
#ifdef __SDCC
return *((volatile __xdata uint8_t*)a);
#else
return mem[a];
#endif
}
static void poke(uint16_t a,uint8_t v){
#ifdef __SDCC
*((volatile __xdata uint8_t*)a)=v;
#else
mem[a]=v;
#endif
}
static void mix(uint8_t v){
    hash=(hash^v)*UINT32_C(16777619);
    if(trace_n<0x5000u){poke(0x9000u+trace_n,v);++trace_n;}
    else trace_overflow=1;
}
uint8_t jm_xread(uint16_t a){uint8_t v=peek(a);mix(0x52);mix((uint8_t)(a>>8));mix((uint8_t)a);mix(v);return v;}
void jm_xwrite(uint16_t a,uint8_t v){mix(0x57);mix((uint8_t)(a>>8));mix((uint8_t)a);mix(v);poke(a,v);}
static void check(uint8_t valid,uint8_t id){++checks;if(!valid&&!error)error=id;}
static void step(uint16_t n,uint8_t id){check(jm_extended_step(&x)==0,id);check(x.p.response.next==n,id);}
static void setup(uint8_t state,uint8_t flags,uint8_t dir){
    memset(&x,0,sizeof x);x.p.response.next=0x5db6;x.p.response.state=state;x.p.response.flag22=flags;x.p.response.flag20=dir;x.p.response.owner=1;x.p.ie=0x81;x.p.e8=0x12;x.route_owner=1;
    poke(2,0x10);poke(0x341c,0);poke(0x341d,64);poke(0x350b,0);poke(0x350c,0);poke(0x3456,0xa5);poke(0x3508,0xa5);poke(0x3489,0xa5);poke(0x342a,0xdf);poke(0x342b,0x5e);
}
void done(void){
#ifdef __SDCC
for(;;){}
#else
printf("checks=%u error=%u trace=%08lx\n",(unsigned)checks,(unsigned)error,(unsigned long)hash);
#endif
}
int main(void){
    uint16_t i;uint8_t j,k;
    hash=UINT32_C(2166136261);checks=0;error=0;trace_n=0;trace_overflow=0;
    for(i=0;i<256;i++){
        q.next=0x8e9b;q.depth=3;
        poke(0x349c,(uint8_t)i);poke(0x349f,0);poke(0x349d,0xa5);poke(0x349e,0x5a);poke(0x3513,0x32);
        for(j=0;j<6;j++)poke(0x3424+j,0xa5);
        jm_discovery_query(&q);
        check(peek(0x349f)==15,1);
        if(i==1){check(q.next==0xd307&&q.depth==2&&peek(0x349e)==0x83,2);check(peek(0x3424)==0xae&&peek(0x3425)==0xa8&&peek(0x3426)==0xd6&&peek(0x3427)==0xcb,2);}
        else if(i==2){check(q.next==0xd307&&q.depth==1&&peek(0x349e)==2,3);check(peek(0x3424)==0xd6&&peek(0x3425)==0xcb,3);}
        else if(i==3){check(q.next==0xd31d&&q.depth==1&&peek(0x349e)==0x21&&peek(0x3513)==0,4);check(peek(0x3424)==0xba&&peek(0x3425)==0x16,4);}
        else check(q.next==0x8e9b&&q.depth==3&&peek(0x349e)==0x5a&&peek(0x3424)==0xa5,5);
    }
    for(j=0;j<2;j++){
        setup(1,0x10,j);step(0xc37f,6);check(peek(0x7026)==1&&peek(0x7e1b)==10,6);poke(0x7026,0);step(0xdf45,6);step(0xdf5e,6);check(peek(0x3489)==0&&x.p.response.state==0,6);
        setup(1,0,j);step(0x81b0,7);poke(0x7e21,0);step(0xda1c,7);step(0xdf5f,7);check(peek(0x350b)==0x10&&peek(0x3489)==0xa5,7);
        setup(2,0x10,j);poke(2,0);step(0xdf45,8);check(x.p.ie==0x81&&x.p.e8==0x12&&peek(0x350b)==0x40,8);step(0xdf5e,8);
        setup(2,0x50,j);step(j?0xc5c0:0xc5e8,9);check(x.p.ie==0&&x.p.e8==2,9);
        poke(j?0x502e:0x008b,0x80);poke(j?0x502d:0x0089,0);poke(j?0x502c:0x0088,64);
        step(j?0xbd50:0xbd81,9);poke(j?0x5050:0x008a,0);step(0xdf5e,9);check(x.p.ie==0x81&&x.p.e8==0x12&&x.p.response.state==0,9);
        setup(7,0x10,j);poke(0x4c05,4);step(0x8241,10);check(x.sata==0x6f1f&&peek(0x3513)==1&&(x.p.response.flag22&1),10);
        setup(3,0,j);step(0xc354,11);poke(0x7c20,1);poke(0x7e21,0);step(0xda1c,11);check(peek(0x350b)==2,11);step(0xdf5f,11);
    }
    for(j=0;j<2;j++){
        memset(&c,0,sizeof c);c.mode=0x0e;c.flags=0xff;poke(0x3450,j+1);poke(0x3510,0);poke(0x3511,1);poke(0x3512,2);
        for(k=0;k<12;k++)poke(0x3e08+k,0x31+k);
        poke(0x4c13,0);poke(0x4c14,0);poke(0x3f10,3);poke(0x3f11,5);poke(0x7a07,0xff);poke(0x7a0f,0xff);
        for(k=0;k<6;k++)poke(0x4d76+k,0);poke(0x4d12,0);
        jm_context_finalize(&c);
        check(c.next==0xd883&&c.state==3&&c.flags==0x7f&&c.count==j+1,12);
        for(k=0;k<6;k++){check(peek(0x4cfe + k)==0x31+k&&peek(0x7a00+k)==0x31+k&&peek(0x4c79+k)==0x31+k,12);if(j)check(peek(0x4d76+k)==0x37+k&&peek(0x7a08+k)==0x37+k&&peek(0x4c80+k)==0x37+k,13);}
        check(peek(0x7a07)==0x7f&&peek(0x4c7f)==3,12);if(j)check(peek(0x7a0f)==0xbf&&peek(0x4c86)==5,13);
    }
    poke(0xf000,0x57);poke(0xf001,error);poke(0xf002,(uint8_t)(checks>>8));poke(0xf003,(uint8_t)checks);for(j=0;j<4;j++)poke(0xf004+j,(uint8_t)(hash>>(24-8*j)));
    poke(0xf008,(uint8_t)(trace_n>>8));poke(0xf009,(uint8_t)trace_n);poke(0xf00a,trace_overflow);
#ifndef __SDCC
    { FILE *f=fopen("trace.bin","wb"); if(!f)return 99; if(fwrite(mem+0x9000,1,trace_n,f)!=trace_n)return 98; fclose(f); }
#endif
    done();return error;
}
