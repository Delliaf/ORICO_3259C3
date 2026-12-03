/* Phase24S source-only 8051 composition: D4B3 gate/ DC55/ D724/ header and
 * independent D4C7 reset. All MMIO addresses use isolated virtual XDATA.
 * No claim of original firmware placement, IRQ timing or physical ACK.
 */
#include <stdint.h>
#ifndef __SDCC
#include <stdio.h>
#define XDATA
static uint8_t mem[65536];
#else
#define XDATA __xdata
#endif
typedef struct {uint8_t control21,ie,e8,saved_e8;} jm_d4b3_gate;
typedef struct {uint16_t next;uint8_t secondary;} jm_long_prefix;
typedef struct {uint16_t foreground;uint8_t mapped;} jm_long_complete;
extern uint8_t jm_d4b3_gate_prefix(jm_d4b3_gate*);
extern void jm_d4b3_dc55(jm_d4b3_gate*);
extern void jm_d4b3_d724(jm_d4b3_gate*);
extern void jm_long_descriptor_prefix(jm_long_prefix*);
extern void jm_long_submit(uint8_t);
extern void jm_long_completion_tail(jm_long_complete*);
extern void jm_d4c7_effect(void);
static XDATA jm_d4b3_gate state;
static XDATA jm_long_prefix prefix;
static XDATA jm_long_complete tail;
static XDATA uint16_t nt,checks;
static XDATA uint8_t err,overflow;
static void poke(uint16_t a,uint8_t v){
#ifdef __SDCC
    *((__xdata uint8_t*)a)=v;
#else
    mem[a]=v;
#endif
}
static uint8_t peek(uint16_t a){
#ifdef __SDCC
    return *((__xdata uint8_t*)a);
#else
    return mem[a];
#endif
}
static void event(uint8_t kind,uint16_t a,uint8_t v){
    if(nt>0x5ffbu){overflow=1;return;}
    poke(0x9000u+nt++,kind);poke(0x9000u+nt++,(uint8_t)(a>>8));
    poke(0x9000u+nt++,(uint8_t)a);poke(0x9000u+nt++,v);
}
uint8_t jm_xread(uint16_t a){uint8_t v=peek(a);event('r',a,v);return v;}
void jm_xwrite(uint16_t a,uint8_t v){event('w',a,v);poke(a,v);}
static void check(uint8_t condition,uint8_t number){++checks;if(!condition&&!err)err=number;}
static void run(uint8_t port,uint8_t latched,uint8_t caseid){
    uint8_t i,initial_ie,initial_e8,savedbits,expected_ie,expected_e8,first;
    initial_ie=caseid==0?0:(caseid==1?0x81u:0x55u);
    initial_e8=caseid==0?0x12u:(caseid==1?0xa5u:0xffu);
    /* Third case deliberately injects an inconsistent old snapshot. */
    savedbits=(uint8_t)(((caseid==2)?0u:((initial_ie&1u)?4u:0u)|((initial_ie&0x80u)?2u:0u)));
    expected_ie=initial_ie;
    expected_e8=initial_e8;
    if(latched&&caseid==2){expected_ie=(uint8_t)(initial_ie&0x7eu);expected_e8=0x44u;}
    state.control21=(uint8_t)(0x20u|(latched?(uint8_t)(8u|savedbits):0u));
    state.ie=initial_ie;state.e8=initial_e8;
    state.saved_e8=(latched&&caseid==2)?0x44u:initial_e8;
    for(i=0;i<4;i++)poke(0x4c07u+i,(uint8_t)(0x10u+port+17u*i));
    for(i=0;i<12;i++)poke(0x343eu+i,(uint8_t)(0x23u+caseid+9u*i));
    poke(0x632cu,0xff);poke(0x632fu,0xfe);
    prefix.next=0;prefix.secondary=1;
    jm_long_descriptor_prefix(&prefix);
    check(prefix.next==0x67b5u,1);
    check(peek(0x6318u)==peek(0x638cu),2);
    jm_long_submit(port);
    check(peek(0x6387u)==(port?3u:1u),3);
    first=(uint8_t)!jm_d4b3_gate_prefix(&state);
    check(first==(uint8_t)!latched,4);
    if(first){jm_d4b3_dc55(&state);check((state.ie&0x81u)==0&&state.e8==2u,5);}
    tail.foreground=0;tail.mapped=(uint8_t)(1u+port);
    jm_long_completion_tail(&tail);
    check(tail.foreground==0xabd3u,6);
    for(i=0;i<12;i++)check(peek((uint16_t)(0x6300u+i))==peek((uint16_t)(0x343eu+i)),7);
    check(peek(0x6310u)==8u&&peek(0x6311u)==0&&peek(0x6312u)==(uint8_t)(1u+port)&&peek(0x6313u)==0x27u,8);
    jm_d4b3_d724(&state);
    check(state.ie==expected_ie&&state.e8==expected_e8,9);
    check(!(state.control21&8u),10);
    jm_d4c7_effect();
    check(peek(0x632cu)==0u&&peek(0x632fu)==0u,11);
}
void done(void){
#ifdef __SDCC
    for(;;){}
#endif
}
int main(void){
    uint8_t port,latched,kind;
    nt=0;checks=0;err=0;overflow=0;
    for(port=0;port<2;port++)for(latched=0;latched<2;latched++)for(kind=0;kind<3;kind++)run(port,latched,kind);
    poke(0xf000u,0x57);poke(0xf001u,err);
    poke(0xf002u,(uint8_t)(checks>>8));poke(0xf003u,(uint8_t)checks);
    poke(0xf004u,(uint8_t)(nt>>8));poke(0xf005u,(uint8_t)nt);poke(0xf006u,overflow);
#ifndef __SDCC
    {FILE*f=fopen("trace.bin","wb");if(!f)return 99;
     if(fwrite(mem+0x9000,1,nt,f)!=nt)return 98;fclose(f);}
    printf("checks=%u error=%u bytes=%u overflow=%u\n",checks,err,nt,overflow);
#endif
    done();return err||overflow;
}
