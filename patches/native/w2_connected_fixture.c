/* Synthetic connected foreground/status/follow-up integration fixture.
 * Only for host and standard C52 simulator. No target firmware placement.
 * Logical callbacks operate on ordinary fixture memory, never real hardware.
 */
#include <stdint.h>
#ifdef __SDCC
#define TARGET 1
static __xdata __at (0x0000) uint8_t mem[0x8000];
static __xdata __at (0x8000) uint8_t trace[0x6000];
volatile __xdata __at (0xe000) uint8_t result[4];
#else
#define TARGET 0
#include <stdio.h>
#include <stdlib.h>
static uint8_t mem[0x8000],trace[0x6000],result[4];
#endif

/* Exact semantic-source declarations, kept local to this fixture. */
typedef struct {uint16_t foreground;uint8_t status,error,logical,flag20,flag22;} jm_foreground;
typedef struct {uint16_t foreground;uint8_t logical,error,flag20,flag24;} jm_status;
extern void jm_foreground_select(jm_foreground *);
extern uint8_t jm_status_prepare(jm_status *);
extern uint8_t jm_status_followup(jm_status *);
static uint16_t length,writes;
static uint8_t polls;
void probe_done(void) { for(;;){} }
static void stop(uint8_t marker,uint8_t count){
    result[0]=marker;result[1]=count;result[2]=(uint8_t)length;result[3]=(uint8_t)(length>>8);
#if TARGET
    probe_done();
#else
    if(marker!=0xa5){fprintf(stderr,"fixture failure %02x case %u\n",marker,count);exit(1);}
    if(fwrite(trace,1,length,stdout)!=length)exit(2);
#endif
}
static uint8_t current;
static void check(uint8_t condition,uint8_t marker){if(!condition)stop(marker,current);}
static void record(uint8_t kind,uint16_t addr,uint8_t value){
    check(length<=0x5ffcu,0xe0);
    trace[length++]=kind;trace[length++]=(uint8_t)addr;
    trace[length++]=(uint8_t)(addr>>8);trace[length++]=value;
}
uint8_t jm_xread(uint16_t addr){
    uint8_t value;
    check(addr<0x8000u,0xe0);
    if(addr==0x50e2u && polls){--polls;value=1;}
    else value=mem[addr];
    record(0,addr,value);return value;
}
void jm_xwrite(uint16_t addr,uint8_t value){
    check(addr<0x8000u,0xe0);mem[addr]=value;++writes;record(1,addr,value);
}
uint8_t jm_cread(uint16_t addr){
    /* Synthetic lookup values, not the original CODE table. */
    uint8_t value=(uint8_t)(addr^(addr>>8)^0x5au);
    record(2,addr,value);return value;
}
static void readiness(uint8_t dir,uint8_t ready){
    mem[0x50e5]=dir?ready:0;
    mem[0x50e6]=dir?8:0;
    mem[0x006b]=(!dir&&ready)?0x80:0;
    mem[0x007b]=dir?0:1;
}
static void step(uint8_t n){record(3,current,n);}
static void run_case(uint8_t n){
    uint16_t i,oldwrites;
    uint8_t dir=n&1u,error=(n>>1)&1u,sense=(n>>2)&1u;
    jm_foreground f;
    jm_status s;
    for(i=0;i<0x8000u;++i)mem[i]=0;
    polls=0;writes=0;
    mem[0x348a]=sense?4:0;
    mem[0x348b]=0x5a; /* unrelated context sentinel */
    mem[0x35d1]=0x12;mem[0x35d2]=0x34;
    mem[0x4b0c]=0xff;mem[0x780d]=0x20;
    mem[0x41e4]=9;mem[0x41e3]=0x93;
    mem[0x4b0b]=0x71;mem[0x4b50]=0x72;
    f.foreground=0x7777;f.status=error?3:4;f.error=error;
    f.logical=2;f.flag20=dir;f.flag22=2;
    step(0);jm_foreground_select(&f);
    check(f.foreground==0x7777&&writes==0,0xe1);
    mem[0x3456]=1;
    step(1);jm_foreground_select(&f);
    check(f.foreground==0xa58d&&f.logical==2&&f.error==error&&writes==0,0xe2);
    check(f.flag20==(uint8_t)(dir|(error?0:4)),0xe2);
    /* Explicit bridge copies only the fields common to the two logical models. */
    s.foreground=f.foreground;s.logical=f.logical;s.error=f.error;s.flag20=f.flag20;s.flag24=0x58;
    readiness(dir,0);oldwrites=writes;
    step(2);check(jm_status_prepare(&s)==0&&s.foreground==0xa58d&&writes==oldwrites,0xe3);
    readiness(dir,1);mem[0x7026]=1;
    step(3);check(jm_status_prepare(&s)==0&&s.foreground==0xa58d&&writes==oldwrites,0xe3);
    mem[0x7026]=0;
    step(4);check(jm_status_prepare(&s)==1&&s.foreground==0xb974,0xe4);
    check(s.error==error&&s.logical==2&&s.flag20==f.flag20&&s.flag24==0x18,0xe4);
    check(mem[0x4b10]==3&&mem[0x4b12]==0x12&&mem[0x4b13]==0x34,0xe5);
#ifdef NEGATIVE_EXPECT
    check(mem[0x4b16]==(error?0:2),0xe5);
#else
    check(mem[0x4b16]==(error?2:0),0xe5);
#endif
    check(mem[0x4b1e]==0&&mem[0x4b1f]==(sense?18:0),0xe5);
    check(mem[0x348a]==0&&mem[0x348b]==0x5a&&mem[0x4b0c]==0xfe,0xe6);
    check(mem[0x41e4]==8&&mem[0x41e3]==0x93&&mem[0x780d]==0xff,0xe6);
    check(mem[0x4b0b]==0x71&&mem[0x4b50]==0x72,0xe6);
    readiness(dir,0);oldwrites=writes;
    step(5);check(jm_status_followup(&s)==0&&s.foreground==0xb974&&writes==oldwrites,0xe7);
    readiness(dir,1);mem[0x78e0]=sense?0x80:0;
    polls=(dir&&error)?2:0;
    step(6);check(jm_status_followup(&s)==1&&s.foreground==0x551c,0xe8);
    check(s.flag24==(sense?1:0)&&s.error==error&&polls==0,0xe8);
    check(mem[0x3fcf]==0xff&&mem[0x4b0d]==0&&mem[0x4b0e]==0xff,0xe8);
    check(mem[0x348b]==0x5a&&mem[0x41e3]==0x93,0xe8);
    if(dir&&error)check((mem[0x502f]&0x80)!=0,0xe8);
    step(7);
}
#if TARGET
void main(void)
#else
int main(void)
#endif
{
    length=0;
    for(current=0;current<8;++current)run_case(current);
    stop(0xa5,current);
#if !TARGET
    return 0;
#endif
}
