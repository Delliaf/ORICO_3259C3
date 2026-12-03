/* Synthetic source-only target composition; no hardware access or original code.
 * All addresses below refer to an isolated simulator memory array.
 */
#include <stdint.h>
#ifndef __SDCC
#include <stdio.h>
#include <string.h>
#define XDATA
static uint8_t mem[65536];
#else
#define XDATA __xdata
#endif
typedef struct {uint16_t foreground,response;uint8_t logical,mapped,status,error,flag20,flag21,flag22,flag23,flag24,table[8];} jm_ingress;
typedef struct {uint8_t logical,mapped,count,mode,status,error;} jm_inquiry;
typedef struct {uint16_t foreground;uint8_t status,error,logical,flag20,flag22;} jm_foreground;
typedef struct {uint16_t foreground;uint8_t logical,error,flag20,flag24;} jm_status;
extern uint8_t jm_queue_admission(jm_ingress*,uint8_t*);
extern uint8_t jm_queue_deferred_gate(jm_ingress*);
extern void jm_inquiry_b1(jm_inquiry*);
extern void jm_foreground_select(jm_foreground*);
extern uint8_t jm_status_prepare(jm_status*);
extern uint8_t jm_status_followup(jm_status*);
static XDATA jm_ingress q;
static XDATA jm_inquiry iq;
static XDATA jm_foreground fg;
static XDATA jm_status st;
static XDATA uint8_t slot_state[2],err,overflow;
static XDATA uint16_t n,checks;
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
    if(n>0x5ffcu){overflow=1;return;}
    poke(0x9000u+n++,kind);poke(0x9000u+n++,(uint8_t)(a>>8));
    poke(0x9000u+n++,(uint8_t)a);poke(0x9000u+n++,v);
}
uint8_t jm_xread(uint16_t a){uint8_t v=peek(a);event('r',a,v);return v;}
void jm_xwrite(uint16_t a,uint8_t v){event('w',a,v);poke(a,v);}
uint8_t jm_cread(uint16_t a){uint8_t v=(uint8_t)(a^0x5au);event('c',a,v);return v;}
static void check(uint8_t ok,uint8_t id){++checks;if(!ok&&!err)err=id;}
static void zero(uint16_t a,uint16_t count){while(count--){poke(a,0);++a;}}
static void seed_command(uint8_t slot,uint8_t logical,uint8_t queued,uint8_t kind){
    uint16_t a=0x3000u+(uint16_t)slot*32u;
    zero(a,32);poke(a+1,0x12);poke(a+2,0x34);
    poke(a+15,0x12);poke(a+16,kind==2?3:1);poke(a+17,0xb1);
    poke(a+19,kind==0?64:0);poke(a+20,0);
    poke(0x78e5,0);poke(0x78e2,queued);poke(0x3fad,31);
    poke(0x3fce,0);poke(0x3fcf,slot);poke(0x3faf+31,slot);
    poke(0x78e0,1);poke(0x780c,(uint8_t)(0x11|(queued?0x20:0)));
    poke(0x780d,(uint8_t)(logical<<5));poke(0x41f3u+2u*slot,slot);
    poke(0x41f4u+2u*slot,(uint8_t)(255u-slot));
    poke(0x7019,255);poke(0x5082,255);poke(0x3456,1);
    poke(0x3fa9u+logical,1);
}
static void run(uint8_t direction,uint8_t kind,uint8_t queued){
    uint8_t i,logical=queued?2:1,slot=queued?31:1,accepted=(kind<2);
    zero(0,0x8000u);
    q.foreground=0x551c;q.response=0xdf5e;q.logical=0;q.mapped=0;
    q.status=4;q.error=1;q.flag20=direction;q.flag21=0x90;
    q.flag22=0xa0;q.flag23=0x83;q.flag24=8;
    for(i=0;i<8;i++)q.table[i]=i;
    q.table[0]=2;q.table[1]=0;q.table[2]=1;
    seed_command(slot,logical,queued,kind);
    check(jm_queue_admission(&q,slot_state)==1,1);
    check(q.foreground==0x7710&&q.response==0x7b0d,2);
    check(q.logical==logical&&q.mapped==q.table[logical],3);
    check(slot_state[0]==slot&&slot_state[1]==(uint8_t)(255u-slot),4);
    check(q.error==0&&q.status==3&&peek(0x341c)==0&&peek(0x341d)==0,5);
    check(peek(0x3fad)==(queued?0:31),6);
    iq.logical=q.logical;iq.mapped=q.mapped;iq.count=kind==3?1:3;
    iq.mode=14;iq.status=q.status;iq.error=q.error;
    jm_inquiry_b1(&iq);
    check(iq.error==(uint8_t)!accepted,7);
    check(peek(0x341c)==0&&peek(0x341d)==(kind==0?64:0),8);
    if(accepted)check(peek(0x3a01)==0xb1&&peek(0x3a03)==0x3c&&peek(0x3a05)==1,9);
    fg.foreground=q.foreground;fg.status=iq.status;fg.error=iq.error;
    fg.logical=iq.logical;fg.flag20=q.flag20;fg.flag22=q.flag22;
    jm_foreground_select(&fg);
    if(kind==0){
        check(fg.foreground==(direction?0x7ff5:0xcc0f),10);
        return; /* No unimplemented data path is bypassed. */
    }
    check(fg.foreground==0xa58d,11);
    st.foreground=fg.foreground;st.logical=fg.logical;st.error=fg.error;
    st.flag20=fg.flag20;st.flag24=q.flag24|0x40;
    check(jm_status_prepare(&st)==0&&st.foreground==0xa58d,12);
    poke(0x006b,0x80);poke(0x50e5,1);
    check(jm_status_prepare(&st)==0&&st.foreground==0xa58d,13);
    poke(0x007b,1);poke(0x50e6,8);poke(0x714c,1);
    check(jm_status_prepare(&st)==0&&st.foreground==0xa58d,14);
    poke(0x714c,0);poke(0x0082,255);poke(0x4b0c,255);
    poke(0x781b,0x1b);poke(0x41e3u+logical,3);
    check(jm_status_prepare(&st)==1&&st.foreground==0xb974,15);
    check(peek(0x4b10)==3&&peek(0x4b12)==0x12&&peek(0x4b13)==0x34,16);
    check(peek(0x4b16)==(accepted?0:2)&&peek(0x4b1f)==(accepted?0:18),17);
    poke(0x006b,0);poke(0x50e5,0);
    check(jm_status_followup(&st)==0&&st.foreground==0xb974,18);
    poke(0x006b,0x80);poke(0x50e5,1);poke(0x78e0,0);
    check(jm_status_followup(&st)==1&&st.foreground==0x551c,19);
    check(!(st.flag24&8)&&!(st.flag24&1),20);
    q.foreground=st.foreground;q.flag20=st.flag20;q.flag24=st.flag24;
    q.error=st.error;q.status=fg.status;
    check(jm_queue_admission(&q,slot_state)==0&&q.foreground==0x551c,21);
    poke(0x78e5,1);
    check(jm_queue_admission(&q,slot_state)==2&&q.foreground==0xc7b7,22);
    poke(0x78e5,0);
    check(jm_queue_deferred_gate(&q)==0&&q.foreground==0x551c,23);
    q.flag24|=8;
    seed_command(queued?1:31,queued?1:2,(uint8_t)!queued,0);
    check(jm_queue_admission(&q,slot_state)==1,24);
    check(q.error==0&&q.status==3&&peek(0x341c)==0&&peek(0x341d)==0,25);
    check(q.logical==(queued?1:2)&&q.mapped==q.table[q.logical],26);
    check(peek(0x4b16)==(accepted?0:2),27);
}
void done(void){
#ifdef __SDCC
    for(;;){}
#endif
}
int main(void){
    uint8_t d,k;
    n=0;checks=0;err=0;overflow=0;
    for(d=0;d<2;d++)for(k=0;k<4;k++)run(d,k,(uint8_t)(k&1u));
    poke(0xf000,0x57);poke(0xf001,err);poke(0xf002,(uint8_t)(checks>>8));poke(0xf003,(uint8_t)checks);
    poke(0xf004,(uint8_t)(n>>8));poke(0xf005,(uint8_t)n);poke(0xf006,overflow);
#ifndef __SDCC
    {FILE*f=fopen("trace.bin","wb");if(!f)return 99;if(fwrite(mem+0x9000,1,n,f)!=n)return 98;fclose(f);}
    printf("checks=%u error=%u bytes=%u overflow=%u\n",checks,err,n,overflow);
#endif
    done();return err||overflow;
}

