/* Logical W2 final capacity/context publication. MMIO callbacks are external. */
#include <stdint.h>
extern uint8_t jm_xread(uint16_t);
extern void jm_xwrite(uint16_t,uint8_t);
#define R jm_xread
#define W jm_xwrite
typedef struct {uint16_t next;uint8_t mode,index,state,flags,count,contexts[3];} jm_context_publish;
static void copy(uint16_t dst,uint16_t src,uint8_t n){uint8_t i;for(i=0;i<n;i++){uint8_t v=R(src+i);W(dst+i,v);}}
static uint16_t slot(uint8_t i){return 0x4cfeu+120u*i;}
static uint16_t geometry(uint8_t i){return 0x4c9au+120u*i;}
static uint16_t count_src(uint8_t i){return 0x3e08u+(uint8_t)(6u*i);}
void jm_capacity_engine(jm_context_publish*s,uint8_t i){
    W(0x3520,i);copy(0x70b0,slot(i),6);
    copy(0x70b8,s->mode==0x0e?count_src(R(0x3520)):0x3f98,6);
    W(0x70b6,2);
    if(R(0x70c0)==1)copy(slot(R(0x3520)),0x70b8,6);
}
void jm_capacity_refresh(jm_context_publish*s){
    if(s->mode==0x0e){
        for(s->index=0;s->index<R(0x3450);s->index++){
            uint8_t i=s->index;
            if(R(0x4c13u+i)&&i<2)jm_capacity_engine(s,i);
            else{copy(slot(i),count_src(i),6);W(geometry(i),R(0x3f10u+i));}
        }
    }else if(R(0x4c13))jm_capacity_engine(s,0);
    else{copy(0x4cfe,0x3f98,6);W(geometry(s->index),R(0x3f10));}
}
void jm_capacity_mirror(void){
    copy(0x4c5f,0x4cfe,6);copy(0x4c66,0x4d76,6);
    W(0x4c65,R(0x4c9a));W(0x4c6c,R(0x4d12));
    copy(0x4c79,0x4c5f,7);copy(0x4c80,0x4c66,7);
}
void jm_capacity_context(uint8_t i){
    uint16_t a,d;uint8_t v,g;
    if(i>2)return;
    a=0x7a00u+8u*i;d=0x4c79u+7u*i;
    copy(a,slot(i),6);W(a+7,R(a+7)&0x1f);v=R(a+7);g=R(geometry(i));W(a+7,v|((g&7)<<5));
    copy(d,slot(i),6);W(d+6,R(geometry(i)));
}
void jm_context_finalize(jm_context_publish*s){
    s->count=R(0x3450);for(s->index=0;s->index<3;s->index++)s->contexts[s->index]=R(0x3510u+s->index);
    jm_capacity_refresh(s);jm_capacity_mirror();
    for(s->index=0;s->index<R(0x3450);s->index++)jm_capacity_context(s->index);
    s->state=3;s->flags&=(uint8_t)~0x80;s->next=0xd883;
}
