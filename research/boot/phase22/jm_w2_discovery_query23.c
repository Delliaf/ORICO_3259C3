/* Logical original-equivalence query dispatch (8E9B). */
#include <stdint.h>
extern uint8_t jm_xread(uint16_t);
extern void jm_xwrite(uint16_t,uint8_t);
#define R jm_xread
#define W jm_xwrite
typedef struct {uint16_t next;uint8_t depth;} jm_query;
static void push(jm_query*s,uint16_t target){
    uint8_t a,b;
    a=R(0x3426);b=R(0x3427);W(0x3428,a);W(0x3429,b);
    a=R(0x3424);b=R(0x3425);W(0x3426,a);W(0x3427,b);
    W(0x3424,(uint8_t)(target>>8));W(0x3425,(uint8_t)target);
    if(s->depth<3)s->depth++;
}
void jm_discovery_query(jm_query*s){
    uint8_t i;uint16_t a;
    W(0x349f,0x0f);i=R(0x349c);
    if(i<1||i>3)return;
    W(0x349d,0);W(0x349e,i==1?0x83:i==2?2:0x21);
    for(a=0x342c;a<=0x343d;a++)W(a,0);
    if(i==1)W(0x3436,1);
    if(i==3){W(0x3431,1);W(0x3513,0);}
    s->depth=0;for(a=0x3424;a<=0x3429;a++)W(a,0);
    if(i==3){push(s,0xba16);s->next=0xd31d;}
    else{if(i==1)push(s,0xd6cb);push(s,i==1?0xaea8:0xd6cb);s->next=0xd307;}
}
