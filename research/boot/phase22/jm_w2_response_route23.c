/* Logical W2 route selection, including descriptor copy and rejection. */
#include <stdint.h>
extern uint8_t jm_xread(uint16_t);
extern void jm_xwrite(uint16_t,uint8_t);
#define R jm_xread
#define W jm_xwrite
typedef struct {uint16_t response,sata;uint8_t flags20,flags21,flags22,status,owner;} jm_route;
static void copy4(uint16_t from,uint16_t to){uint8_t i;for(i=0;i<4;i++){uint8_t v=R(from+i);W(to+i,v);}}
uint8_t jm_route_check(jm_route*s){
    uint8_t mode;
    if(s->flags21&128)return 0;
    W(0x70b6,0xc0);copy4(0x35d8,0x70b0);copy4(0x4c07,0x70b8);W(0x70b6,2);
    if(R(0x70c0)!=2){mode=R(0x4c05);if(((s->flags20&4)!=0)==(mode==0||mode==2))return 0;}
    s->status=1;return 1;
}
void jm_route_select(jm_route*s){
    uint8_t mode=R(0x4c05);
    if(mode>5)return;
    if(mode==0||mode==2||mode==4)s->flags20|=4;else s->flags20&=(uint8_t)~4;
    if(mode<4 && jm_route_check(s))return;
    s->flags22|=1;W(0x3513,s->owner);
    if(mode==0){s->sata=0x9089;s->response=0x8f93;}
    else if(mode==1){s->sata=0xc6d3;s->response=0x97d9;}
    else{s->sata=0x6f1f;s->response=0x8241;}
}
