/* Extended logical response paths; paired callbacks stop at next owner boundary. */
#include <stdint.h>
extern uint8_t jm_xread(uint16_t);
extern void jm_xwrite(uint16_t,uint8_t);
#define R jm_xread
#define W jm_xwrite
typedef struct {uint16_t next;uint8_t state,mode,owner,flag22,flag20,flag21,flag2e,status;} jm_response;
typedef struct {uint16_t next;uint8_t state,f22,f20,ie,e8,f21,s6e,s6f;} jm_poll;
typedef struct {jm_response response;uint8_t ie,e8,s6e,s6f;} jm_pipeline;
typedef struct {uint16_t response,sata;uint8_t flags20,flags21,flags22,status,owner;} jm_route;
typedef struct {jm_pipeline p;uint16_t sata;uint8_t route_owner;} jm_extended;
extern uint8_t jm_response_pipeline_step(jm_pipeline*);
extern uint8_t jm_response_dispatch(jm_response*);
extern void jm_guard(jm_poll*,uint8_t,uint8_t);
extern void jm_route_select(jm_route*);
static void guard(jm_pipeline*p,uint8_t enter){jm_response*s=&p->response;jm_poll t={s->next,s->state,s->flag22,s->flag20,p->ie,p->e8,s->flag21,p->s6e,p->s6f};jm_guard(&t,0,enter);s->flag20=t.f20;s->flag21=t.f21;p->ie=t.ie;p->e8=t.e8;p->s6e=t.s6e;p->s6f=t.s6f;}
static void resume(jm_response*s){uint8_t hi,lo;s->flag22&=(uint8_t)~0x40;hi=R(0x342a);lo=R(0x342b);s->next=((uint16_t)hi<<8)|lo;s->state=0;W(0x3456,0);}
static void route(jm_extended*x){jm_response*s=&x->p.response;jm_route r={s->next,x->sata,s->flag20,s->flag21,s->flag22,s->status,x->route_owner};jm_route_select(&r);s->next=r.response;x->sata=r.sata;s->flag20=r.flags20;s->flag21=r.flags21;s->flag22=r.flags22;s->status=r.status;}
static void init_port(void){W(0x7c02,0x42);W(0x7c0d,0x4d);W(0x7c0f,0x4f);W(0x7c10,0x50);W(0x7c12,0x52);W(0x7054,R(0x7054)&0xfb);W(0x7055,R(0x7055)&0x5f);W(0x7056,R(0x7056)|1);W(0x7056,R(0x7056)&0xfb);W(0x7059,R(0x7059)&0x7f);W(0x7058,R(0x7058)|4);if(R(0x4ff9))W(0x705a,R(0x705a)|4);else W(0x705a,R(0x705a)&0xfb);}
uint8_t jm_extended_step(jm_extended*x){jm_pipeline*p=&x->p;jm_response*s=&p->response;
    switch(s->next){
    case 0x5db6:
        if(s->state==1||s->state==2)return jm_response_pipeline_step(p);
        if(s->state==3)guard(p,1);
        if(s->state==4){guard(p,0);}
        if(jm_response_dispatch(s))route(x);
        return 0;
    case 0x81b0:
        if(!(s->flag22&0x10)||s->state==1||s->state==2)return jm_response_pipeline_step(p);
        if(s->state==5||s->state==6){resume(s);return 0;}
        if(s->state==7||s->state==8){route(x);return 0;}
        if(s->state==9){
            uint8_t n;
            if(s->flag20&1){n=R(0x3459);W(0x5044,0);W(0x5045,n?2:0);W(0x5046,1);W(0x5047,0);W(0x5043,0);W(0x5042,0);W(0x5041,n?0xfc:2);W(0x5040,0);W(0x5050,0x12);W(0x5006,0x40);s->next=0xbd50;}
            else{W(0x0104,0);W(0x0105,0);W(0x0106,1);W(0x0107,0);n=R(0x3459);W(0x0103,0);W(0x0102,0);W(0x0101,n?0xfe:2);W(0x0100,0);W(0x008a,0x80);W(0x0084,0xff);W(0x000c,0x10);s->next=0xbd81;}
            W(0x7e1b,0x64);return 0;
        }
        W(0x350c,R(0x350c)|1);guard(p,0);s->next=0xda1c;return 0;
    case 0xc354:
        if(!R(0x7c20)){init_port();if(s->flag22&0x40){resume(s);return 0;}W(0x350b,R(0x350b)|4);}
        else{if(R(0x7e21))return 0;W(0x350b,R(0x350b)|2);}
        s->next=0xda1c;return 0;
    case 0xceed:
        if(!(s->flag22&1)){if(s->flag22&0x40){resume(s);return 0;}}
        else{if(R(0x7e21))return 0;if(s->owner<15)W(0x3488+s->owner,0x0b);s->status=3;s->mode=1;}
        s->next=0xdf45;return 0;
    case 0xdda4:if(!(s->flag22&1))s->next=0xdf45;return 0;
    default:return jm_response_pipeline_step(p);
    }
}
