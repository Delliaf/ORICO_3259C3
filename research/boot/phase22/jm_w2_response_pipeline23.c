/* Linked logical response-state adapter for bounded state-1/2 chains. */
#include <stdint.h>
extern uint8_t jm_xread(uint16_t);
extern void jm_xwrite(uint16_t,uint8_t);
#define R jm_xread
#define W jm_xwrite
typedef struct {uint16_t next;uint8_t state,mode,owner,flag22,flag20,flag21,flag2e,status;} jm_response;
typedef struct {uint16_t next;uint8_t state,f22,f20,ie,e8,f21,s6e,s6f;} jm_poll;
typedef struct {jm_response response;uint8_t ie,e8,s6e,s6f;} jm_pipeline;
extern uint8_t jm_response_dispatch(jm_response*);
extern void jm_response_stage1(jm_response*);
extern void jm_response_finalize(jm_response*);
extern void jm_guard(jm_poll*,uint8_t,uint8_t);
extern void jm_poll_response(jm_poll*,uint16_t);
extern void jm_response_complete(jm_poll*,uint16_t);
static jm_poll pull(jm_pipeline*p){jm_response*s=&p->response;jm_poll t={s->next,s->state,s->flag22,s->flag20,p->ie,p->e8,s->flag21,p->s6e,p->s6f};return t;}
static void push(jm_pipeline*p,jm_poll*t){jm_response*s=&p->response;s->next=t->next;s->state=t->state;s->flag22=t->f22;s->flag20=t->f20;s->flag21=t->f21;p->ie=t->ie;p->e8=t->e8;p->s6e=t->s6e;p->s6f=t->s6f;}
static void guard(jm_pipeline*p,uint8_t enter){jm_poll t=pull(p);jm_guard(&t,0,enter);push(p,&t);}
/* Return 0 for handled local step; 1 for an explicitly unsupported route. */
uint8_t jm_response_pipeline_step(jm_pipeline*p){
    jm_response*s=&p->response;uint16_t entry=s->next;jm_poll t;
    switch(entry){
    case 0x5db6:
        if(s->state!=1&&s->state!=2)return 1;
        if(s->state==2)guard(p,1);
        if(jm_response_dispatch(s))return 1;
        if(s->next==0xdf45)guard(p,0);
        return 0;
    case 0x81b0:
        /* The delayed dispatcher does not re-run the original D1CB gate. */
        if(!(s->flag22&0x10)){
            if(!R(0x7e21)){W(0x350b,R(0x350b)|0x10);guard(p,0);s->next=0xda1c;}
            return 0;
        }
        if(s->state==2){if(s->flag20&1){W(0x7e1b,0xfa);s->next=0xc5c0;}else{W(0x7e1b,0x96);s->next=0xc5e8;}return 0;}
        if(s->state==1){jm_response_stage1(s);s->next=0xc37f;return 0;}
        return 1;
    case 0xc37f:case 0xc5c0:case 0xc5e8:
        t=pull(p);jm_poll_response(&t,entry);push(p,&t);return 0;
    case 0xbd50:case 0xbd81:case 0xda1c:
        t=pull(p);jm_response_complete(&t,entry);push(p,&t);return 0;
    case 0xdf45:jm_response_finalize(s);return 0;
    case 0xdf5e:case 0xdf5f:return 0;
    default:return 1;
    }
}
