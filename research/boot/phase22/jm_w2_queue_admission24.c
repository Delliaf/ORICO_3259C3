/* Bounded original W2 queue selection before normal command ingress.
 * Explicit memory observations only; no physical access. Invalid guard states
 * stop the research model rather than implementing a controller halt.
 */
#include <stdint.h>
extern uint8_t jm_xread(uint16_t);
extern void jm_xwrite(uint16_t,uint8_t);
#define R jm_xread
#define W jm_xwrite
typedef struct {uint16_t foreground,response;uint8_t logical,mapped,status,error,flag20,flag21,flag22,flag23,flag24,table[8];} jm_ingress;
extern void jm_ingress_select(jm_ingress *s);
/* 0: no new admission; 1: normal ingress; 2: deferred route;
 * 3: excluded original guard/alternate state. */
uint8_t jm_queue_admission(jm_ingress *s,uint8_t slot_state[2]){
    uint8_t slot,a,i;uint16_t src;
    if(R(0x78e5)){s->foreground=0xc7b7;return 2;}
    W(0x4235,0xff);
    if(!(s->flag24&8u))return 0;
    slot=0xff;
    if(R(0x78e2)){a=R(0x3fad);slot=R(0x3fafu+a);}
    W(0x4b0a,slot);
    if(slot!=0xff){a=R(0x4b0a);W(0x3fcf,a);}
    if(!R(0x78e0))return 3;
    if(R(0x3fcf)>=32u)return 3;
    slot=R(0x3fcf);src=0x3000u+(uint16_t)slot*32u;
    for(i=0;i<32u;i++){a=R(src+i);W(0x35d0u+i,a);}
    /* Original additionally loads the two slot-associated IRAM bytes.
     * Expose them via caller-provided model state. */
    slot=R(0x3fcf);slot_state[0]=R(0x41f3u+2u*slot);slot_state[1]=R(0x41f4u+2u*slot);
    a=R(0x3fcf);W(0x7806,a);
    if(!(R(0x780c)&1u))return 3;
    if(R(0x4b0a)!=0xff && !(R(0x780c)&0x20u))return 3;
    a=R(0x780c);W(0x780c,a|0x0cu);
    if(R(0x780c)&0x20u){
        if(R(0x78e2)){
            W(0x78e2,0x80);a=R(0x3fad);W(0x3fafu+a,0xff);
            a=R(0x3fad);W(0x3fad,(uint8_t)(a+1));a=R(0x3fad);W(0x3fad,a&31u);
        }
    }
    jm_ingress_select(s);return 1;
}
uint8_t jm_queue_deferred_gate(jm_ingress *s){
    if(!R(0x78e5)){s->foreground=0x551c;return 0;}
    if(R(0x78e4)){
        W(0x78e4,0x80);
        if(R(0x4b04)&1u)return 3; /* alternate recovery outside this slice */
        s->foreground=0xd2c5;return 2;
    }
    if(R(0x78e3)){s->foreground=0xc7b7;return 3;} /* delegated route outside this slice */
    return 0;
}
