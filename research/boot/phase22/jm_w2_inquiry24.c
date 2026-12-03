/* Bounded original W2 inquiry semantics, B1 only; host/target model. */
#include <stdint.h>
extern uint8_t jm_xread(uint16_t);
extern void jm_xwrite(uint16_t,uint8_t);
#define R jm_xread
#define W jm_xwrite
typedef struct {uint8_t logical,mapped,count,mode,status,error;} jm_inquiry;
static void reject(jm_inquiry*s){
    if(s->logical<15)W(0x3488u+s->logical,4);
    s->status=3;s->error=1;
}
uint8_t jm_cdb_control(jm_inquiry*s,uint8_t offset){
    if(R(0x35dfu+offset)){reject(s);return 1;}
    return 0;
}
/* Caller has selected the B1 page. Unsupported general inquiry is outside scope. */
void jm_inquiry_b1(jm_inquiry*s){
    uint16_t a,n,requested;uint8_t h,l,b,c;
    if(jm_cdb_control(s,5))return;
    if(R(0x35e0)&2){reject(s);return;}
    for(a=0x3a00;a<0x3b00;a++)W(a,0);
    if(s->logical<s->count)W(0x3a00,0);
    else if(R(0x3457)==s->logical)W(0x3a00,5);
    else if(R(0x3458)==s->logical)W(0x3a00,13);
    else W(0x3a00,127);
    if(!(R(0x35e0)&1)){(void)R(0x35e1);reject(s);return;} /* non-EVPD B1 is invalid */
    b=R(0x35e1);W(0x3a01,b);(void)R(0x35e1);
    if(s->logical>=s->count)reject(s);
    else{
        W(0x3a03,0x3c);
        if(s->mode==14){
            if(R(0x3fa9u+s->logical))W(0x3a05,1);
            else{a=0x4c00u+(uint8_t)(2u*s->logical);h=R(a);l=R(a+1);W(0x3a04,h);W(0x3a05,l);}
        }else{
            b=R(0x4c02);c=R(0x4c03);h=R(0x4c00);l=R(0x4c01);
            if(b!=h||c!=l){h=0;l=0;}W(0x3a04,h);W(0x3a05,l);
        }
        W(0x3a07,2);n=(uint16_t)R(0x3a03)+4;W(0x341c,(uint8_t)(n>>8));W(0x341d,(uint8_t)n);
    }
    s->status=4;
    h=R(0x35e2);l=R(0x35e3);requested=((uint16_t)h<<8)|l;
    l=R(0x341d);h=R(0x341c);n=((uint16_t)h<<8)|l;
    if(n>requested){h=R(0x35e2);l=R(0x35e3);W(0x341c,h);W(0x341d,l);}
}
