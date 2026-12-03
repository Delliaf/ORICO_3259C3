/* Bounded original W2 0xD228 indirect response and 0x673B descriptor prefix.
 * These are logical isolated-memory callbacks, not a physical DMA engine.
 * Do not assume the descriptor branch below finishes the transfer. */
#include <stdint.h>
extern uint8_t jm_xread(uint16_t);
extern void jm_xwrite(uint16_t,uint8_t);
#define R jm_xread
#define W jm_xwrite

typedef struct {
    uint16_t foreground,response,saved_response;
    uint8_t flag22,carry;
} jm_nested_response;
/* Short real-code callback fixtures: 673A RET; D252 SETB C/RET; D297 CLR C/RET.
 * Arbitrary real callbacks need their own separately qualified semantics. */
uint8_t jm_nested_response_finish(jm_nested_response*s){
    s->saved_response=s->response;
    switch(s->response){
    case 0x673a:break;
    case 0xd252:s->carry=1;break;
    case 0xd297:s->carry=0;break;
    default:return 0;
    }
    if(!(s->flag22&2u))s->foreground=0xa58d;
    return 1;
}

typedef struct {uint16_t next;uint8_t secondary;} jm_long_prefix;
/* Stop before next branch at 674B or 67B5.  AB00 is a MOVX copy helper.
 * The bit02 set path stages two descriptor fragments in opposite order. */
void jm_long_descriptor_prefix(jm_long_prefix*s){
    uint8_t i,v;
    if(s->secondary){
        for(i=0;i<4;i++){v=R((uint16_t)(0x4c07u+i));W((uint16_t)(0x638cu+i),v);}
    }
    for(i=0;i<4;i++){v=R((uint16_t)(0x4c07u+i));W((uint16_t)(0x6318u+i),v);}
    s->next=s->secondary?0x67b5:0x674b;
}
