/* W01 Phase24Q: bounded original W2 interrupt mask/restore and 67DB tail.
 * Isolated logical memory, no peripheral trigger, DMA or IRQ-delivery proof.
 * DC55 disables IE bits 0/7 and sets E8=2; D724 restores the snapshot.
 */
#include <stdint.h>
extern uint8_t jm_xread(uint16_t);
extern void jm_xwrite(uint16_t,uint8_t);
#define R jm_xread
#define W jm_xwrite
typedef struct {uint8_t control21,ie,e8,saved_e8;} jm_d4b3_gate;
typedef struct {uint16_t foreground;uint8_t mapped;} jm_long_complete;
/* Call only when jm_d4b3_gate_prefix returned zero (DC55 was reached). */
void jm_d4b3_dc55(jm_d4b3_gate *s){
    s->e8=2u;
    s->ie=(uint8_t)(s->ie&0x7eu);
}
/* D724 runs even when D4B3 skipped saving because its latch was already set.
 * Snapshot provenance is not established by this routine. */
void jm_d4b3_d724(jm_d4b3_gate *s){
    if(s->control21&8u){
        s->ie=(uint8_t)((s->ie&0x7eu)|((s->control21&4u)?1u:0u)|
                        ((s->control21&2u)?0x80u:0u));
        s->e8=s->saved_e8;
        s->control21=(uint8_t)(s->control21&~8u);
    }
}
/* Original 67DB through 680A: trigger-staging stores, 12-byte original
 * source copy, descriptor header, and next callback. Does NOT acknowledge
 * completion or verify that a transport read these bytes. */
void jm_long_completion_tail(jm_long_complete *s){
    uint8_t i,a;
    W(0x7094u,0);
    W(0x7018u,0x21u);
    for(i=0;i<12u;i++){a=R((uint16_t)(0x343eu+i));W((uint16_t)(0x6300u+i),a);}
    W(0x6310u,8u);W(0x6311u,0);W(0x6312u,s->mapped);W(0x6313u,0x27u);
    s->foreground=0xabd3;
}
