/* Bounded original W2 D4B3 state-save gate after 67D8.
 * First entry saves flags and calls DC55 (stop before executing DC55).
 * Already-latched entry returns directly to 67DB, without XDATA writes.
 * D4C7 onward belongs to a distinct code path, not this D4B3 call. */
#include <stdint.h>
typedef struct {uint8_t control21,ie,e8,saved_e8;} jm_d4b3_gate;
/* return 0: first entry calls unqualified DC55; return 1: latched return. */
uint8_t jm_d4b3_gate_prefix(jm_d4b3_gate *s){
    if(!(s->control21&0x08u)){
        s->control21=(uint8_t)((s->control21&~0x0eu)|0x08u|
                          ((s->ie&1u)?0x04u:0u)|((s->ie&0x80u)?0x02u:0u));
        s->saved_e8=s->e8;
        return 0;
    }
    return 1;
}
