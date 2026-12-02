#include <stdint.h>
#include "jmicron_sfr_sdcc.h"
/* Isolated C/ASM ABI probe, no accesses to vendor registers. NOT firmware. */
extern uint16_t jm_probe_plus_one(uint16_t value);
volatile __data uint16_t jm_probe_result;
void main(void) {
    jm_probe_result=jm_probe_plus_one(0x12ffu);
    for (;;) { /* no device I/O */ }
}
