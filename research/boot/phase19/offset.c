#include <stdint.h>
/* Pure address arithmetic only; no target MMIO. SDCC MCS51 ABI. */
uint16_t jm_offset(uint16_t base, uint16_t offset) __reentrant {
    return (uint16_t)(base+offset);
}
void main(void) { for (;;) {} }
