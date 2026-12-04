#include "jm_lifecycle.h"
uint8_t jm_w2_status_code(uint8_t status, uint8_t error, uint8_t bit02) {
    if (status & 0x80u) return 0x2cu;
    if (status & 0x20u) return 0x26u;
    if (!(status & 1u)) return 0;
    if (error & 0x80u) return 0x2bu;
    if (error & 0x40u) return bit02 ? 0x15u : 0x23u;
    if (error & 0x20u) return 0x20u;
    if (error & 0x10u) return 3u;
    if (error & 8u) return 0x27u;
    if (error & 4u) return 0x28u;
    if (error & 2u) return 1u;
    return 0x2eu;
}
