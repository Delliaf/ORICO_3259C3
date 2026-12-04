/* Independent bounded host projections of W1 context selection/cleanup.
 * No physical port, bank, or IRQ mapping is implied. */
#include <stdint.h>

typedef struct {
    uint8_t context, difference, cleanup;
} jm_context_selection;

jm_context_selection jm_select_context(uint8_t flags, uint8_t pending,
        uint8_t busy, uint8_t bound, uint8_t aperture_busy,
        uint8_t status) {
    uint8_t start = (flags & 1) || pending || busy ? 0 : 1;
    uint8_t i = start, clear = 0;
    while (i < bound) {
        if (aperture_busy) { clear = 1; break; }
        ++i;
    }
    if (i == bound && !status && start) { i = 0; clear = 1; }
    return (jm_context_selection){i, (uint8_t)(bound ^ i), clear};
}

typedef struct {
    uint8_t context, permit;
    uint16_t target;
} jm_context_dispatch;

jm_context_dispatch jm_dispatch_context(uint8_t entry_context,
        uint8_t inhibit, uint8_t hi, uint8_t lo) {
    return (jm_context_dispatch){entry_context, !inhibit,
            inhibit ? 0 : (uint16_t)(((uint16_t)hi << 8) | lo)};
}

/* 3C3C..3C5B. Ordered writes; no bus access in this host projection. */
typedef struct { uint16_t address; uint8_t value; } jm_write;
uint8_t jm_cleanup_context(uint8_t saved, uint8_t notification,
                          uint8_t mask, jm_write out[9]) {
    out[0] = (jm_write){0xf6f4, 0x0f};
    out[1] = (jm_write){0xf6f5, 0};
    out[2] = (jm_write){0xf6f0, 0x8f};
    out[3] = (jm_write){0xf6f1, 0x8f};
    out[4] = (jm_write){0xfd1a, 0};
    out[5] = (jm_write){0xfd1b, 0};
    out[6] = (jm_write){0xfdff, 1};
    out[7] = (jm_write){0xfd81, 1};
    out[8] = (jm_write){0xe788, (uint8_t)(notification | mask)};
    return saved;
}
