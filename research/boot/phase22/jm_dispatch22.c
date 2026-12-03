/* Independent host-only projections. No hardware backend. */
#include <stdint.h>
#include <stddef.h>

uint16_t jm_switch_select(uint8_t key, const uint8_t *keys,
                          const uint16_t *targets, size_t count,
                          uint16_t otherwise) {
    for (size_t i = 0; i < count; ++i)
        if (keys[i] == key) return targets[i];
    return otherwise;
}

/* 1722: only entry-to-schedule/reject projection, not ATA execution. */
uint16_t jm_write_gate(uint8_t count, uint8_t count_hi, uint8_t opcode) {
    return count == 1 && (!count_hi || opcode == 0x30 ||
          opcode == 0x31 || opcode == 0x39) ? 0x7b8a : 0x17f1;
}

/* 6294..62F1: candidate configuration acceptance, not authorization. */
uint8_t jm_config_gate(uint8_t enabled, const uint8_t signature[4],
                       uint8_t actual, uint8_t selector) {
    return enabled && signature[0] == 0x19 && signature[1] == 0x7b &&
           signature[2] == 0x05 && signature[3] == 0x62 &&
           actual == (selector & 3);
}

/* 7B8A..7C4D: next-state projection only, no success or durable write claim.
 * Zero means no new callback assignment; FFFF means reach AD30 error path.
 */
uint16_t jm_next_write(uint8_t a4, uint8_t a9, uint8_t flags,
                       uint8_t active, uint8_t b9, uint8_t stage) {
    if (a4 || a9) return 0xffff;
    if (flags & 0x10) {
        if (active) return 0x9794;
        return flags & 0x40 ? 0x8c8b : 0x906b;
    }
    if (active) return 0;
    if (b9 && !stage) return 0x9c05;
    return flags & 0x40 ? 0x8c8b : 0x7e77;
}
