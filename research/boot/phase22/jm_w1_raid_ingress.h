#ifndef JM_W1_RAID_INGRESS_H
#define JM_W1_RAID_INGRESS_H
#include <stdint.h>
/* Ordered logical address-space access. Implementations are required at link
 * time; these are not permissive stubs. SFR numbers are logical, not pad names.
 * No host-sized RAM or trace arrays in the firmware module.
 * The native adapter, exact original calling convention and IRQ/stack
 * constraints are not yet established. Only tested bounded domains apply. */
uint8_t jm_xread(uint16_t address);
void jm_xwrite(uint16_t address,uint8_t value);
uint8_t jm_sread(uint8_t address);
void jm_swrite(uint8_t address,uint8_t value);
/* Return: 0 pending, 1 rejected (local status written), 2 enqueued.
 * Caller must route rejection to shared response finalizer 8272.
 * root is current ring cursor, source/tail are original configuration
 * pointer values. fill/tail-enable are current SFR92 and bit84. */
uint8_t jm_w1_create_raid(uint16_t packet,uint16_t root,uint16_t source,uint16_t tail,uint8_t fill,uint8_t tail_enable);
/* 7218: ctx 0..2, bounded 0..8 slots. Returns the local validity flag,
 * publishes count at EB61. Hardware selector-dependent reads remain live. */
uint8_t jm_w1_collect_raid_members(uint8_t ctx);
/* 703A: ctx carried by packet+12, caller uses the same continuation
 * contract as create. Rejected route sets C6 as observed. */
uint8_t jm_w1_modify_raid(uint16_t packet,uint16_t root);
#endif
