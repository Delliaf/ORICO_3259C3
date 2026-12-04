#ifndef JM_RPM_POLICY23_H
#define JM_RPM_POLICY23_H
#include <stdint.h>
/* Experimental logical contract, NOT an allocated firmware RAM layout.
 * Initialize once at a quiescent power-on; subsequent resets invalidate slots.
 * All operations require serialized ownership; no atomicity claim for 8051. */
typedef struct { uint32_t generation; uint16_t rpm; uint8_t phase; } jm_rpm_slot;
typedef struct { jm_rpm_slot slot[2]; } jm_rpm_cache;
uint32_t jm_rpm_begin(jm_rpm_cache *c, uint8_t ctx);
void jm_rpm_invalidate(jm_rpm_cache *c, uint8_t ctx);
void jm_rpm_invalidate_all(jm_rpm_cache *c);
uint8_t jm_rpm_capture(jm_rpm_cache *c, uint8_t ctx, uint32_t gen, uint8_t reported_owner, uint8_t fresh, uint8_t accepted, const uint8_t *identify, uint16_t length);
uint8_t jm_rpm_publish(jm_rpm_cache *c, uint8_t ctx, uint32_t gen);
void jm_rpm_fail(jm_rpm_cache *c, uint8_t ctx, uint32_t gen);
uint16_t jm_rpm_get(const jm_rpm_cache *c, uint8_t ctx, uint32_t gen);
/* mapping_verified is an external obligation, not established by this module.
 * Only single-device mode0E is supported; aggregate modes return unknown. */
void jm_rpm_b1(const jm_rpm_cache *c, uint8_t mode, uint8_t ctx, uint32_t gen, uint8_t mapping_verified, uint8_t out[2]);
#endif
