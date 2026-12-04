#ifndef JM_LIFECYCLE_H
#define JM_LIFECYCLE_H
#include "jm_transport.h"
/* W2 CPU A178: internal result code only. Zero means no newly mapped error,
 * NOT ATA success, SCSI GOOD, or a completed/durable operation. */
uint8_t jm_w2_status_code(uint8_t status, uint8_t error, uint8_t bit02);
/* Software-state projection; no absolute IRAM overlay or original ABI claim. */
typedef struct {
    uint8_t lun_40, state_41, error_42, state_46;
    uint8_t flag_14, flag_11, flag_16, cb_hi_54, cb_lo_55;
} jm_completion_projection;
typedef struct { uint8_t flag_7c, cb_hi_6c, cb_lo_6d; } jm_fis_projection;
/* A178/CCAC and D16B/DC01: local bookkeeping only. */
int jm_w2_map_status(jm_bus *bus, jm_completion_projection *s,
                     uint8_t status, uint8_t error, uint8_t bit02);
int jm_w2_completion_bookkeeping(jm_bus *bus, jm_completion_projection *s);
/* C685: first nonzero shadow byte, FF if none. Result not written on bus failure. */
int jm_w2_first_event_byte(jm_bus *bus, uint8_t *index);
/* B781: status of FIS gate, not ATA command success. */
int jm_w2_fis_gate(jm_bus *bus, jm_fis_projection *s);
/* 77E0..7855: bounded primary release if state3 and no event bit.
 * Does not consume event mask, does not clear secondary, does not send GOOD.
 * index is restricted to 0..31; pointer derived from index as in caller.
 * On bus failure stop; prior operations are not rolled back. */
int jm_w2_release_guarded(jm_bus *bus, jm_irq_projection *s, uint8_t index);
#endif
