#ifndef JM_MODELS_H
#define JM_MODELS_H
#include "jm_access.h"
/* Independent C projections; not original machine register ABI drop-ins. */
int jm_w1_pad_update(jm_bus *bus);
int jm_w1_b0_mask_clear(jm_bus *bus,uint8_t selector);
int jm_w2_record_init(jm_bus *bus);
/* Software IRAM/bit projection of helper D912, not an absolute IRAM overlay. */
typedef struct { uint8_t gate_1a,flag_1b,scratch_3c_3f[4]; } jm_claim_state;
/* Original fragment 6DBB..6E54, including D912. No claim of safe scheduling.
 * Does not check alternate occupancy because original fragment does not.
 * An I/O error stops further operations; earlier writes are not rolled back. */
int jm_w2_claim_original_fragment(jm_bus *bus,jm_claim_state *state);
uint8_t jm_w2_pointer_space(uint8_t kind,uint8_t writing);
uint16_t jm_w2_pointer_addr(uint8_t kind,uint16_t base,uint16_t offset,uint8_t writing);
#endif
