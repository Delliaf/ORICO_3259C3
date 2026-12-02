#ifndef JM_W1_EVENT_INGRESS_H
#define JM_W1_EVENT_INGRESS_H
#include "jm_w1_raid_ingress.h"
/* W1b0 logical CPU event bodies, NOT native interrupt ABI.
 * Gate E7E4 must be nonzero (logger is separately reconstructed by DIAG).
 * Queue cursor supplied from IRAM2C:2D; queue must be well formed.
 * Original interrupt prologue/epilogue, stack, bank selection and timing
 * remain the responsibility of a verified native wrapper.
 * SFR values are logical observations. Do not use on physical device. */
/* 6E58 IRQ0 body through RETI; preserves software queue publications,
 * D1/D2/D3 updates and relevant selector writes. */
void jm_w1_irq0_event(uint16_t cursor);
/* 9012 IRQ13 prefix (logical vector 0013), FC3B registration and optional
 * stop before first unimplemented subordinate handler. Return 0 means
 * no F7F0 / port event, body returns; 1=3572, 2/3/4=59D3 with
 * selector3/0/1 respectively. This is a boundary classifier, not an
 * original return value. Do not continue IRQ return on nonzero. */
uint8_t jm_w1_irq13_prefix(uint16_t cursor);
/* Original AC0F and A0FB continuation states. Return 0 waiting or
 * 1 next state published; no physical timer meaning. */
uint8_t jm_w1_initial_task(uint16_t current);
#endif
