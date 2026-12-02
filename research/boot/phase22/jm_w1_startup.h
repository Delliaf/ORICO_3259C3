#ifndef JM_W1_STARTUP_H
#define JM_W1_STARTUP_H
#include "jm_w1_raid_ingress.h"
/* W1b0 accepted 622E configuration path and 93A5..93C3 initializer.
 * Direct-address bus includes IRAM and SFR; target adapter and original ABI
 * not linked yet. Valid entry: diagnostics gated by E7E4 != 0, hardware
 * observations supplied by actual adapter. No physical mapping claimed.
 * Return codes expose STOP boundaries, NOT original return semantics:
 * 0 main-loop entry; 1 config reject at 635C (original diagnostic/fatal path);
 * 2 pad check 849E; 3 pad check 84D4; 4 diagnostics enabled, unsupported scope.
 * Caller must not continue to dispatcher unless result == 0.
 * A nonzero FB20 is an original unbounded poll (not emulated by timeout).
 */
uint8_t jm_w1_start_main(void);
#endif
