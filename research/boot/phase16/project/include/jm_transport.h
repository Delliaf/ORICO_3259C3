#ifndef JM_TRANSPORT_H
#define JM_TRANSPORT_H
#include "jm_access.h"
/* Host projection of CPU state, NOT an IRAM overlay or target ABI. */
typedef struct {
    uint8_t ie, e8, guard_0b, saved_0a, saved_09, saved_6f;
} jm_irq_projection;
/* AB00: byte-stream copy (zero count means 256); sequential, not memmove.
 * On bus error stop immediately; no rollback or fabricated completion. */
int jm_w2_copy_xdata(jm_bus *bus,jm_irq_projection *s,uint16_t dst,uint16_t src,uint8_t count);
/* C27D and CC8E: staging/readback only; not ATA/USB completion.
 * On I/O error preserve the incomplete guard state for diagnosis. */
int jm_w2_fis_stage(jm_bus *bus,jm_irq_projection *s);
int jm_w2_fis_snapshot(jm_bus *bus,jm_irq_projection *s);
#endif
