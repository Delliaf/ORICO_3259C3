#ifndef JM_POINTER_H
#define JM_POINTER_H
#include <stdint.h>
/* W2 59F7/5A10 high-level projection, not a binary-compatible ABI.
 * Values match observed type tags; space IDs are project-local, not MMIO.
 * Never infer page from the high byte of base or DPTR. */
enum jm_pointer_space_id { JM_PTR_IRAM=0, JM_PTR_XDATA=1, JM_PTR_CODE=2, JM_PTR_PAGE_UNKNOWN=3, JM_PTR_NONE=4 };
enum jm_pointer_result { JM_PTR_ACCESS=0, JM_PTR_UNRESOLVED=1, JM_PTR_IGNORED_STORE=2, JM_PTR_BAD_ARGUMENT=3, JM_PTR_IO_ERROR=4 };
typedef struct { uint16_t address; uint8_t space; } jm_pointer_plan;
uint8_t jm_pointer_resolve(uint8_t kind,uint16_t base,uint16_t offset,uint8_t writing,jm_pointer_plan *plan);
#ifndef __SDCC_mcs51
/* Explicit host/simulator bus only. Original MOVC and MOVX effects are not
 * interchangeable. No callback on unknown-page or ignored CODE store. */
typedef int (*jm_pointer_read_fn)(void *,uint8_t,uint16_t,uint8_t *);
typedef int (*jm_pointer_write_fn)(void *,uint8_t,uint16_t,uint8_t);
uint8_t jm_pointer_transfer(uint8_t kind,uint16_t base,uint16_t offset,uint8_t writing,
                           uint8_t *value,void *ctx,jm_pointer_read_fn rd,jm_pointer_write_fn wr);
#endif
#endif
