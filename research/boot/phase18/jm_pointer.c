#include "jm_pointer.h"
uint8_t jm_pointer_resolve(uint8_t kind,uint16_t base,uint16_t offset,uint8_t writing,jm_pointer_plan *plan) {
    uint16_t address;
    if (!plan) return JM_PTR_BAD_ARGUMENT;
    address=writing?(uint16_t)(base+offset):base;
    switch (kind) {
    case 0:
        plan->space=JM_PTR_IRAM; plan->address=(uint8_t)address; return JM_PTR_ACCESS;
    case 1:
        plan->space=JM_PTR_XDATA; plan->address=address; return JM_PTR_ACCESS;
    case 0xfe:
        plan->space=JM_PTR_PAGE_UNKNOWN; plan->address=(uint8_t)address; return JM_PTR_UNRESOLVED;
    default:
        if (writing) {
            plan->space=JM_PTR_NONE; plan->address=0; return JM_PTR_IGNORED_STORE;
        }
        plan->space=JM_PTR_CODE; plan->address=base; return JM_PTR_ACCESS;
    }
}
#ifndef __SDCC_mcs51
uint8_t jm_pointer_transfer(uint8_t kind,uint16_t base,uint16_t offset,uint8_t writing,
                           uint8_t *value,void *ctx,jm_pointer_read_fn rd,jm_pointer_write_fn wr) {
    jm_pointer_plan plan;
    uint8_t rc=jm_pointer_resolve(kind,base,offset,writing,&plan), tmp;
    if(rc!=JM_PTR_ACCESS) return rc;
    if(!value) return JM_PTR_BAD_ARGUMENT;
    if(writing) {
        if(!wr) return JM_PTR_BAD_ARGUMENT;
        return wr(ctx,plan.space,plan.address,*value)?JM_PTR_IO_ERROR:JM_PTR_ACCESS;
    }
    if(!rd) return JM_PTR_BAD_ARGUMENT;
    if(rd(ctx,plan.space,plan.address,&tmp)) return JM_PTR_IO_ERROR;
    *value=tmp;
    return JM_PTR_ACCESS;
}
#endif
