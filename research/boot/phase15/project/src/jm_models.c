#include "jm_models.h"
#define RD(a,v) do { if (jm_rd(bus,(uint16_t)(a),&(v))!=JM_OK) return JM_IO_ERROR; } while(0)
#define WR(a,v) do { if (jm_wr(bus,(uint16_t)(a),(uint8_t)(v))!=JM_OK) return JM_IO_ERROR; } while(0)
/* A480 b0: preserve short circuit and access order, no inferred pad polarity. */
int jm_w1_pad_update(jm_bus *bus) {
    uint8_t v;
    if (!jm_bus_valid(bus)) return JM_BAD_ARGUMENT;
    RD(JM_W1_PAD_GATE_F19F,v);
    if (v) {
        RD(JM_W1_PAD_INPUT_F211,v);
        if (!v) RD(JM_W1_PAD_INPUT_F311,v);
        WR(JM_W1_PAD_CFG_FA0D,v?0x18u:0x08u);
        WR(JM_W1_PAD_GATE_F19F,0x0au);
    }
    return JM_OK;
}
/* 9CBF..9CCA b0 only, not the whole caller or physical reset. */
int jm_w1_b0_mask_clear(jm_bus *bus,uint8_t selector) {
    uint8_t mask;
    if (!jm_bus_valid(bus)) return JM_BAD_ARGUMENT;
    RD(JM_W1_B0_MASK_FCD8,mask);
    WR(JM_W1_B0_MASK_FCD8,mask&(uint8_t)~selector);
    return JM_OK;
}
static uint16_t slot(uint8_t index) {
    return (uint16_t)(JM_W2_RECORD_BASE+JM_W2_RECORD_STRIDE*(uint16_t)index);
}
static int read_ptr(jm_bus *bus,uint16_t *p) {
    uint8_t hi,lo;
    RD(JM_W2_RECORD_PTR,hi);RD(JM_W2_RECORD_PTR+1u,lo);
    *p=(uint16_t)(((uint16_t)hi<<8)|lo);
    return JM_OK;
}
static int write_ptr(jm_bus *bus,uint16_t p) {
    WR(JM_W2_RECORD_PTR,p>>8);WR(JM_W2_RECORD_PTR+1u,p);
    return JM_OK;
}
/* B10B: three writes per record; unknown bytes intentionally preserved. */
int jm_w2_record_init(jm_bus *bus) {
    uint8_t i;uint16_t p;
    if (!jm_bus_valid(bus)) return JM_BAD_ARGUMENT;
    for (i=0;i<JM_W2_RECORD_COUNT;++i) {
        p=slot(i);WR(p,0);WR(p+1u,0xffu);WR(p+4u,0);
    }
    WR(JM_W2_RECORD_INIT_4B07,0xffu);return JM_OK;
}
int jm_w2_claim_original_fragment(jm_bus *bus,jm_claim_state *state) {
    uint8_t raw,v,hi,lo;uint16_t primary,p;
    if (!jm_bus_valid(bus)||!state) return JM_BAD_ARGUMENT;
    RD(JM_W2_INDEX_7808,raw);primary=slot(raw&JM_W2_INDEX_MASK);
    if (write_ptr(bus,primary)!=JM_OK) return JM_IO_ERROR;
    RD(primary,v);
    if (v) {
        /* Original reads back pointer before marking primary. */
        if (read_ptr(bus,&p)!=JM_OK) return JM_IO_ERROR;
        WR((uint16_t)(p+4u),1);
        if (write_ptr(bus,(uint16_t)(primary+JM_W2_ALT_DELTA))!=JM_OK) return JM_IO_ERROR;
    }
    if (read_ptr(bus,&p)!=JM_OK) return JM_IO_ERROR;
    WR(p,JM_W2_STATE_ALLOCATED);
    RD(JM_W2_CONTEXT_7806,v);WR((uint16_t)(p+1u),v);
    /* Original reads pointer a second time before the remaining writes. */
    if (read_ptr(bus,&p)!=JM_OK) return JM_IO_ERROR;
    WR((uint16_t)(p+4u),0);
    RD(JM_W2_BYTE_780F,hi);RD(JM_W2_BYTE_780E,lo);
    WR((uint16_t)(p+2u),hi);WR((uint16_t)(p+3u),lo);
    if (state->gate_1a) {
        state->flag_1b=1;
        state->scratch_3c_3f[3]=0;state->scratch_3c_3f[2]=0;
        state->scratch_3c_3f[1]=0;state->scratch_3c_3f[0]=0;
    }
    return JM_OK;
}
/* 59F7/5A10: plan only. FE reports unresolved page, never executes MOVX @Ri.
 * For stores to other types >1, original helper returns without writing. */
uint8_t jm_w2_pointer_space(uint8_t kind,uint8_t writing) {
    if (kind==JM_PTR_TYPE_IRAM) return JM_IRAM;
    if (kind==JM_PTR_TYPE_XDATA) return JM_XDATA;
    if (kind==JM_PTR_TYPE_PDATA) return JM_PDATA_UNRESOLVED;
    return writing?JM_NO_WRITE:JM_CODE;
}
uint16_t jm_w2_pointer_addr(uint8_t kind,uint16_t base,uint16_t offset,uint8_t writing) {
    uint8_t space=jm_w2_pointer_space(kind,writing);
    uint16_t p=writing?(uint16_t)(base+offset):base;
    if (space==JM_IRAM||space==JM_PDATA_UNRESOLVED) return (uint8_t)p;
    return space==JM_NO_WRITE?0:p;
}
