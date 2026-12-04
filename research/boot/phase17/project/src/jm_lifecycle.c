#include "jm_lifecycle.h"
#define RD(a,v) do { if (jm_rd(bus,(uint16_t)(a),&(v))!=JM_OK) return JM_IO_ERROR; } while(0)
#define WR(a,v) do { if (jm_wr(bus,(uint16_t)(a),(uint8_t)(v))!=JM_OK) return JM_IO_ERROR; } while(0)
static int set_result(jm_bus *bus, jm_completion_projection *s, uint8_t code) {
    if (s->lun_40 < 15u) WR(0x3488u+s->lun_40,code);
    if (code) { s->state_41=3u; s->error_42=1u; }
    return JM_OK;
}
int jm_w2_map_status(jm_bus *bus,jm_completion_projection *s,uint8_t status,uint8_t error,uint8_t bit02) {
    uint8_t code;
    if (!jm_bus_valid(bus)||!s) return JM_BAD_ARGUMENT;
    code=jm_w2_status_code(status,error,bit02);
    return code?set_result(bus,s,code):JM_OK;
}
int jm_w2_completion_bookkeeping(jm_bus *bus,jm_completion_projection *s) {
    if (!jm_bus_valid(bus)||!s) return JM_BAD_ARGUMENT;
    if (!s->error_42 && set_result(bus,s,0)!=JM_OK) return JM_IO_ERROR;
    s->state_46=0;
    WR(0x3456u,0); WR(0x3508u,0);
    s->flag_14=0; s->flag_11=0; s->flag_16=0;
    s->cb_hi_54=0xdfu; s->cb_lo_55=0x5eu;
    return JM_OK;
}
int jm_w2_first_event_byte(jm_bus *bus,uint8_t *index) {
    uint8_t i,v;
    if (!jm_bus_valid(bus)||!index) return JM_BAD_ARGUMENT;
    for (i=0;i<4u;++i) { RD(0x4b00u+i,v); if (v) { *index=i; return JM_OK; } }
    *index=0xffu; return JM_OK;
}
int jm_w2_fis_gate(jm_bus *bus,jm_fis_projection *s) {
    uint8_t v;
    if (!jm_bus_valid(bus)||!s) return JM_BAD_ARGUMENT;
    RD(0x6313u,v);
    if (v==0x34u) { WR(0x4c06u,0); }
    else if (s->flag_7c) { WR(0x4c06u,1); RD(0x3415u,v); WR(0x3415u,v|4u); }
    else { RD(0x7e19u,v); if (v) return JM_OK; WR(0x4c06u,2); RD(0x3415u,v); WR(0x3415u,v|0x10u); }
    s->cb_hi_6c=0xd8u; s->cb_lo_6d=0x83u;
    return JM_OK;
}
static int read_ptr(jm_bus *bus,uint16_t *p) {
    uint8_t h,l;
    RD(0x3fe0u,h); RD(0x3fe1u,l); *p=(uint16_t)(((uint16_t)h<<8)|l); return JM_OK;
}
int jm_w2_release_guarded(jm_bus *bus,jm_irq_projection *s,uint8_t index) {
    uint16_t p;
    uint8_t v,mask;
    if (!jm_bus_valid(bus)||!s||index>=32u) return JM_BAD_ARGUMENT;
    p=(uint16_t)(JM_W2_RECORD_BASE+(uint16_t)index*JM_W2_RECORD_STRIDE);
    WR(0x3fe0u,p>>8); WR(0x3fe1u,p);
    RD(p,v); if (v!=3u) return JM_OK;
    WR(0x4b08u,index>>3); mask=(uint8_t)(1u<<(index&7u)); WR(0x4b09u,mask);
    RD(0x4b08u,v); RD(0x4b00u+v,v); if (v&mask) return JM_OK;
    if (read_ptr(bus,&p)!=JM_OK) return JM_IO_ERROR;
    WR(p,0); WR((uint16_t)(p+1u),0xffu);
    RD((uint16_t)(p+4u),v);
    if (v) {
        if (read_ptr(bus,&p)!=JM_OK) return JM_IO_ERROR;
        if (jm_w2_copy_xdata(bus,s,p,(uint16_t)(p+0x100u),8)!=JM_OK) return JM_IO_ERROR;
    }
    WR(0x78e5u,0x80u); return JM_OK;
}
