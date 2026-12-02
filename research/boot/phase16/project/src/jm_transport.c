#include "jm_transport.h"
#define RD(a,v) do { if (jm_rd(bus,(uint16_t)(a),&(v))!=JM_OK) return JM_IO_ERROR; } while(0)
#define WR(a,v) do { if (jm_wr(bus,(uint16_t)(a),(uint8_t)(v))!=JM_OK) return JM_IO_ERROR; } while(0)
/* Observed D4B3/DC55 and D724; do not assume reentrant locking. */
static void enter(jm_irq_projection *s) {
    if (!s->guard_0b) {
        s->guard_0b=1;
        s->saved_0a=s->ie&1u;
        s->saved_09=(s->ie>>7)&1u;
        s->saved_6f=s->e8;
        s->e8=2;
        s->ie&=0x7eu;
    }
}
static void leave(jm_irq_projection *s) {
    if (s->guard_0b) {
        s->ie=(uint8_t)((s->ie&0x7eu)|(s->saved_0a&1u)|((s->saved_09&1u)<<7));
        s->e8=s->saved_6f;
        s->guard_0b=0;
    }
}
int jm_w2_copy_xdata(jm_bus *bus,jm_irq_projection *s,uint16_t dst,uint16_t src,uint8_t count) {
    uint16_t n=count?count:256u;
    uint8_t v,ea;
    if (!jm_bus_valid(bus)||!s) return JM_BAD_ARGUMENT;
    ea=s->ie&0x80u;
    s->ie&=0x7fu;
    do { RD(src,v); WR(dst,v); ++src; ++dst; } while (--n);
    s->ie=(uint8_t)((s->ie&0x7fu)|ea);
    return JM_OK;
}
int jm_w2_fis_stage(jm_bus *bus,jm_irq_projection *s) {
    uint8_t port;
    if (!jm_bus_valid(bus)||!s) return JM_BAD_ARGUMENT;
    enter(s);
    WR(0x7018u,0x21u);
    if (jm_w2_copy_xdata(bus,s,0x6300u,0x342cu,12)!=JM_OK) return JM_IO_ERROR;
    WR(0x6310u,8u); WR(0x6311u,0u);
    RD(0x3513u,port); WR(0x6312u,port); WR(0x6313u,0x27u);
    leave(s);
    return JM_OK;
}
int jm_w2_fis_snapshot(jm_bus *bus,jm_irq_projection *s) {
    uint8_t port,i;
    if (!jm_bus_valid(bus)||!s) return JM_BAD_ARGUMENT;
    enter(s);
    if (jm_w2_copy_xdata(bus,s,0x342cu,0x6300u,16)!=JM_OK) return JM_IO_ERROR;
    RD(0x6312u,port); WR(0x343cu,port);
    for (i=0;i<19;++i) WR(0x6300u+i,0);
    WR(0x7018u,0x21u);
    leave(s);
    return JM_OK;
}
