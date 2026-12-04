#ifndef JM_W2_CPU_H
#define JM_W2_CPU_H
#include "w1_cpu.h"
/* Owner-local host reference only. Two fixed backing pairs are a tested
 * hypothesis (phase7 AB00/AB1C), not a physical SFR description. */
enum { W2_DPTR_SELECTOR_UNKNOWN=-20, W2_MOVX_RI_UNMODELED=-21 };
static inline unsigned w2_dp_base(const w1_cpu *s) { return 0x82u+2u*direct_get(s,0x86); }
static inline uint16_t w2_dp_get(const w1_cpu *s) { unsigned a=w2_dp_base(s);return (uint16_t)(direct_get(s,a)|((unsigned)direct_get(s,a+1)<<8)); }
static inline void w2_dp_put(w1_cpu *s,uint16_t v) { unsigned a=w2_dp_base(s);direct_put(s,a,(uint8_t)v);direct_put(s,a+1,(uint8_t)(v>>8)); }
int w2_step(w1_cpu *s);
#endif
