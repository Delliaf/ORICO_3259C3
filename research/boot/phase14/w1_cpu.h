#ifndef W1_CPU_H
#define W1_CPU_H
#include <stddef.h>
#include <stdint.h>
/* Host-only instruction model. Flat DPTR, synthetic SFR, explicit XDATA bus.
 * No implicit hardware accesses. CODE is supplied by the owner at runtime. */
enum { W1_OK=0, W1_UNMAPPED=-1, W1_NO_BUS=-2, W1_BUS_FAULT=-3,
       W1_CODE_RANGE=-4, W1_DIV_ZERO=-5, W1_RETI_BOUNDARY=-6, W1_BAD_BANK=-7 };
typedef int (*w1_xread_fn)(void *,uint16_t,uint8_t *);
typedef int (*w1_xwrite_fn)(void *,uint16_t,uint8_t);
typedef struct {
    uint8_t iram[256], sfr[128];
    uint16_t pc;
    const uint8_t *code;
    size_t code_size;
    void *ctx;
    w1_xread_fn xread;
    w1_xwrite_fn xwrite;
} w1_cpu;
static inline uint8_t direct_get(const w1_cpu *s,unsigned a) { return a<128?s->iram[a]:s->sfr[a-128]; }
static inline void direct_put(w1_cpu *s,unsigned a,uint8_t v) { if(a<128)s->iram[a]=v;else s->sfr[a-128]=v; }
static inline unsigned rn_addr(const w1_cpu *s,unsigned n) { return (direct_get(s,0xd0)&0x18)+n; }
static inline uint8_t rn_get(const w1_cpu *s,unsigned n) { return s->iram[rn_addr(s,n)]; }
static inline void rn_put(w1_cpu *s,unsigned n,uint8_t v) { s->iram[rn_addr(s,n)]=v; }
static inline uint8_t ri_get(const w1_cpu *s,unsigned n) { return s->iram[rn_get(s,n)]; }
static inline void ri_put(w1_cpu *s,unsigned n,uint8_t v) { s->iram[rn_get(s,n)]=v; }
static inline unsigned bit_byte(unsigned n) { return n<128?0x20+n/8:n&0xf8; }
static inline unsigned bit_get(const w1_cpu *s,unsigned n) { return (direct_get(s,bit_byte(n))>>(n&7))&1; }
static inline void bit_put(w1_cpu *s,unsigned n,unsigned v) {
    unsigned a=bit_byte(n),m=1u<<(n&7);direct_put(s,a,(uint8_t)((direct_get(s,a)&~m)|(v?m:0)));
}
static inline uint16_t dp_get(const w1_cpu *s) { return (uint16_t)(direct_get(s,0x82)|((unsigned)direct_get(s,0x83)<<8)); }
static inline void dp_put(w1_cpu *s,uint16_t v) { direct_put(s,0x82,(uint8_t)v);direct_put(s,0x83,(uint8_t)(v>>8)); }
static inline void push(w1_cpu *s,uint8_t v) { uint8_t sp=(uint8_t)(direct_get(s,0x81)+1);direct_put(s,0x81,sp);s->iram[sp]=v; }
static inline uint8_t pop(w1_cpu *s) { uint8_t sp=direct_get(s,0x81),v=s->iram[sp];direct_put(s,0x81,(uint8_t)(sp-1));return v; }
static inline void push_pc(w1_cpu *s,uint16_t p) { push(s,(uint8_t)p);push(s,(uint8_t)(p>>8)); }
static inline uint16_t pop_pc(w1_cpu *s) { unsigned h=pop(s);return (uint16_t)((h<<8)|pop(s)); }
static inline void parity(w1_cpu *s) { uint8_t a=direct_get(s,0xe0);a^=a>>4;a^=a>>2;a^=a>>1;bit_put(s,0xd0,a&1); }
static inline void alu(w1_cpu *s,uint8_t b,unsigned carry,unsigned sub) {
    unsigned a=direct_get(s,0xe0);unsigned n=sub?a-b-carry:a+b+carry;
    uint8_t r=(uint8_t)n;
    bit_put(s,0xd7,sub?a<b+carry:n>255);
    bit_put(s,0xd6,sub?(a&15)<(b&15)+carry:(a&15)+(b&15)+carry>15);
    bit_put(s,0xd2,sub?(((a^b)&(a^r)&128)!=0):(((~(a^b))&(a^r)&128)!=0));
    direct_put(s,0xe0,r);
}
int w1_step(w1_cpu *s,unsigned bank);
#endif
