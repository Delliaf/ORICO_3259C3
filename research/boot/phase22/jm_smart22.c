/* Independent host-only projections, no hardware backend. */
#include <stdint.h>
#include <stddef.h>

typedef struct { uint16_t exit_pc, callback; uint8_t count; uint16_t address[2]; uint8_t value[2]; } jm_smart_result;
jm_smart_result jm_smart_gate(uint8_t mid, uint8_t high, uint8_t feature, uint8_t flags) {
    jm_smart_result r = {0x17f1,0,0,{0,0},{0,0}};
    if (mid != 0x4f || high != 0xc2) return r;
    switch (feature) {
    case 0xd0: case 0xd1:
        r.exit_pc=0x1784; r.callback=0x88be; r.count=1;
        r.address[0]=0xf7d2; r.value[0]=0xf0; break;
    case 0xd2: r.exit_pc=0x17ec; break;
    case 0xd8: case 0xd9:
        r.exit_pc=0x17e7; r.count=1; r.address[0]=0xf7d0;
        r.value[0]=feature==0xd8 ? flags|1 : flags&0xfe; break;
    case 0xda:
        r.exit_pc=0x17e7; r.count=2; r.address[0]=0xf768;
        r.address[1]=0xf76a; r.value[0]=0xf4; r.value[1]=0x2c; break;
    default: break;
    }
    return r;
}
uint8_t jm_sector_checksum(const uint8_t bytes[511]) {
    uint8_t sum=0;
    for (size_t i=0;i<511;++i) sum=(uint8_t)(sum+bytes[i]);
    return (uint8_t)(0u-sum);
}
/* IRQ selection order only, not the called SATA event bodies. */
size_t jm_irq_contexts(uint8_t bank, uint8_t f0, uint8_t f1, uint8_t f2, uint8_t f3, uint8_t out[3]) {
    size_t n=0;
    if (!bank && f3) out[n++]=3;
    if (f0) out[n++]=0;
    if (f1) out[n++]=1;
    if (bank && f2) out[n++]=2;
    return n;
}
