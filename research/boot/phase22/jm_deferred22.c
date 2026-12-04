/* Host-only W1 service state projections. No hardware backend. */
#include <stdint.h>
typedef struct { uint16_t next; uint8_t status, scheduled; } jm_decision;
/* Entry gates A340/A51C. status=4 is common AC84, scheduled=0
 * without status is a deferred retry, not a successful command. */
jm_decision jm_ata_service_gate(uint8_t path,uint8_t first,uint8_t second,uint8_t busy) {
    if ((path==0 && (first || !second)) || (path==1 && (!first || !second)))
        return (jm_decision){0,4,0};
    if (busy) return (jm_decision){0,0,0};
    return (jm_decision){path==0?0x74dc:0x6f4b,0,1};
}
jm_decision jm_raid_parameter_gate(uint8_t variant,uint8_t busy) {
    if (busy) return (jm_decision){0,0,0};
    return (jm_decision){variant==0?0x703a:0,0,1};
}
/* 926B: packet-to-internal-block setup. 8-bit selector arithmetic
 * is intentional; not proof of a supported physical context. */
typedef struct { uint16_t from,to,flag; uint8_t index; } jm_copy_setup;
jm_copy_setup jm_sata_param_setup(uint16_t base,uint8_t context,uint8_t sub) {
    uint8_t index=(uint8_t)(2u*context)|sub;
    return (jm_copy_setup){(uint16_t)(base+16),(uint16_t)(0xe5a4u+60u*index),
                          (uint16_t)(0xec10u+index),index};
}
/* 76A6/73F4 local completion discriminator. 0=pending/other,
 * 1=common failure, 2=readback. */
uint8_t jm_completion_kind(uint8_t path,uint16_t token) {
    if (path==0) return token==0xad99?1:token==0xadab?2:0;
    return token==0xada9?1:token==0xada8?2:0;
}
/* Readback only: hardware transfers, queue teardown and completion status
 * not included. x is a synthetic ten-byte taskfile snapshot. */
void jm_ata_readback(uint8_t p[512], const uint8_t x[10], uint8_t status,uint8_t final) {
    p[0x11]=status;
    for (unsigned i=0;i<9;++i) p[0x14+i]=x[i];
    p[0x1f]=final;
}
