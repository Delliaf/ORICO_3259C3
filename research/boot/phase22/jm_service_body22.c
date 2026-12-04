/* Host-only semantic projections of service protocol. No hardware backend. */
#include <stdint.h>
typedef struct { uint16_t address; uint8_t value; } jm_write;
typedef struct { uint8_t n; jm_write w[12]; } jm_writes;

/* 6DC7..6E0A/6E1E. This is a gate on externally supplied observations,
 * not a CRC model; F2/F3 and the physical FE register are opaque. */
uint8_t jm_integrity_gate(uint8_t fcf8,uint8_t fcfc,uint8_t fe) {
    return !fcf8 && !fcfc && !!fe;
}

/* 82A6..8310. FB is supplied as a stream, not computed. */
jm_writes jm_finish_response(uint16_t base,uint8_t state,const uint8_t fb[4]) {
    jm_writes r={0,{{0,0}}};
    r.w[r.n++]=(jm_write){0xfc84,0xfc};
    r.w[r.n++]=(jm_write){0xfc85,1};
    for (unsigned i=0;i<4;++i)
        r.w[r.n++]=(jm_write){(uint16_t)(base+508+i),fb[i]};
    if (state==1) {
        r.w[r.n++]=(jm_write){0xfc84,3};
        r.w[r.n++]=(jm_write){0xfc85,2};
        r.w[r.n++]=(jm_write){0xe799,0};
    } else if (state==2) {
        r.w[r.n++]=(jm_write){0xe798,0};
    }
    r.w[r.n++]=(jm_write){0xe787,0};
    return r;
}

/* 01/01, accepted config pointer mapping at 62F1..635B. Pure input/output
 * arrays, all external addresses are logical XDATA. */
void jm_chip_info(uint8_t p[512], const uint8_t *x) {
    for (unsigned i=0;i<4;++i) p[12+i]=x[0xe9f3-i];
    p[16]=x[0xfbff]; p[17]&=0xf7; p[19]=x[0xfc03];
    for (unsigned i=0;i<4;++i) p[20+i]=x[0xfa44+i];
    p[24]=x[0xf720]&3; p[25]=x[0xf721];
    for (unsigned i=0;i<6;++i) p[26+i]=x[0xf722+i];
    for (unsigned i=0;i<32;++i) {
        p[32+i]=x[0xe8e0+i];p[64+i]=x[0xe900+i];
    }
    for (unsigned i=0;i<8;++i) p[160+i]=x[0xe7cb+i];
    p[168]=x[0xe9f7];p[169]=x[0xe9f6];
    for (unsigned i=0;i<4;++i) p[172+i]=x[0xe8d8+i];
    p[11]=0;
}
void jm_set_trailer_tags(const uint8_t p[512],uint8_t out[2]) {
    out[0]=p[12];out[1]=p[13];
}
void jm_clear_event_masks(const uint8_t p[512],uint8_t events[10]) {
    for (unsigned i=0;i<10;++i) events[i]&=(uint8_t)~p[16+i];
}
uint8_t jm_info_byte(uint8_t value) {return value;}
/* 01/04 local one-byte copy decision, no device access. */
uint8_t jm_register_copy(uint8_t *packet_byte,uint8_t *synthetic_byte,uint8_t direction) {
    if (direction) *synthetic_byte=*packet_byte;
    else *packet_byte=*synthetic_byte;
    return 0;
}
