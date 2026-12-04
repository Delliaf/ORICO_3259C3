/* W1 host-only information response projections.
 * Inputs represent synthetic MMIO reads and stream outputs, not physical I/O. */
#include <stdint.h>
#include <stddef.h>

void jm_all_sata(uint8_t p[512], const uint8_t x[65536],
                 const uint8_t s[256], const uint8_t f2[16]) {
    for (unsigned i=0;i<4;++i) {
        uint8_t *r=p+16+80*i;
        for (unsigned j=0;j<4;++j) r[60+j]=f2[4*i+j];
        for (unsigned j=0;j<8;++j) r[64+j]=x[0xfd88+j];
        r[72]=x[0xfd56]?6:s[0xa1];
        r[73]=x[0xfd1b]?x[0xfd1a]:15;
        r[74]=x[0xfdf3];r[76]=s[0xed];r[75]=s[0xee];r[77]=s[0xef];
        r[78]=x[0xfdd4];r[79]=x[0xfdd5];
    }
    p[11]=0;
}
static void raid_common(uint8_t *r,const uint8_t *x,unsigned i) {
    for (unsigned j=0;j<4;++j) {
        r[j]=x[0xeabb+4*i-j];r[4+j]=x[0xea3a+4*i-j];
    }
    for (unsigned j=0;j<8;++j) r[8+j]=x[0xeb05+8*i+j];
}
void jm_all_raid(uint8_t p[512], const uint8_t x[65536],
                 const uint8_t s[256],const uint8_t cd[6]) {
    for (unsigned i=0;i<3;++i) {
        uint8_t *r=p+16+96*i;
        for (unsigned j=0;j<4;++j) r[60+j]=x[0xf74c+j];
        r[64]=x[0xf738]|((x[0xe7c8]&s[0xb6])?128:0);
        r[65]=x[0xf73a];r[66]=s[0xb9];
        r[67]=x[0xf75b]?x[0xf75a]:15;
        r[68]=s[0xc9];r[69]=s[0xca];r[70]=x[0xf740];
        r[76]=x[0xea44+2*i];r[77]=x[0xea43+2*i];
        r[78]=cd[2*i];r[79]=cd[2*i+1];
        raid_common(r+80,x,i);
    }
    p[11]=0;
}
/* 437D..4483, only the first portion of 02/02.
 * Context domain intentionally restricted by caller to 0..3. */
void jm_sata_detail_prefix(uint8_t p[512],const uint8_t x[65536],
                           const uint8_t s[256],const uint8_t f2[4]) {
    unsigned i=p[12];
    p[13]=x[0xfd1b]?x[0xfd1a]:15;
    p[14]=x[0xfdd4];p[15]=x[0xfdd5];
    for (unsigned j=0;j<4;++j) p[0x4c+j]=f2[j];
    for (unsigned j=0;j<8;++j) p[0x50+j]=x[0xec47+8*i+j];
    for (unsigned j=0;j<4;++j) {
        p[0x60+j]=x[0xfd10+j];p[0x64+j]=x[0xfd14+j];
        p[0x68+j]=x[0xfd18+j];p[0x6c+j]=x[0xfd02+j];
    }
    p[0x70]=x[0xfd56]||i>2?6:s[0xa1];
    p[0x71]=s[0xed];p[0x72]=s[0xee];p[0x73]=s[0xef];
}
/* 03/02. Caller supplies a validated fixture index 0..3 and record count
 * <=10, leaving the packet trailer untouched; this is NOT an original bound. */
void jm_raid_detail(uint8_t p[512],const uint8_t x[65536],
                    const uint8_t s[256],const uint8_t cd[2],
                    const uint8_t cb[6],const uint8_t cf[40],const uint8_t ce[40]) {
    unsigned i=p[12],n=s[0xca];
    p[13]=x[0xf75b]?x[0xf75a]:15;p[14]=cd[0];p[15]=cd[1];
    for (unsigned j=0;j<4;++j) p[0x4c+j]=x[0xf74c+j];
    if (i<3) p[0x50]=x[0xf738];
    if (x[0xe7c8]&s[0xb6]) p[0x50]|=128;
    if (i<3) {p[0x51]=x[0xf73a];p[0x52]=s[0xb9];}
    p[0x60]=s[0xc9];p[0x61]=s[0xca];p[0x62]=x[0xf740];
    p[0x66]=x[0xea44+2*i];p[0x67]=x[0xea43+2*i];
    p[0x69]=x[0xf7dc]&15;
    for (unsigned j=0;j<6;++j) p[0x6a+j]=cb[j];
    p[0x70]=x[0xf794];p[0x71]=x[0xf795];
    p[0x72]=x[0xeb21+2*i];p[0x73]=x[0xeb20+2*i];
    raid_common(p+0x80,x,i);
    for (unsigned k=0;k<n;++k) {
        uint8_t *r=p+0xb0+32*k;
        for (unsigned j=0;j<8;++j) r[j]=x[0xf780+j];
        for (unsigned j=0;j<4;++j) {r[8+j]=cf[4*k+j];r[12+j]=ce[4*k+j];}
    }
    p[11]=0;
}
/* 4483..467A: two logical sub-contexts; no transfer payload synthesized. */
void jm_sata_detail_tail(uint8_t p[512], const uint8_t x[65536]) {
    const unsigned i=p[12];
    const uint16_t src[8]={0xebe1,0xebe0,0xebdf,0xebde,0xec2a,0xec29,0xec28,0xec27};
    for (unsigned k=0;k<2;++k) {
        const unsigned j=2*i+k,off=0x90+0x80*k;
        for (unsigned t=0;t<4;++t) p[off+60+t]=x[0xfd88+4*k+t];
        p[off+65]=x[0xec10+j];
        p[off+66]=x[0xebcf+2*j];p[off+67]=x[0xebce + 2*j];
        p[off+68]=x[0xec72+2*j];p[off+69]=x[0xec71+2*j];
        for (unsigned t=0;t<8;++t) p[off+72+t]=x[src[t]+4*j];
    }
    p[11]=0;
}
