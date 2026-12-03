#include "jm_rpm_policy23.h"
#define EMPTY 0u
#define PENDING 1u
#define CAPTURED 2u
#define PUBLISHED 3u
static uint16_t normalized(uint16_t w){return (w==1u || (w>=0x0401u && w<0xffffu))?w:0u;}
void jm_rpm_invalidate(jm_rpm_cache*c,uint8_t ctx){
    jm_rpm_slot *s;
    if(ctx>=2u)return;
    s=&c->slot[ctx];s->rpm=0;s->phase=EMPTY;
    if(s->generation!=UINT32_MAX)++s->generation;
}
void jm_rpm_invalidate_all(jm_rpm_cache*c){jm_rpm_invalidate(c,0);jm_rpm_invalidate(c,1);}
uint32_t jm_rpm_begin(jm_rpm_cache*c,uint8_t ctx){
    jm_rpm_slot*s;
    if(ctx>=2u)return 0;
    jm_rpm_invalidate(c,ctx);s=&c->slot[ctx];
    /* Saturation is fail-closed; never recycle a generation. */
    if(s->generation==UINT32_MAX)return 0;
    s->phase=PENDING;return s->generation;
}
uint8_t jm_rpm_capture(jm_rpm_cache*c,uint8_t ctx,uint32_t gen,uint8_t reported_owner,uint8_t fresh,uint8_t accepted,const uint8_t*p,uint16_t length){
    jm_rpm_slot*s;uint16_t header,w,i;uint8_t sum=0;
    if(ctx>=2u||!gen)return 0;
    s=&c->slot[ctx];if(s->generation!=gen||s->phase!=PENDING)return 0;
    /* Any failed event for the active attempt invalidates it. */
    if(reported_owner!=ctx||!fresh||!accepted||!p||length!=512u)goto fail;
    header=(uint16_t)p[4]|((uint16_t)p[5]<<8);
    if((p[0]&4u)||(header!=0x738cu&&header!=0xc837u))goto fail;
    /* ATA optional integrity word: if signature is present, validate checksum. */
    if(p[510]==0xa5u){for(i=0;i<512u;i++)sum=(uint8_t)(sum+p[i]);if(sum)goto fail;}
    w=(uint16_t)p[434]|((uint16_t)p[435]<<8);
    s->rpm=normalized(w);s->phase=CAPTURED;return 1;
fail:
    jm_rpm_invalidate(c,ctx);return 0;
}
uint8_t jm_rpm_publish(jm_rpm_cache*c,uint8_t ctx,uint32_t gen){
    jm_rpm_slot*s;if(ctx>=2u||!gen)return 0;s=&c->slot[ctx];
    if(s->generation!=gen||s->phase!=CAPTURED)return 0;
    s->phase=PUBLISHED;return 1;
}
void jm_rpm_fail(jm_rpm_cache*c,uint8_t ctx,uint32_t gen){if(ctx<2u&&gen&&c->slot[ctx].generation==gen)jm_rpm_invalidate(c,ctx);}
uint16_t jm_rpm_get(const jm_rpm_cache*c,uint8_t ctx,uint32_t gen){const jm_rpm_slot*s;if(ctx>=2u||!gen)return 0;s=&c->slot[ctx];return s->phase==PUBLISHED&&s->generation==gen?s->rpm:0;}
void jm_rpm_b1(const jm_rpm_cache*c,uint8_t mode,uint8_t ctx,uint32_t gen,uint8_t mapping_verified,uint8_t out[2]){
    uint16_t w=(mode==0x0eu&&mapping_verified)?jm_rpm_get(c,ctx,gen):0;
    out[0]=(uint8_t)(w>>8);out[1]=(uint8_t)w;
}
