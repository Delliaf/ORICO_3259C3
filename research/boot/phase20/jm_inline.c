#include "jm_inline.h"
static uint16_t be16(const uint8_t *p) { return (uint16_t)(((uint16_t)p[0]<<8)|p[1]); }
uint8_t jm_inline_lookup(const uint8_t *table,size_t len,uint8_t width,uint16_t key,uint16_t *target) {
    size_t i=0;uint16_t dest,k,selected=0;uint8_t matched=0;
    if (!table || !target || (width!=1 && width!=2) || (width==1 && key>255)) return JM_INLINE_BAD_ARGUMENT;
    /* Validate the entire table before exposing a target even if a key matches.
     * This is intentionally stricter than original unbounded runtime lookup. */
    while(i<len) {
        if(len-i<2) return JM_INLINE_TRUNCATED;
        dest=be16(table+i);i+=2;
        if(dest==0) {
            if(len-i<2) return JM_INLINE_TRUNCATED;
            *target=matched?selected:be16(table+i);return JM_INLINE_OK;
        }
        if(len-i<width) return JM_INLINE_TRUNCATED;
        k=width==1?table[i]:be16(table+i);i+=width;
        if(!matched && k==key) { matched=1;selected=dest; }
    }
    return JM_INLINE_UNTERMINATED;
}
#ifndef __SDCC_mcs51
uint8_t jm_inline_copy4(const uint8_t *bytes,size_t len,uint16_t dst,void *ctx,jm_inline_store write) {
    uint8_t i;
    if(!bytes||!write) return JM_INLINE_BAD_ARGUMENT;
    if(len<4) return JM_INLINE_TRUNCATED;
    for(i=0;i<4;i++) if(write(ctx,(uint16_t)(dst+i),bytes[i])) return JM_INLINE_IO;
    return JM_INLINE_OK;
}
#endif
