/* Synthetic native test of pure planner. No vendor SFR/MMIO accesses. */
#include "jm_pointer.h"
volatile __data uint8_t jm_marker;
volatile __data uint32_t jm_cases;
static const uint16_t __code offsets[]={0,0x10,0x100,0xffff};
void jm_done(void) { for (;;) {} }
void main(void) {
    uint16_t i,base,expect;
    uint8_t w,o,b,rc,sp,erc;
    jm_pointer_plan p;
    jm_marker=0; jm_cases=0;
    for(i=0;i<256;i++) for(w=0;w<2;w++) for(o=0;o<4;o++) for(b=0;b<2;b++) {
        base=b?0xfff9:0x59f9;
        expect=w?(uint16_t)(base+offsets[o]):base;
        erc=JM_PTR_ACCESS;
        if(i==0){sp=JM_PTR_IRAM;expect&=255;}
        else if(i==1){sp=JM_PTR_XDATA;}
        else if(i==0xfe){sp=JM_PTR_PAGE_UNKNOWN;expect&=255;erc=JM_PTR_UNRESOLVED;}
        else if(w){sp=JM_PTR_NONE;expect=0;erc=JM_PTR_IGNORED_STORE;}
        else{sp=JM_PTR_CODE;}
        rc=jm_pointer_resolve((uint8_t)i,base,offsets[o],w,&p);
        if(rc!=erc || p.space!=sp || p.address!=expect){jm_marker=0xee;jm_done();}
        ++jm_cases;
    }
    if(jm_pointer_resolve(1,0,0,0,0)!=JM_PTR_BAD_ARGUMENT){jm_marker=0xef;jm_done();}
    jm_marker=0xa5;jm_done();
}
