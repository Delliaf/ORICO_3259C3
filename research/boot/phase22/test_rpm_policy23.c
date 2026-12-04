#include "jm_rpm_policy23.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>
static void frame(uint8_t*p,uint16_t w,uint8_t trim){memset(p,0,512);p[0]=0x40;p[4]=0x8c;p[5]=0x73;p[338]=trim;p[434]=(uint8_t)w;p[435]=(uint8_t)(w>>8);}
int main(void){
    jm_rpm_cache c={0};uint8_t p[512],out[2];uint32_t g,h,n=0;uint16_t w;unsigned ctx,trim,i,f;
    for(ctx=0;ctx<2;ctx++)for(trim=0;trim<2;trim++)for(i=0;i<65536;i++){
        w=(uint16_t)i;frame(p,w,(uint8_t)trim);g=jm_rpm_begin(&c,(uint8_t)ctx);assert(g);
        assert(jm_rpm_get(&c,(uint8_t)ctx,g)==0);assert(jm_rpm_capture(&c,(uint8_t)ctx,g,(uint8_t)ctx,1,1,p,512));
        assert(jm_rpm_get(&c,(uint8_t)ctx,g)==0);assert(jm_rpm_publish(&c,(uint8_t)ctx,g));
        memset(out,0xa5,2);jm_rpm_b1(&c,0x0e,(uint8_t)ctx,g,1,out);
        assert(((unsigned)out[0]<<8|out[1])==(i==1||(i>=0x401&&i<=0xfffe)?i:0));++n;
    }
    for(ctx=0;ctx<2;ctx++)for(f=0;f<10;f++){
        frame(p,5400,1);g=jm_rpm_begin(&c,(uint8_t)ctx);assert(jm_rpm_capture(&c,(uint8_t)ctx,g,(uint8_t)ctx,1,1,p,512));assert(jm_rpm_publish(&c,(uint8_t)ctx,g));
        h=jm_rpm_begin(&c,(uint8_t)ctx);assert(!jm_rpm_get(&c,(uint8_t)ctx,g));assert(!jm_rpm_capture(&c,(uint8_t)ctx,g,(uint8_t)ctx,1,1,p,512));
        jm_rpm_fail(&c,(uint8_t)ctx,g);assert(c.slot[ctx].generation==h);
        if(f==4)p[0]|=4;
        if(f==5)p[4]=0;
        if(f==6)p[510]=0xa5;
        if(f==7){jm_rpm_fail(&c,(uint8_t)ctx,h);assert(!jm_rpm_publish(&c,(uint8_t)ctx,h));}
        else if(f==8){jm_rpm_invalidate_all(&c);assert(!jm_rpm_capture(&c,(uint8_t)ctx,h,(uint8_t)ctx,1,1,p,512));}
        else if(f==9){p[510]=0xa5;for(i=0,trim=0;i<511;i++)trim=(trim+p[i])&255;p[511]=(uint8_t)(0-trim);assert(jm_rpm_capture(&c,(uint8_t)ctx,h,(uint8_t)ctx,1,1,p,512));assert(jm_rpm_publish(&c,(uint8_t)ctx,h));assert(jm_rpm_get(&c,(uint8_t)ctx,h)==5400);jm_rpm_invalidate(&c,(uint8_t)ctx);}
        else assert(!jm_rpm_capture(&c,(uint8_t)ctx,h,(uint8_t)(f==0?1-ctx:ctx),(uint8_t)(f!=1),(uint8_t)(f!=2),p,(uint16_t)(f==3?511:512)));
        assert(!jm_rpm_get(&c,(uint8_t)ctx,h));
    }
    frame(p,7200,0);g=jm_rpm_begin(&c,0);assert(jm_rpm_capture(&c,0,g,0,1,1,p,512));assert(jm_rpm_publish(&c,0,g));
    frame(p,1,1);h=jm_rpm_begin(&c,1);assert(jm_rpm_capture(&c,1,h,1,1,1,p,512));assert(jm_rpm_publish(&c,1,h));
    assert(jm_rpm_get(&c,0,g)==7200&&jm_rpm_get(&c,1,h)==1);
    for(i=0;i<256;i++){jm_rpm_b1(&c,(uint8_t)i,0,g,1,out);assert(((unsigned)out[0]<<8|out[1])==(i==0x0e?7200u:0u));jm_rpm_b1(&c,0x0e,(uint8_t)i,g,0,out);assert(!out[0]&&!out[1]);}
    for(i=2;i<256;i++){jm_rpm_b1(&c,0x0e,(uint8_t)i,g,1,out);assert(!out[0]&&!out[1]);}
    jm_rpm_b1(&c,0x0e,0,0,1,out);assert(!out[0]&&!out[1]);
    jm_rpm_invalidate(&c,0);assert(jm_rpm_get(&c,1,h)==1&&!jm_rpm_get(&c,0,g));
    frame(p,5400,1);g=jm_rpm_begin(&c,0);assert(jm_rpm_capture(&c,0,g,0,1,1,p,512));
    assert(!jm_rpm_capture(&c,0,g,0,1,1,p,512));jm_rpm_fail(&c,0,g);assert(!jm_rpm_publish(&c,0,g));
    assert(jm_rpm_get(&c,1,h)==1);jm_rpm_fail(&c,1,h);assert(!jm_rpm_get(&c,1,h));
    c.slot[0].generation=UINT32_MAX-1;assert(!jm_rpm_begin(&c,0)&&!jm_rpm_begin(&c,0));assert(!jm_rpm_begin(&c,2));
    puts("{\"word217_cases\":262144,\"fault_cases\":20,\"mode_mapping_cases\":767,\"isolation_and_saturation\":true,\"postcapture_and_published_failure\":true}");assert(n==262144);
}
