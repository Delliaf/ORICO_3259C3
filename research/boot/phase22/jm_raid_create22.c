/* Phase22A6c, synthetic host-side state projections; no hardware I/O. */
#include <stdint.h>
typedef struct {uint16_t a;uint8_t v;} wr;
typedef struct {wr w[256];unsigned n;uint8_t outcome,count;} trace;
static void emit(trace*t,uint8_t*x,uint16_t a,uint8_t v){t->w[t->n++]=(wr){a,v};x[a]=v;}
/* 4074..436F: packet-to-record mapping. Fixture requires EC10+selector
 * nonzero for active second-table entries (7857 is a separate path).
 * outcome 0 busy, 1 rejected count, 2 ready to enqueue. */
trace jm_raid_create_prepare(uint8_t*x,uint16_t base) {
    trace t={0};
    if(x[0xeb60])return t;
    emit(&t,x,0xe785,1);
    for(unsigned i=0;i<6;++i) {
        const uint8_t*p=x+base+16+16*i;
        if(!p[0])continue;
        unsigned n=t.count++;
        emit(&t,x,0xebc0+n,p[0]);emit(&t,x,0xeb4f+n,p[1]);emit(&t,x,0xea98+n,p[2]);
        emit(&t,x,0xeb37+n,p[4]);emit(&t,x,0xeac6+n,p[5]);
        emit(&t,x,0xeaa0+2*n,p[6]);emit(&t,x,0xea9f+2*n,p[7]);
        for(unsigned j=0;j<4;++j)emit(&t,x,0xebaa+4*n-j,p[8+j]);
        for(unsigned j=0;j<4;++j)emit(&t,x,0xea0f+4*n-j,p[12+j]);
    }
    emit(&t,x,0xeb61,t.count);
    for(unsigned i=0;i<3;++i) {
        const uint8_t*p=x+base+0x150+32*i;
        if(!p[0])continue;
        uint8_t k=(uint8_t)(2*p[4]);
        emit(&t,x,0xeb3d+i,k);
        emit(&t,x,0xeb3d+i,k|p[5]);
        emit(&t,x,0xeae4+i,p[1]);emit(&t,x,0xea2b+i,p[2]);emit(&t,x,0xeb26+i,p[3]);
        emit(&t,x,0xeafa+2*i,p[6]);emit(&t,x,0xeaf9+2*i,p[7]);
        for(unsigned j=0;j<4;++j)emit(&t,x,0xea03+4*i-j,p[12+j]);
        emit(&t,x,0xeb86+2*i,p[10]);emit(&t,x,0xeb85+2*i,p[11]);
        for(unsigned j=0;j<4;++j)emit(&t,x,0xeaf0+4*i-j,p[20+j]);
        for(unsigned j=0;j<8;++j)emit(&t,x,0xeb8b+8*i+j,p[24+j]);
    }
    if(t.count==0||t.count>6){emit(&t,x,base+11,4);t.outcome=1;return t;}
    emit(&t,x,0xeba6,x[base+12]);
    if(!(x[0xfc31]&8))emit(&t,x,0xeba6,1);
    t.outcome=2;return t;
}
/* 04/01 792A..79FB. No real peripheral operation. FA stream supplied by
 * caller, not an engine model. Assumes FB20 ready (zero). */
trace jm_aux_prepare(uint8_t*x,uint16_t base,uint8_t mode,const uint8_t fa[4]){
    trace t={0};
    const uint8_t*p=x+base;
    emit(&t,x,0xfcd0,p[0x13]);emit(&t,x,0xfc04,p[0x10]);
    const uint16_t src[]={0xfa12,0xfa02,0xfa0a,0xfa0b,0xfa10};
    for(unsigned i=0;i<5;++i)emit(&t,x,0xfcd0+i,x[src[i]]);
    emit(&t,x,0xfb12,0x12);emit(&t,x,0xfb02,2);emit(&t,x,0xfb0f,0x0a);emit(&t,x,0xfb0d,0x0b);emit(&t,x,0xfb10,0x10);
    if(x[0xfc03]==0x60)emit(&t,x,0xfa12,0x18);
    emit(&t,x,0xfa02,0x1b);emit(&t,x,0xfa0a,0x0c);emit(&t,x,0xfa0b,0x0c);emit(&t,x,0xfa10,3);
    if(p[0x14]){emit(&t,x,0xfc05,p[0x15]);emit(&t,x,0xfc06,p[0x16]);}
    emit(&t,x,0xfc05,p[0x11]);
    emit(&t,x,0xfc06,p[0x12]);
    if(!(p[0x10]&2))for(unsigned i=0;i<4;++i)emit(&t,x,base+0x20+i,fa[i]);
    emit(&t,x,0xfb20,0);
    if(mode==2||mode==3){
        uint8_t v=mode==2?12:14;
        emit(&t,x,0xfb0f,v);emit(&t,x,mode==2?0xec88:0xec89,v);emit(&t,x,0xfa00+v,9);
    }
    emit(&t,x,0xfb0d,0x0d);
    for(unsigned i=2;i<5;++i)emit(&t,x,src[i],x[0xfcd0+i]);
    emit(&t,x,src[1],x[0xfcd1]);emit(&t,x,src[0],x[0xfcd0]);
    emit(&t,x,base+11,0);return t;
}
