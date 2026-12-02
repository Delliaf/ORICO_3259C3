#include "w1_models.h"
#define RD(a) bus->read(bus->ctx,(uint16_t)(a))
#define WR(a,v) bus->write(bus->ctx,(uint16_t)(a),(uint8_t)(v))
/* Each function is an observable XDATA projection of a bounded original
 * fragment. CPU scratch registers/flags, timing, interrupts and peripheral
 * semantics are NOT represented. No claim of firmware ABI compatibility. */
static void b0_a480(w1_bus *bus) {
    if (RD(0xf19f)) {
        uint8_t state=RD(0xf211);
        if (!state) state=RD(0xf311);
        WR(0xfa0d,state?0x18:8);
        WR(0xf19f,10);
    }
}
static void b1_2450(w1_bus *bus) {
    static const uint16_t input[]={0xf011,0xf111},pad[]={0xfa00,0xfa0a};
    for (unsigned i=0;i<2;i++) {
        if (RD(input[i])) WR(pad[i],24);
        else { WR(pad[i],8); WR(pad[i]+1,24); }
    }
}
static void b0_a009(w1_bus *bus,uint8_t e6) {
    WR(0xfb20,0);
    if (e6==2 || e6==3) {
        uint8_t pad=e6==2?12:14;
        WR(0xfb0f,pad); WR(0xec88+e6-2,pad);
        /* A08A reads back the just-written index; preserve this bus access. */
        uint8_t actual=RD(0xec88+e6-2); WR(0xfa00+actual,9);
    }
    WR(0xfb0d,13);
    static const uint16_t pad[]={0xfa0a,0xfa0b,0xfa10,0xfa02,0xfa12};
    static const uint16_t shadow[]={0xfcd2,0xfcd3,0xfcd4,0xfcd1,0xfcd0};
    for (unsigned i=0;i<5;i++) { uint8_t val=RD(shadow[i]);WR(pad[i],val); }
}
static void b1_22e1(w1_bus *bus) {
    WR(0xfb20,0);
    static const uint16_t pad[]={0xfa0a,0xfa0b,0xfa10,0xfa02,0xfa12};
    static const uint16_t shadow[]={0xfcd2,0xfcd3,0xfcd4,0xfcd1,0xfcd0};
    for (unsigned i=0;i<5;i++) { uint8_t val=RD(shadow[i]);WR(pad[i],val); }
}
static void b1_1b5a(w1_bus *bus) {
    /* The original polls FB20. This model is only for the already-ready path. */
    static const uint16_t pad[]={0xfa12,0xfa02,0xfa0a,0xfa0b,0xfa10};
    for (unsigned i=0;i<5;i++) {uint8_t val=RD(pad[i]); WR(0xfcd0+i,val);}
    WR(0xfb12,0x12);WR(0xfb02,2);WR(0xfb0f,10);WR(0xfb0d,11);WR(0xfb10,16);
    WR(0xfa02,27);WR(0xfa0a,12);WR(0xfa0b,12);WR(0xfa10,3);
}
int w1_effect(w1_bus *bus,unsigned bank,uint16_t entry,uint8_t selector) {
    if (!bus || !bus->read || !bus->write || bank>1) return -1;
    if (!bank) {
        switch(entry) {
            case 0xa480:b0_a480(bus);break;
            case 0xa009:b0_a009(bus,selector);break;
            case 0x9cbf:WR(0xfcd8,RD(0xfcd8)&(uint8_t)~selector);break;
            case 0xad5d:WR(0xe78a,RD(0xe78a)|selector);break;
            case 0xad75:WR(0xe791,RD(0xe791)|64);break;
            case 0xad93:WR(0xfa0f,0);break;
            default:return -1;
        }
    } else {
        switch(entry) {
            case 0x14c3:WR(0xfa00+2u*RD(0xf787),10);break;
            case 0x2450:b1_2450(bus);break;
            case 0x1b5a:if (RD(0xfb20)) return 1; b1_1b5a(bus);break;
            case 0x22e1:b1_22e1(bus);break;
            case 0x279d:WR(0xfa0e,0);break;
            default:return -1;
        }
    }
    return 0;
}
int w1_pointer(unsigned bank,uint16_t entry,uint8_t index,uint16_t *result) {
    if (!result || bank>1) return -1;
    if (!bank) {
        switch(entry) {
            case 0x1a19:*result=0xebffu+(uint8_t)(2u*index);break;
            case 0x1a0b:case 0x5801:*result=0xebc6u+index;break;
            case 0x1ac5:*result=0xebcfu+(uint8_t)(2u*index);break;
            case 0x1a8a:*result=0xec71u+(uint8_t)(2u*index);break;
            case 0x1e35:*result=0xec6fu+index;break;
            default:return -1;
        }
    } else {
        switch(entry) {
            case 0x14b7:*result=0xd249u+index;break;
            case 0x140c:*result=0xd200u+index;break;
            default:return -1;
        }
    }
    return 0;
}
