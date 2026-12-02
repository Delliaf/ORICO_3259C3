#include "../core/cpu.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>

static uint8_t bytes[65536];
static w1_cpu cpu;
static struct emu_fault fault;
static unsigned count;
static unsigned bus_reads,bus_writes;
static uint8_t bus_value;
static int xread(void *ctx,uint16_t address,uint8_t *v) {
    (void)ctx; if(address!=0x1234) return -1;
    bus_reads++; *v=bus_value; return 0;
}
static int xwrite(void *ctx,uint16_t address,uint8_t v) {
    (void)ctx; if(address!=0x1234) return -1;
    bus_writes++; bus_value=v; return 0;
}
static void init(unsigned opcode,unsigned p1,unsigned p2) {
    bytes[0]=(uint8_t)opcode; bytes[1]=(uint8_t)p1; bytes[2]=(uint8_t)p2;
    emu_init(&cpu,bytes,sizeof bytes);
}
static void step(void) { assert(emu_step(&cpu,&fault)==EMU_OK); count++; }
static void trap(enum emu_reason reason) {
    w1_cpu prior=cpu;
    assert(emu_step(&cpu,&fault)==reason);
    assert(fault.pc==prior.pc && memcmp(&prior,&cpu,sizeof cpu)==0); count++;
}
static unsigned get(unsigned a) { return direct_get(&cpu,a); }
static void put(unsigned a,unsigned v) { direct_put(&cpu,a,(uint8_t)v); }
static int signed8(unsigned v) { return v<128?(int)v:(int)v-256; }
static unsigned odd(unsigned v) { unsigned p=0; for(;v;v>>=1)p^=v&1; return p; }
static void parity_check(void) { assert(bit_get(&cpu,0xd0)==odd(get(0xe0))); }

static void all_opcodes(void) {
    for (unsigned op=0;op<256;op++) {
        init(op,0x20,0x04); put(0xe0,0x12); put(0xf0,3);
        dp_put(&cpu,0x1234); cpu.xread=xread;cpu.xwrite=xwrite;
        if(op==0xa5) trap(EMU_RESERVED);
        else if(op==0x32) trap(EMU_RETI);
        else if(op==0xe2||op==0xe3||op==0xf2||op==0xf3) trap(EMU_PAGE);
        else { step(); parity_check(); }
    }
}
static void arithmetic(void) {
    for (unsigned op=0;op<3;op++) for(unsigned a=0;a<256;a++)
    for(unsigned b=0;b<256;b++) for(unsigned c=0;c<(op==0?1u:2u);c++) {
        init(op==0?0x24:op==1?0x34:0x94,b,0);put(0xe0,a);bit_put(&cpu,0xd7,c);
        step(); int raw=op==2?(int)a-(int)b-(int)c:(int)a+(int)b+(int)c;
        int signed_result=op==2?signed8(a)-signed8(b)-(int)c:signed8(a)+signed8(b)+(int)c;
        int nibble=op==2?(int)(a&15)-(int)(b&15)-(int)c:(int)(a&15)+(int)(b&15)+(int)c;
        assert(get(0xe0)==(uint8_t)raw);
        assert(bit_get(&cpu,0xd7)==(unsigned)(op==2?raw<0:raw>255));
        assert(bit_get(&cpu,0xd6)==(unsigned)(op==2?nibble<0:nibble>15));
        assert(bit_get(&cpu,0xd2)==(unsigned)(signed_result< -128||signed_result>127));
        parity_check();
    }
}
static void mul_div(void) {
    for(unsigned a=0;a<256;a++) for(unsigned b=0;b<256;b++) {
        init(0xa4,0,0);put(0xe0,a);put(0xf0,b);bit_put(&cpu,0xd7,1);
        step();assert(get(0xe0)==(a*b&255)&&get(0xf0)==a*b/256);
        assert(!bit_get(&cpu,0xd7)&&bit_get(&cpu,0xd2)==(a*b>255)); parity_check();
        init(0x84,0,0);put(0xe0,a);put(0xf0,b);bit_put(&cpu,0xd7,1);
        if(!b)trap(EMU_DIVZERO);
        else {step();assert(get(0xe0)==a/b&&get(0xf0)==a%b);assert(!bit_get(&cpu,0xd7)&&!bit_get(&cpu,0xd2));parity_check();}
    }
}
static unsigned bcd(unsigned n) {return (n/10)*16+n%10;}
static void decimal(void) {
    for(unsigned a=0;a<100;a++)for(unsigned b=0;b<100;b++)for(unsigned c=0;c<2;c++) {
        init(0x34,bcd(b),0xd4);put(0xe0,bcd(a));bit_put(&cpu,0xd7,c);
        step();step();assert(get(0xe0)==bcd((a+b+c)%100));assert(bit_get(&cpu,0xd7)==(a+b+c>=100));parity_check();
    }
}
static void compare_loop(void) {
    for(unsigned a=0;a<256;a++)for(unsigned b=0;b<256;b++) {
        init(0xb4,b,0xfd);put(0xe0,a);step();assert(cpu.pc==(a==b?3:0));assert(bit_get(&cpu,0xd7)==(a<b));
    }
    for(unsigned v=0;v<256;v++) {
        init(0xd8,0xfe,0);rn_put(&cpu,0,(uint8_t)v);step();assert(rn_get(&cpu,0)==(uint8_t)(v-1));assert(cpu.pc==(v==1?2:0));
        init(0xd5,0x20,0xfd);put(0x20,v);step();assert(get(0x20)==(uint8_t)(v-1));assert(cpu.pc==(v==1?3:0));
    }
}
static void control_stack(void) {
    init(0x12,0x12,0x34);bytes[0x1234]=0x22;step();assert(cpu.pc==0x1234&&get(0x81)==9&&cpu.iram[8]==3&&cpu.iram[9]==0);step();assert(cpu.pc==3&&get(0x81)==7);
    init(0,0,0);cpu.pc=0x07ff;bytes[0x07ff]=0x11;bytes[0x0800]=0x34;bytes[0x0834]=0x22;step();assert(cpu.pc==0x0834);step();assert(cpu.pc==0x0801);
    init(0xc0,0x81,0xd0);bytes[3]=0x81;step();assert(get(0x81)==8&&cpu.iram[8]==8);cpu.iram[8]=0x55;step();assert(get(0x81)==0x55);
    init(0x80,0xfc,0);step();assert(cpu.pc==0xfffe);bytes[0xfffe]=0x80;bytes[0xffff]=0;step();assert(cpu.pc==0);
}
static void memory_bits(void) {
    init(0x75,0xd0,0x18);bytes[3]=0x78;bytes[4]=0x80;bytes[5]=0x76;bytes[6]=0xab;bytes[7]=0xe6;step();step();step();step();assert(cpu.iram[24]==0x80&&cpu.iram[0x80]==0xab&&get(0xe0)==0xab);
    init(0x85,0x20,0x21);put(0x20,0x6a);step();assert(get(0x21)==0x6a);
    for(unsigned bit=0;bit<128;bit++) {
        init(0xd2,bit,0);step();assert(bit_get(&cpu,bit));
        bytes[1]=(uint8_t)bit; bytes[0]=0x10; bytes[2]=0xfd;cpu.pc=0;step();assert(!bit_get(&cpu,bit)&&cpu.pc==0);
        bytes[0]=0x30;step();assert(cpu.pc==0);
        bytes[0]=0x20;step();assert(cpu.pc==3);
        for(unsigned c=0;c<2;c++)for(unsigned v=0;v<2;v++)for(unsigned kind=0;kind<4;kind++) {
            static const unsigned ops[]={0x72,0x82,0xa0,0xb0};
            init(ops[kind],bit,0);bit_put(&cpu,bit,v);bit_put(&cpu,0xd7,c);step();
            unsigned rhs=kind>=2?!v:v;assert(bit_get(&cpu,0xd7)==((kind&1)?c&rhs:c|rhs));
        }
    }
    init(0x83,0x11,0x42);put(0xe0,1);step();assert(get(0xe0)==0x42);
    init(0x93,0,0);dp_put(&cpu,0xffff);put(0xe0,1);step();assert(get(0xe0)==0x93);
}
static void bus_and_faults(void) {
    init(0xe0,0xf0,0);dp_put(&cpu,0x1234);trap(EMU_XDATA);assert(fault.address==0x1234&&!fault.write);
    cpu.xread=xread;cpu.xwrite=xwrite;bus_value=0x5a;bus_reads=bus_writes=0;step();assert(get(0xe0)==0x5a&&bus_reads==1);
    put(0xe0,0xa5);step();assert(bus_value==0xa5&&bus_writes==1);
    cpu.pc=0;dp_put(&cpu,0x1235);trap(EMU_XDATA);assert(bus_reads==1&&fault.address==0x1235);
    init(0xe5,0x86,0);trap(EMU_SFR);assert(fault.address==0x86&&!fault.write);
    init(0x75,0x86,1);trap(EMU_SFR);assert(fault.address==0x86&&fault.write);
    init(0x75,0x20,1);cpu.code_size=2;trap(EMU_CODE);assert(fault.address==2&&fault.opcode_valid);
    cpu.pc=2;trap(EMU_CODE);assert(!fault.opcode_valid);
    init(0xe2,0,0);rn_put(&cpu,0,0x89);trap(EMU_PAGE);assert(fault.address==0x89&&!fault.write);
}
static void mapped_code(void) {
    static uint8_t map[65536];
    init(0x12,0x12,0x34);
    memset(map,0,sizeof map);map[0]=map[1]=1;map[2]=2;
    w1_cpu before=cpu;
    assert(emu_step_mapped(&cpu,&fault,EMU_FLAT,0,map)==EMU_MASK_ROM);
    assert(fault.address==2 && fault.opcode_valid && memcmp(&before,&cpu,sizeof cpu)==0);count++;
    map[2]=1;map[0x1234]=1;bytes[0x1234]=0x22;
    assert(emu_step_mapped(&cpu,&fault,EMU_FLAT,0,map)==EMU_OK && cpu.pc==0x1234);count++;
    assert(emu_step_mapped(&cpu,&fault,EMU_FLAT,0,map)==EMU_OK && cpu.pc==3);count++;
    before=cpu;
    assert(emu_step_mapped(&cpu,&fault,EMU_FLAT,0,map)==EMU_CODE);
    assert(fault.address==3 && !fault.opcode_valid && memcmp(&before,&cpu,sizeof cpu)==0);count++;
}
static void ie_latch(void) {
    for(unsigned value=0;value<256;value++) {
        init(0x75,0xa8,value);
        trap(EMU_SFR);
        assert(emu_step_mapped_ie(&cpu,&fault,EMU_FLAT,0,NULL,1)==EMU_OK);
        assert(get(0xa8)==value && fault.ie_access==2);count++;
        for(unsigned bit=0;bit<8;bit++) {
            init(0xd2,0xa8+bit,0);put(0xa8,value);
            assert(emu_step_mapped_ie(&cpu,&fault,EMU_FLAT,0,NULL,1)==EMU_OK);
            assert(get(0xa8)==(value|(1u<<bit)) && fault.ie_access==3);count++;
            init(0xc2,0xa8+bit,0);put(0xa8,value);
            assert(emu_step_mapped_ie(&cpu,&fault,EMU_FLAT,0,NULL,1)==EMU_OK);
            assert(get(0xa8)==(value&~(1u<<bit)) && fault.ie_access==3);count++;
            init(0xa2,0xa8+bit,0);put(0xa8,value);
            assert(emu_step_mapped_ie(&cpu,&fault,EMU_FLAT,0,NULL,1)==EMU_OK);
            assert(bit_get(&cpu,0xd7)==((value>>bit)&1) && fault.ie_access==1);count++;
        }
    }
    init(0x75,0xe8,0);
    w1_cpu before=cpu;
    assert(emu_step_mapped_ie(&cpu,&fault,EMU_FLAT,0,NULL,1)==EMU_SFR);
    assert(fault.address==0xe8 && memcmp(&before,&cpu,sizeof cpu)==0);count++;
}
static void taskfile_latch(void) {
    for(unsigned a=0xaa;a<=0xba;a+=0x10) {
        for(unsigned v=0;v<256;v++) {
            init(0xf5,a,0);put(0xe0,v);
            trap(EMU_SFR);
            assert(emu_step_mapped_io(&cpu,&fault,EMU_FLAT,0,NULL,0,a)==EMU_OK);
            assert(cpu.pc==2 && get(a)==v && fault.taskfile_write==a && fault.taskfile_value==v);count++;
            init(0x75,a,v);
            assert(emu_step_mapped_io(&cpu,&fault,EMU_FLAT,0,NULL,0,a)==EMU_OK);
            assert(cpu.pc==3 && get(a)==v && fault.taskfile_write==a && fault.taskfile_value==v);count++;
            init(0xe5,a,0);put(a,v);w1_cpu before=cpu;
            assert(emu_step_mapped_io(&cpu,&fault,EMU_FLAT,0,NULL,0,a)==EMU_SFR);
            assert(fault.address==a && !fault.write && !fault.taskfile_write && memcmp(&before,&cpu,sizeof cpu)==0);count++;
            init(0x05,a,0);put(a,v);before=cpu;
            assert(emu_step_mapped_io(&cpu,&fault,EMU_FLAT,0,NULL,0,a)==EMU_SFR);
            assert(!fault.taskfile_write && memcmp(&before,&cpu,sizeof cpu)==0);count++;
        }
        init(0xf5,a,0);w1_cpu before=cpu;
        assert(emu_step_mapped_io(&cpu,&fault,EMU_FLAT,0,NULL,0,a^0x10)==EMU_SFR);
        assert(!fault.taskfile_write && memcmp(&before,&cpu,sizeof cpu)==0);count++;
        init(0x75,a,0x55);cpu.code_size=2;before=cpu;
        assert(emu_step_mapped_io(&cpu,&fault,EMU_FLAT,0,NULL,0,a)==EMU_CODE);
        assert(!fault.taskfile_write && memcmp(&before,&cpu,sizeof cpu)==0);count++;
    }
}
static void service_readback_latches(void) {
    for(unsigned a=0xab;a<=0xbb;a+=0x10) {
        for(unsigned v=0;v<256;v++) {
            init(0xe5,a,0);put(a,v);trap(EMU_SFR);
            assert(emu_step_mapped_readback(&cpu,&fault,EMU_FLAT,0,NULL,0,0,a)==EMU_OK);
            assert(get(0xe0)==v);count++;
            init(0xf5,a,0);put(a,v);w1_cpu before=cpu;
            assert(emu_step_mapped_readback(&cpu,&fault,EMU_FLAT,0,NULL,0,0,a)==EMU_SFR);
            assert(fault.address==a && fault.write && memcmp(&before,&cpu,sizeof cpu)==0);count++;
            init(0x05,a,0);put(a,v);before=cpu;
            assert(emu_step_mapped_readback(&cpu,&fault,EMU_FLAT,0,NULL,0,0,a)==EMU_SFR);
            assert(memcmp(&before,&cpu,sizeof cpu)==0);count++;
            init(0xe5,a^0x10,0);before=cpu;
            assert(emu_step_mapped_readback(&cpu,&fault,EMU_FLAT,0,NULL,0,0,a)==EMU_SFR);
            assert(memcmp(&before,&cpu,sizeof cpu)==0);count++;
        }
    }
    for(unsigned a=0xfc;a<=0xff;a++)for(unsigned v=0;v<256;v++) {
        init(0x75,a,v);trap(EMU_SFR);
        assert(emu_step_mapped_readback(&cpu,&fault,EMU_FLAT,0,NULL,0,0,0xab)==EMU_OK);
        assert(get(a)==v);count++;
        init(0xe5,a,0);put(a,v);
        assert(emu_step_mapped_readback(&cpu,&fault,EMU_FLAT,0,NULL,0,0,0xbb)==EMU_OK);
        assert(get(0xe0)==v);count++;
    }
}
static void service_queue_latches(void) {
    const unsigned selectors[]={0x96,0x9a,0x9b};
    for(unsigned i=0;i<sizeof selectors/sizeof selectors[0];i++) {
        unsigned a=selectors[i];
        for(unsigned v=0;v<256;v++) {
            init(0xe5,a,0);put(a,v);trap(EMU_SFR);
            assert(emu_step_mapped_queue(&cpu,&fault,EMU_FLAT,0,NULL,1,0,0,1)==EMU_OK);
            assert(get(0xe0)==v);count++;
            init(0xf5,a,0);put(a,v);w1_cpu before=cpu;
            assert(emu_step_mapped_queue(&cpu,&fault,EMU_FLAT,0,NULL,1,0,0,1)==EMU_SFR);
            assert(fault.address==a && fault.write && memcmp(&before,&cpu,sizeof cpu)==0);count++;
            init(0x05,a,0);put(a,v);before=cpu;
            assert(emu_step_mapped_queue(&cpu,&fault,EMU_FLAT,0,NULL,1,0,0,1)==EMU_SFR);
            assert(memcmp(&before,&cpu,sizeof cpu)==0);count++;
        }
    }
    for(unsigned a=0xc4;a<=0xc5;a++)for(unsigned v=0;v<256;v++) {
        init(0x75,a,v);trap(EMU_SFR);
        assert(emu_step_mapped_queue(&cpu,&fault,EMU_FLAT,0,NULL,1,0,0,1)==EMU_OK);
        assert(get(a)==v);count++;
        init(0xe5,a,0);put(a,v);
        assert(emu_step_mapped_queue(&cpu,&fault,EMU_FLAT,0,NULL,1,0,0,1)==EMU_OK);
        assert(get(0xe0)==v);count++;
    }
    init(0x75,0xe8,0);w1_cpu before=cpu;
    assert(emu_step_mapped_queue(&cpu,&fault,EMU_FLAT,0,NULL,1,0,0,1)==EMU_SFR);
    assert(memcmp(&before,&cpu,sizeof cpu)==0);count++;
}
static void service_dispatch_latches(void) {
    const unsigned selectors[]={0x96,0x9a,0x9b};
    for(unsigned i=0;i<sizeof selectors/sizeof selectors[0];i++) {
        unsigned a=selectors[i];
        for(unsigned v=0;v<256;v++) {
            init(0x75,a,v);w1_cpu before=cpu;
            assert(emu_step_mapped_dispatch(&cpu,&fault,EMU_FLAT,0,NULL,1,0,0,0,1)==EMU_SFR);
            assert(memcmp(&before,&cpu,sizeof cpu)==0);count++;
            assert(emu_step_mapped_dispatch(&cpu,&fault,EMU_FLAT,0,NULL,1,0,0,1,1)==EMU_OK);
            assert(get(a)==v);count++;
            init(0xe5,a,0);put(a,v);
            assert(emu_step_mapped_dispatch(&cpu,&fault,EMU_FLAT,0,NULL,1,0,0,1,1)==EMU_OK);
            assert(get(0xe0)==v);count++;
        }
    }
    for(unsigned a=0x8f;a<=0xfb;a+=0x6c) {
        init(0x75,a,0);w1_cpu before=cpu;
        assert(emu_step_mapped_dispatch(&cpu,&fault,EMU_FLAT,0,NULL,1,0,0,1,1)==EMU_SFR);
        assert(memcmp(&before,&cpu,sizeof cpu)==0);count++;
    }
}
static void service_integrity_latches(void) {
    for(unsigned v=0;v<256;v++) {
        init(0x75,0x8f,v);w1_cpu before=cpu;
        assert(emu_step_mapped_integrity(&cpu,&fault,EMU_FLAT,0,NULL,0,0,0xbb,0,0,0)==EMU_SFR);
        assert(memcmp(&before,&cpu,sizeof cpu)==0);count++;
        enum emu_reason r=emu_step_mapped_integrity(&cpu,&fault,EMU_FLAT,0,NULL,0,0,0xbb,0,0,1);
        assert(r==(v==0x10?EMU_OK:EMU_SFR));
        if(v==0x10)assert(get(0x8f)==v);else assert(memcmp(&before,&cpu,sizeof cpu)==0);
        count++;
        init(0xe5,0xfb,0);put(0xfb,v);before=cpu;
        assert(emu_step_mapped_integrity(&cpu,&fault,EMU_FLAT,0,NULL,0,0,0,0,0,1)==EMU_SFR);
        assert(memcmp(&before,&cpu,sizeof cpu)==0);count++;
        assert(emu_step_mapped_integrity(&cpu,&fault,EMU_FLAT,0,NULL,0,0,0xbb,0,0,1)==EMU_OK);
        assert(get(0xe0)==v);count++;
        init(0xf5,0xfb,0);put(0xe0,v);before=cpu;
        assert(emu_step_mapped_integrity(&cpu,&fault,EMU_FLAT,0,NULL,0,0,0xbb,0,0,1)==EMU_SFR);
        assert(memcmp(&before,&cpu,sizeof cpu)==0);count++;
        init(0xe5,0x8f,0);before=cpu;
        assert(emu_step_mapped_integrity(&cpu,&fault,EMU_FLAT,0,NULL,0,0,0xbb,0,0,1)==EMU_SFR);
        assert(memcmp(&before,&cpu,sizeof cpu)==0);count++;
    }
}
static void service_gate_latches(void) {
    for(unsigned a=0xf2;a<=0xf3;a++)for(unsigned v=0;v<256;v++) {
        init(0x75,a,v);w1_cpu before=cpu;
        assert(emu_step_mapped_gate(&cpu,&fault,EMU_FLAT,0,NULL,0,0,0xbb,0,0,1,0)==EMU_SFR);
        assert(memcmp(&before,&cpu,sizeof cpu)==0);count++;
        assert(emu_step_mapped_gate(&cpu,&fault,EMU_FLAT,0,NULL,0,0,0xbb,0,0,1,1)==EMU_OK);
        assert(get(a)==v);count++;
        init(0xe5,a,0);before=cpu;
        assert(emu_step_mapped_gate(&cpu,&fault,EMU_FLAT,0,NULL,0,0,0xbb,0,0,1,1)==EMU_SFR);
        assert(memcmp(&before,&cpu,sizeof cpu)==0);count++;
        init(0x05,a,0);before=cpu;
        assert(emu_step_mapped_gate(&cpu,&fault,EMU_FLAT,0,NULL,0,0,0xbb,0,0,1,1)==EMU_SFR);
        assert(memcmp(&before,&cpu,sizeof cpu)==0);count++;
    }
    for(unsigned v=0;v<256;v++) {
        init(0x75,0x8f,v);w1_cpu before=cpu;
        enum emu_reason r=emu_step_mapped_gate(&cpu,&fault,EMU_FLAT,0,NULL,0,0,0xbb,0,0,1,1);
        assert(r==((v==3||v==0x10)?EMU_OK:EMU_SFR));
        if(r==EMU_OK)assert(get(0x8f)==v);else assert(memcmp(&before,&cpu,sizeof cpu)==0);
        count++;
        init(0x75,0xf2,v);before=cpu;
        assert(emu_step_mapped_gate(&cpu,&fault,EMU_FLAT,0,NULL,0,0,0xbb,0,0,0,1)==EMU_SFR);
        assert(memcmp(&before,&cpu,sizeof cpu)==0);count++;
    }
}
static void service_deferred_latches(void) {
    for(unsigned v=0;v<256;v++) {
        init(0x75,0xf5,v);w1_cpu before=cpu;
        assert(emu_step_mapped_deferred(&cpu,&fault,EMU_FLAT,0,NULL,1,0,0xbb,1,1,1,1,0)==EMU_SFR);
        assert(memcmp(&before,&cpu,sizeof cpu)==0);count++;
        enum emu_reason r=emu_step_mapped_deferred(&cpu,&fault,EMU_FLAT,0,NULL,1,0,0xbb,1,1,1,1,1);
        assert(r==((v==4||v==15)?EMU_OK:EMU_SFR));
        if(r==EMU_OK)assert(get(0xf5)==v);else assert(memcmp(&before,&cpu,sizeof cpu)==0);
        count++;
        init(0x75,0xbb,v);before=cpu;
        r=emu_step_mapped_deferred(&cpu,&fault,EMU_FLAT,0,NULL,1,0,0xbb,1,1,1,1,1);
        assert(r==(v==0x50?EMU_OK:EMU_SFR));
        if(r==EMU_OK)assert(get(0xbb)==v);else assert(memcmp(&before,&cpu,sizeof cpu)==0);
        count++;
        init(0xe5,0xb9,0);put(0xb9,v);before=cpu;
        assert(emu_step_mapped_deferred(&cpu,&fault,EMU_FLAT,0,NULL,1,0,0xbb,1,1,1,1,0)==EMU_SFR);
        assert(memcmp(&before,&cpu,sizeof cpu)==0);count++;
        assert(emu_step_mapped_deferred(&cpu,&fault,EMU_FLAT,0,NULL,1,0,0xbb,1,1,1,1,1)==EMU_OK);
        assert(get(0xe0)==v);count++;
        init(0xf5,0xb9,0);before=cpu;
        assert(emu_step_mapped_deferred(&cpu,&fault,EMU_FLAT,0,NULL,1,0,0xbb,1,1,1,1,1)==EMU_SFR);
        assert(memcmp(&before,&cpu,sizeof cpu)==0);count++;
    }
}
static void service_event_latches(void) {
    const unsigned pcs[]={0x6e4a,0x6e4d,0x6e50};
    const unsigned regs[]={0xb3,0xb2,0xd1};
    const unsigned vals[]={0x97,0x94,9};
    for(unsigned n=0;n<3;n++)for(unsigned v=0;v<256;v++) {
        unsigned pc=pcs[n],a=regs[n];
        init(0x75,a,v);bytes[pc]=0x75;bytes[pc+1]=a;bytes[pc+2]=v;cpu.pc=pc;w1_cpu before=cpu;
        assert(emu_step_mapped_event(&cpu,&fault,EMU_FLAT,0,NULL,1,0,0xbb,1,1,1,1,1,0)==EMU_SFR);
        assert(memcmp(&before,&cpu,sizeof cpu)==0);count++;
        enum emu_reason r=emu_step_mapped_event(&cpu,&fault,EMU_FLAT,0,NULL,1,0,0xbb,1,1,1,1,1,1);
        assert(r==(v==vals[n]?EMU_OK:EMU_SFR));
        if(r==EMU_OK)assert(get(a)==v);else assert(memcmp(&before,&cpu,sizeof cpu)==0);
        count++;
        init(0x75,a,v);before=cpu;
        assert(emu_step_mapped_event(&cpu,&fault,EMU_FLAT,0,NULL,1,0,0xbb,1,1,1,1,1,1)==EMU_SFR);
        assert(memcmp(&before,&cpu,sizeof cpu)==0);count++;
        init(0xe5,a,0);bytes[pc]=0xe5;bytes[pc+1]=a;cpu.pc=pc;before=cpu;
        assert(emu_step_mapped_event(&cpu,&fault,EMU_FLAT,0,NULL,1,0,0xbb,1,1,1,1,1,1)==EMU_SFR);
        assert(memcmp(&before,&cpu,sizeof cpu)==0);count++;
        init(0xf5,a,0);bytes[pc]=0xf5;bytes[pc+1]=a;cpu.pc=pc;put(0xe0,vals[n]);before=cpu;
        assert(emu_step_mapped_event(&cpu,&fault,EMU_FLAT,0,NULL,1,0,0xbb,1,1,1,1,1,1)==EMU_SFR);
        assert(memcmp(&before,&cpu,sizeof cpu)==0);count++;
    }
}
int main(void) {
    all_opcodes();arithmetic();mul_div();decimal();compare_loop();control_stack();memory_bits();bus_and_faults();mapped_code();ie_latch();taskfile_latch();service_readback_latches();service_queue_latches();service_dispatch_latches();service_integrity_latches();service_gate_latches();service_deferred_latches();service_event_latches();
    printf("PASS: 18 groups, %u step/trap checks; 256 opcode classifications, exhaustive arithmetic, synthetic only\n",count);
    return 0;
}
