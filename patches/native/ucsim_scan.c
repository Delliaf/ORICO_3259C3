/* Independent uCsim fixture, standard 8051 only, no physical bus. */
#include <stdint.h>
volatile __data uint8_t marker;
volatile __data uint32_t cases;
volatile __data __at (0x30) uint8_t got_r7;
volatile __data __at (0x31) uint8_t got_acc;
volatile __data __at (0x32) uint8_t got_dpl;
volatile __data __at (0x33) uint8_t got_dph;
volatile __xdata __at (0x4b00) uint8_t input[4];
static const __code uint8_t alphabet[16]={0,1,2,3,4,7,8,15,16,31,32,63,64,127,128,255};
static void call_scan(void) __naked {
    __asm
        push 0x07
        push 0xe0
        push 0xd0
        push 0x82
        push 0x83
        lcall 0xc685
        mov _got_r7,r7
        mov _got_acc,a
        mov _got_dpl,0x82
        mov _got_dph,0x83
        pop 0x83
        pop 0x82
        pop 0xd0
        pop 0xe0
        pop 0x07
        ret
    __endasm;
}
void probe_done(void) { for (;;) {} }
static void check_case(void) {
    uint8_t hit=0,value;
    while(hit<4u&&!input[hit])++hit;
    value=hit<4u?input[hit]:0;
    call_scan();
    if(got_r7!=(hit<4u?hit:255u)||got_acc!=value||
       got_dpl!=(hit<4u?hit:3u)||got_dph!=0x4b) {
        marker=0xe1u;probe_done();
    }
    ++cases;
}
void main(void) {
    uint16_t k=0;
    uint8_t i,j,v;
    __asm mov sp,#0x6f __endasm;
    marker=0x11u;cases=0;
    do {
        input[0]=alphabet[k&15u];
        input[1]=alphabet[(k>>4)&15u];
        input[2]=alphabet[(k>>8)&15u];
        input[3]=alphabet[k>>12];
        check_case();
    } while(++k);
    for(i=0;i<4u;++i) {
        v=0;
        do {
            for(j=0;j<4u;++j)input[j]=j<i?0:j==i?v:0xa5;
            check_case();
        } while(++v);
    }
    marker=0xa5u;probe_done();
}
