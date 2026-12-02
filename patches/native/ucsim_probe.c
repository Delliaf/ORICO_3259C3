/* Independent standard 8051 execution fixture. Not linked into firmware.
 * A178 and CCAC are supplied separately from verified original/compiled CODE.
 */
#include <stdint.h>
volatile __data uint8_t marker;
volatile __data uint32_t cases;
volatile __data uint8_t fail_status, fail_error, fail_bit;
volatile __data __at (0x30) uint8_t arg_status;
volatile __data __at (0x31) uint8_t arg_error;
volatile __data __at (0x32) uint8_t result_r7;
volatile __data __at (0x40) uint8_t index_value;
volatile __data __at (0x41) uint8_t result_flag1;
volatile __data __at (0x42) uint8_t result_flag2;
volatile __xdata __at (0x3488) uint8_t flags[15];
__sbit __at (0x02) input_bit;
static const __code uint8_t codes[8] = {0x2e,0x01,0x28,0x27,0x03,0x20,0x23,0x2b};
static uint8_t expected(uint8_t status,uint8_t error,uint8_t bit_value) {
    uint8_t i;
    if (status>=128u) return 0x2cu;
    if ((status/32u)%2u) return 0x26u;
    if (!(status%2u)) return 0;
    for (i=7;i>0;--i) {
        if ((error>>i)&1u) return i==6u && bit_value ? 0x15u : codes[i];
    }
    return codes[0];
}
static void call_original_abi(void) __naked {
    __asm
        push 0x05
        push 0x07
        push 0xe0
        push 0xd0
        push 0x82
        push 0x83
        mov r7,_arg_status
        mov r5,_arg_error
        lcall 0xa178
        mov _result_r7,r7
        pop 0x83
        pop 0x82
        pop 0xd0
        pop 0xe0
        pop 0x07
        pop 0x05
        ret
    __endasm;
}
void probe_done(void) { for (;;) {} }
void main(void) {
    uint8_t s=0,e=0,b,code,index;
    /* Standalone main never returns; isolate its stack from bit/data inputs. */
    __asm mov sp,#0x6f __endasm;
    marker=0x11u; cases=0;
    do {
        do {
            for (b=0;b<2u;++b) {
                code=expected(s,e,b);
                /* Cover all 256 index values, including out-of-range. */
                index=s+e+b;
                arg_status=s;arg_error=e;input_bit=b;index_value=index;
                result_flag1=0x55;result_flag2=0xaa;
                if(index<15u)flags[index]=0x99;
                call_original_abi();
                if (result_r7!=(code?code:s) ||
                    result_flag1!=(code?3:0x55) ||
                    result_flag2!=(code?1:0xaa) ||
                    (index<15u&&flags[index]!=(code?code:0x99))) {
                    fail_status=s;fail_error=e;fail_bit=b;
                    marker=0xe1u;probe_done();
                }
                ++cases;
            }
        } while (++e);
    } while (++s);
    marker=0xa5u;probe_done();
}
