/* W08: logical W2 status dispatch fragment; original R7/R5 and bit 02.
 * Branch logic is C; register transfers and exits are original-ABI ASM.
 * No RAM, stack, DPTR, B, or MMIO access; compile and verify every build.
 * A178 entry, original CCAC call at A1CD and RET at A1D0 retained.
 * Not a hardware-qualified replacement.
 */
__sbit __at (0xe7) acc7;
__sbit __at (0xe6) acc6;
__sbit __at (0xe5) acc5;
__sbit __at (0xe4) acc4;
__sbit __at (0xe3) acc3;
__sbit __at (0xe2) acc2;
__sbit __at (0xe1) acc1;
__sbit __at (0xe0) acc0;
__sbit __at (0x02) original_bit02;
void w08_status_dispatch(void) __naked {
    __asm mov a,r7 __endasm;
    if (acc7) {
        __asm mov r7,#0x2c __endasm;
    } else if (acc5) {
        __asm mov r7,#0x26 __endasm;
    } else {
        if (!acc0) {
            __asm ljmp 0xa1d0 __endasm;
            return;
        }
        __asm mov a,r5 __endasm;
        if (acc7) {
            __asm mov r7,#0x2b __endasm;
        } else if (acc6) {
            if (original_bit02) {
                __asm mov r7,#0x15 __endasm;
            } else {
                __asm mov r7,#0x23 __endasm;
            }
        } else if (acc5) {
            __asm mov r7,#0x20 __endasm;
        } else if (acc4) {
            __asm mov r7,#0x03 __endasm;
        } else if (acc3) {
            __asm mov r7,#0x27 __endasm;
        } else if (acc2) {
            __asm mov r7,#0x28 __endasm;
        } else if (acc1) {
            __asm mov r7,#0x01 __endasm;
        } else {
            __asm mov r7,#0x2e __endasm;
        }
    }
    __asm ljmp 0xa1cd __endasm;
}
