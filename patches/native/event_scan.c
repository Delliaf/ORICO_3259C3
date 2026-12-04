/* W08: logical W2 first nonzero scan (C685..C6AB).
 * Original bus access order, early exit, R7/A/DPTR preserved.
 * No inferred meaning of XDATA 4B00..4B03, no added writes.
 * Conditional offline replacement only. */
__sfr __at (0xe0) scan_acc;

void w08_event_scan(void) __naked {
    __asm
        mov dptr,#0x4b00
        movx a,@dptr
    __endasm;
    if (scan_acc) {
        __asm mov r7,#0 __endasm;
        goto done;
    }
    __asm
        inc dptr
        movx a,@dptr
    __endasm;
    if (scan_acc) {
        __asm mov r7,#1 __endasm;
        goto done;
    }
    __asm
        inc dptr
        movx a,@dptr
    __endasm;
    if (scan_acc) {
        __asm mov r7,#2 __endasm;
        goto done;
    }
    __asm
        inc dptr
        movx a,@dptr
    __endasm;
    /* Last branch in ASM to meet original fixed code span. */
    __asm
        jz 00001$
        mov r7,#3
        ret
00001$:
        mov r7,#0xff
    __endasm;
done:
    __asm ret __endasm;
}
