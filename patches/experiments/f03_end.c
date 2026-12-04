/* F03 end-LBA guard, experimental selector-0 stable descriptor.
 * Entry 30D4 after EXP03 nonzero-count/high-word validation.
 * For a 32-bit count, a 48-bit crossing is possible only when the
 * upper sixteen bits of the (48-bit) start are FFFF. Test low32+count:
 * carry with a nonzero low result means strictly greater than 2^32.
 * Equality is legal: the last requested block is 2^48-1.
 * Keep write order, restore original visible register state at 3168.
 * No external allocation, stack use or new subroutine calls.
 */
void w08_unmap_end(void) __naked {
 __asm
 mov dptr,#0x3a0a
 movx a,@dptr
 cjne a,#0xff,00002$
 inc dptr
 movx a,@dptr
 cjne a,#0xff,00002$
 mov r6,#4
 mov r7,#0x13
 mov r4,#0
 clr c
00001$:
 mov 0x82,r7
 movx a,@dptr
 mov r5,a
 dec 0x82
 dec 0x82
 dec 0x82
 dec 0x82
 movx a,@dptr
 addc a,r5
 orl a,r4
 mov r4,a
 dec r7
 djnz r6,00001$
 jnc 00002$
 mov a,r4
 jz 00002$
 ljmp 0x3082
00002$:
 mov dptr,#0x3a10
 movx a,@dptr
 mov r7,a
 mov dptr,#0x3a0f
 movx a,@dptr
 mov dptr,#0x355e
 movx @dptr,a
 mov dptr,#0x3a0e
 movx a,@dptr
 mov dptr,#0x355f
 movx @dptr,a
 mov dptr,#0x3a0d
 movx a,@dptr
 mov dptr,#0x3560
 movx @dptr,a
 mov dptr,#0x3a0c
 movx a,@dptr
 mov dptr,#0x3561
 movx @dptr,a
 mov dptr,#0x3a0b
 movx a,@dptr
 mov dptr,#0x3562
 movx @dptr,a
 mov dptr,#0x3a0a
 movx a,@dptr
 mov dptr,#0x3563
 movx @dptr,a
 mov dptr,#0x3a13
 movx a,@dptr
 mov dptr,#0x3558
 movx @dptr,a
 mov dptr,#0x3a12
 movx a,@dptr
 mov dptr,#0x3559
 movx @dptr,a
 mov dptr,#0x3a11
 movx a,@dptr
 mov dptr,#0x355a
 movx @dptr,a
 inc dptr
 mov a,r7
 movx @dptr,a
 mov r4,#0x3a
 mov r5,#0x08
 mov r6,#0x3a
 clr a
 add a,#0x3a
 mov a,r7
 ljmp 0x3168
 __endasm;
}
