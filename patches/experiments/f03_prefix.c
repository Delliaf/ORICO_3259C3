/* F03 experiment: in-place prefix, preserve zero-count path.
 * Fixed descriptor base 3A08, selector 0, scratch 355C/D ordinary RAM.
 * Original error route 3082; no new calls or stack allocations.
 * Link at 308A. Original remainder begins 30D4. */
void w08_unmap_prefix(void) __naked {
 __asm
 mov r6,#0x3a
 mov r7,#0x08
 mov dptr,#0x355c
 mov a,r6
 movx @dptr,a
 inc dptr
 mov a,r7
 movx @dptr,a
 add a,#0x08
 mov 0x82,a
 clr a
 addc a,r6
 mov 0x83,a
 movx a,@dptr
 mov r7,a
 jnz 00001$
 mov dptr,#0x355c
 movx a,@dptr
 mov r4,a
 inc dptr
 movx a,@dptr
 mov r5,a
 mov dptr,#0x3a11
 movx a,@dptr
 jnz 00001$
 inc dptr
 movx a,@dptr
 jnz 00001$
 mov dptr,#0x355d
 movx a,@dptr
 mov dptr,#0x3a13
 movx a,@dptr
 jnz 00001$
 ljmp 0x31d4
00001$:
 mov dptr,#0x3a08
 movx a,@dptr
 jnz 00002$
 inc dptr
 movx a,@dptr
 jnz 00002$
 ljmp 0x30d4
00002$:
 ljmp 0x3082
 __endasm;
}
