/* Independent sequential zero predicate, W2 CA3C/CAA2.
 * Exact original implicit ABI: selected DPTR, CY, ACC, R6/R7.
 * No RAM allocation, writes, added calls or stack depth.
 * Preserve all state on denied read before changing output registers.
 */
void w08_carry_zero(void) __naked {
 __asm
 mov dptr,#0x4c07
 movx a,@dptr
 jnz 00001$
 inc dptr
 movx a,@dptr
 jnz 00001$
 inc dptr
 movx a,@dptr
 jnz 00001$
 inc dptr
 movx a,@dptr
 jnz 00001$
 mov r7,#0
 sjmp 00002$
00001$:
 mov r7,#1
00002$:
 mov r6,#0
 mov a,r7
 add a,#0xff
 cpl c
 ret
 __endasm;
}
