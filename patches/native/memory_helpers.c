/* W2 common memory helpers: independent target ABI assembly. 
 * Explicit bounded experimental contracts; no physical PDATA/IRQ inference.
 * Build each entry separately so no relocation or shared code cave is needed.
 */
#if HELPER==0
void w08_memory(void) __naked {
 __asm
 cjne r3,#1,00001$
 mov 0x83,r2
 mov 0x82,r1
 movx a,@dptr
 ret
00001$:
 jnc 00002$
 mov a,@r1
 ret
00002$:
 cjne r3,#0xfe,00003$
 movx a,@r1
 ret
00003$:
 mov 0x83,r2
 mov 0x82,r1
 clr a
 movc a,@a+dptr
 ret
 __endasm;
}
#elif HELPER==1
void w08_memory(void) __naked {
 __asm
 mov r0,a
 cjne r3,#1,00001$
 mov a,r1
 add a,0x82
 mov 0x82,a
 mov a,r2
 addc a,0x83
 mov 0x83,a
 mov a,r0
 movx @dptr,a
 ret
00001$:
 jnc 00002$
 mov a,0x82
 add a,r1
 xch a,r0
 mov @r0,a
 ret
00002$:
 cjne r3,#0xfe,00003$
 mov a,0x82
 add a,r1
 xch a,r0
 movx @r0,a
00003$:
 ret
 __endasm;
}
#elif HELPER==2 || HELPER==3
void w08_memory(void) __naked {
 __asm
 mov c,0xaf
 clr 0xaf
 mov 0x82,r5
 mov 0x83,r4
 mov 0x84,r7
 mov 0x85,r6
 mov 0x86,#0
00001$:
 inc 0x86
#if HELPER==2
 movx a,@dptr
#else
 clr a
 movc a,@a+dptr
#endif
 inc dptr
 dec 0x86
 movx @dptr,a
 inc dptr
 djnz r3,00001$
 mov 0xaf,c
 ret
 __endasm;
}
#else
#error unknown helper
#endif
