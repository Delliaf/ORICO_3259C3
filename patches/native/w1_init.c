/* W1b0 startup initializers. Bounded equivalent instruction schedules.
 * No new calls, stack, static data, or MMIO meaning inferred.
 * Build each original allocation independently; do not use W2 bank policy.
 */
#if INIT==0
void w08_w1_init(void) __naked {
 __asm
 mov a,#0xab
 mov dptr,#0xe792
 movx @dptr,a
 inc dptr
 mov a,#0xf1
 movx @dptr,a
 ret
 __endasm;
}
#elif INIT==1
void w08_w1_init(void) __naked {
 __asm
 mov a,#0x32
 mov dptr,#0xf69d
 movx @dptr,a
 mov a,#0xfa
 .db 0x90,0xf6,0x9f ; retain exact single DPTR load
 movx @dptr,a
 mov a,#0xaa
 mov dptr,#0xe7c2
 movx @dptr,a
 inc dptr
 mov a,#0x8d
 movx @dptr,a
 ret
 __endasm;
}
#elif INIT==2
void w08_w1_init(void) __naked {
 __asm
 mov r7,#0xd9
 mov r6,#0xe7
 mov 0x2d,r7
 mov 0x2c,r6
 mov a,r6
 mov dptr,#0xe7dd
 movx @dptr,a
 inc dptr
 mov a,r7
 movx @dptr,a
 mov a,r6
 mov dptr,#0xe7db
 movx @dptr,a
 inc dptr
 mov a,r7
 movx @dptr,a
 mov a,#0xad
 mov dptr,#0xe7d9
 movx @dptr,a
 inc dptr
 mov a,#0xa0
 movx @dptr,a
 ret
 __endasm;
}
#else
#error unknown initializer
#endif
