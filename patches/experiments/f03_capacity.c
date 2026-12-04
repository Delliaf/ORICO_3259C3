/* EXP05: local capacity-table hypothesis, not hardware-qualified.
 * Entry 30D4 after EXP03 prefix. Table count is unsigned LE48,
 * same IRAM43 index as READ CAPACITY(16). Accept only
 * start + nonzero count <= table count, without a 48-bit wrap.
 * Selector0, stable descriptor/table, context index 0..7.
 * B saved on stack for MUL and byte sum, restore before original exit.
 */
void w08_unmap_capacity(void) __naked {
 __asm
 mov a,0x43
 anl a,#0xf8
 jz 00001$
 ljmp 0x3082
00001$:
 push 0xf0
 mov a,0x43
 mov b,#0x78
 mul ab
 add a,#0xfe
 mov r4,a
 mov a,b
 addc a,#0x4c
 mov r5,a
 mov r6,#0x0f
 mov r7,#0
00002$:
 mov dptr,#0x3a00
 mov a,r6
 add a,#0xf4
 jnc 00003$
 add a,#0x10
 mov 0x82,a
 movx a,@dptr
 sjmp 00004$
00003$:
 clr a
00004$:
 mov b,a
 mov 0x82,r6
 mov a,r7
 rrc a
 movx a,@dptr
 addc a,b
 mov b,a
 mov a,r7
 rlc a
 mov r7,a
 mov 0x82,r4
 mov 0x83,r5
 mov c,0xe2
 movx a,@dptr
 subb a,b
 mov a,r7
 anl a,#1
 mov 0xe1,c
 mov r7,a
 inc dptr
 mov r4,0x82
 mov r5,0x83
 dec r6
 cjne r6,#0x09,00002$
 mov a,r7
 pop 0xf0
 jz 00006$
 ljmp 0x3082
00006$:
 mov r4,#0x0f
 mov r5,#0x5e
00007$:
 mov dptr,#0x3a00
 mov 0x82,r4
 movx a,@dptr
 mov dptr,#0x3500
 mov 0x82,r5
 movx @dptr,a
 dec r4
 inc r5
 cjne r4,#0x09,00007$
 mov r4,#0x13
 mov r5,#0x58
00008$:
 mov dptr,#0x3a00
 mov 0x82,r4
 movx a,@dptr
 mov dptr,#0x3500
 mov 0x82,r5
 movx @dptr,a
 dec r4
 inc r5
 cjne r4,#0x0f,00008$
 mov r7,a
 mov r4,#0x3a
 mov r5,#0x08
 mov r6,#0x3a
 clr a
 add a,#0x3a
 mov a,r7
 ljmp 0x3168
 __endasm;
}
