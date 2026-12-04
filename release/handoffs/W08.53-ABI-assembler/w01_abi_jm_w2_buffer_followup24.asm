;--------------------------------------------------------
; File Created by SDCC : free open source ISO C Compiler
; Version 4.5.0 #15242 (Linux)
;--------------------------------------------------------
	.module jm_w2_buffer_followup24
	
	.optsdcc -mmcs51 --model-small
;--------------------------------------------------------
; Public variables in this module
;--------------------------------------------------------
	.globl _jm_buffer_followup
	.globl _jm_xwrite
	.globl _jm_xread
;--------------------------------------------------------
; special function registers
;--------------------------------------------------------
	.area RSEG    (ABS,DATA)
	.org 0x0000
;--------------------------------------------------------
; special function bits
;--------------------------------------------------------
	.area RSEG    (ABS,DATA)
	.org 0x0000
;--------------------------------------------------------
; overlayable register banks
;--------------------------------------------------------
	.area REG_BANK_0	(REL,OVR,DATA)
	.ds 8
;--------------------------------------------------------
; internal ram data
;--------------------------------------------------------
	.area DSEG    (DATA)
;--------------------------------------------------------
; overlayable items in internal ram
;--------------------------------------------------------
;--------------------------------------------------------
; indirectly addressable internal ram data
;--------------------------------------------------------
	.area ISEG    (DATA)
;--------------------------------------------------------
; absolute internal ram data
;--------------------------------------------------------
	.area IABS    (ABS,DATA)
	.area IABS    (ABS,DATA)
;--------------------------------------------------------
; bit data
;--------------------------------------------------------
	.area BSEG    (BIT)
;--------------------------------------------------------
; paged external ram data
;--------------------------------------------------------
	.area PSEG    (PAG,XDATA)
;--------------------------------------------------------
; uninitialized external ram data
;--------------------------------------------------------
	.area XSEG    (XDATA)
;--------------------------------------------------------
; absolute external ram data
;--------------------------------------------------------
	.area XABS    (ABS,XDATA)
;--------------------------------------------------------
; initialized external ram data
;--------------------------------------------------------
	.area XISEG   (XDATA)
	.area HOME    (CODE)
	.area GSINIT0 (CODE)
	.area GSINIT1 (CODE)
	.area GSINIT2 (CODE)
	.area GSINIT3 (CODE)
	.area GSINIT4 (CODE)
	.area GSINIT5 (CODE)
	.area GSINIT  (CODE)
	.area GSFINAL (CODE)
	.area CSEG    (CODE)
;--------------------------------------------------------
; global & static initialisations
;--------------------------------------------------------
	.area HOME    (CODE)
	.area GSINIT  (CODE)
	.area GSFINAL (CODE)
	.area GSINIT  (CODE)
;--------------------------------------------------------
; Home
;--------------------------------------------------------
	.area HOME    (CODE)
	.area HOME    (CODE)
;--------------------------------------------------------
; code
;--------------------------------------------------------
	.area CSEG    (CODE)
;------------------------------------------------------------
;Allocation info for local variables in function 'jm_buffer_followup'
;------------------------------------------------------------
;s             Allocated to registers r5 r6 r7 
;hi            Allocated to registers r4 
;lo            Allocated to registers 
;------------------------------------------------------------
;	jm_w2_buffer_followup24.c:10: void jm_buffer_followup(jm_data_prepare*s){
;	-----------------------------------------
;	 function jm_buffer_followup
;	-----------------------------------------
_jm_buffer_followup:
	ar7 = 0x07
	ar6 = 0x06
	ar5 = 0x05
	ar4 = 0x04
	ar3 = 0x03
	ar2 = 0x02
	ar1 = 0x01
	ar0 = 0x00
	mov	r5, dpl
	mov	r6, dph
	mov	r7, b
;	jm_w2_buffer_followup24.c:12: if((R(0x7026)&1u)||(R(0x6387)&1u)||(R(0x714c)&1u))return;
	mov	dptr,#0x7026
	push	ar7
	push	ar6
	push	ar5
	lcall	_jm_xread
	mov	a, dpl
	pop	ar5
	pop	ar6
	pop	ar7
	jb	acc.0,00101$
	mov	dptr,#0x6387
	push	ar7
	push	ar6
	push	ar5
	lcall	_jm_xread
	mov	a, dpl
	pop	ar5
	pop	ar6
	pop	ar7
	jb	acc.0,00101$
	mov	dptr,#0x714c
	push	ar7
	push	ar6
	push	ar5
	lcall	_jm_xread
	mov	a, dpl
	pop	ar5
	pop	ar6
	pop	ar7
	jnb	acc.0,00102$
00101$:
	ret
00102$:
;	jm_w2_buffer_followup24.c:13: W(0x7020,0);W(0x7021,0x3a);
	mov	_jm_xwrite_PARM_2,#0x00
	mov	dptr,#0x7020
	push	ar7
	push	ar6
	push	ar5
	lcall	_jm_xwrite
	mov	_jm_xwrite_PARM_2,#0x3a
	mov	dptr,#0x7021
	lcall	_jm_xwrite
;	jm_w2_buffer_followup24.c:14: hi=R(0x341c);lo=R(0x341d);W(0x7024,lo);W(0x7025,hi);
	mov	dptr,#0x341c
	lcall	_jm_xread
	mov	r4, dpl
	mov	dptr,#0x341d
	push	ar4
	lcall	_jm_xread
	mov	r3, dpl
	mov	_jm_xwrite_PARM_2,r3
	mov	dptr,#0x7024
	push	ar3
	lcall	_jm_xwrite
	pop	ar3
	pop	ar4
	mov	_jm_xwrite_PARM_2,r4
	mov	dptr,#0x7025
	push	ar4
	push	ar3
	lcall	_jm_xwrite
	pop	ar3
	pop	ar4
	pop	ar5
	pop	ar6
	pop	ar7
;	jm_w2_buffer_followup24.c:15: if(s->flag20&1u){
	mov	a,#0x05
	add	a, r5
	mov	r0,a
	clr	a
	addc	a, r6
	mov	r1,a
	mov	ar2,r7
	mov	dpl,r0
	mov	dph,r1
	mov	b,r2
	lcall	__gptrget
	jnb	acc.0,00106$
;	jm_w2_buffer_followup24.c:16: W(0x5040,lo);W(0x5041,hi);W(0x5042,0);W(0x5043,0);
	mov	_jm_xwrite_PARM_2,r3
	mov	dptr,#0x5040
	push	ar7
	push	ar6
	push	ar5
	push	ar4
	lcall	_jm_xwrite
	pop	ar4
	mov	_jm_xwrite_PARM_2,r4
	mov	dptr,#0x5041
	lcall	_jm_xwrite
	mov	_jm_xwrite_PARM_2,#0x00
	mov	dptr,#0x5042
	lcall	_jm_xwrite
	mov	_jm_xwrite_PARM_2,#0x00
	mov	dptr,#0x5043
	lcall	_jm_xwrite
;	jm_w2_buffer_followup24.c:17: W(0x7022,0);W(0x7023,0x58);W(0x5051,0x15);
	mov	_jm_xwrite_PARM_2,#0x00
	mov	dptr,#0x7022
	lcall	_jm_xwrite
	mov	_jm_xwrite_PARM_2,#0x58
	mov	dptr,#0x7023
	lcall	_jm_xwrite
	mov	_jm_xwrite_PARM_2,#0x15
	mov	dptr,#0x5051
	lcall	_jm_xwrite
	pop	ar5
	pop	ar6
	pop	ar7
	sjmp	00107$
00106$:
;	jm_w2_buffer_followup24.c:19: hi=R(0x341c);lo=R(0x341d);W(0x0100,lo);W(0x0101,hi);W(0x0102,0);W(0x0103,0);
	mov	dptr,#0x341c
	push	ar7
	push	ar6
	push	ar5
	lcall	_jm_xread
	mov	r4, dpl
	mov	dptr,#0x341d
	push	ar4
	lcall	_jm_xread
	mov	_jm_xwrite_PARM_2,dpl
	mov	dptr,#0x0100
	lcall	_jm_xwrite
	pop	ar4
	mov	_jm_xwrite_PARM_2,r4
	mov	dptr,#0x0101
	lcall	_jm_xwrite
	mov	_jm_xwrite_PARM_2,#0x00
	mov	dptr,#0x0102
	lcall	_jm_xwrite
	mov	_jm_xwrite_PARM_2,#0x00
	mov	dptr,#0x0103
	lcall	_jm_xwrite
;	jm_w2_buffer_followup24.c:20: W(0x7022,0);W(0x7023,0x11);W(0x007a,0x80);
	mov	_jm_xwrite_PARM_2,#0x00
	mov	dptr,#0x7022
	lcall	_jm_xwrite
	mov	_jm_xwrite_PARM_2,#0x11
	mov	dptr,#0x7023
	lcall	_jm_xwrite
	mov	_jm_xwrite_PARM_2,#0x80
	mov	dptr,#0x007a
	lcall	_jm_xwrite
	pop	ar5
	pop	ar6
	pop	ar7
00107$:
;	jm_w2_buffer_followup24.c:22: W(0x7026,1);while(R(0x7026)&1u){}s->foreground=0xa58d;
	mov	_jm_xwrite_PARM_2,#0x01
	mov	dptr,#0x7026
	push	ar7
	push	ar6
	push	ar5
	lcall	_jm_xwrite
	pop	ar5
	pop	ar6
	pop	ar7
00108$:
	mov	dptr,#0x7026
	push	ar7
	push	ar6
	push	ar5
	lcall	_jm_xread
	mov	a, dpl
	pop	ar5
	pop	ar6
	pop	ar7
	jb	acc.0,00108$
	mov	dpl,r5
	mov	dph,r6
	mov	b,r7
	mov	a,#0x8d
	lcall	__gptrput
	inc	dptr
	mov	a,#0xa5
;	jm_w2_buffer_followup24.c:23: }
	ljmp	__gptrput
	.area CSEG    (CODE)
	.area CONST   (CODE)
	.area XINIT   (CODE)
	.area CABS    (ABS,CODE)
