;--------------------------------------------------------
; File Created by SDCC : free open source ISO C Compiler
; Version 4.5.0 #15242 (Linux)
;--------------------------------------------------------
	.module jm_w2_irq_completion24
	
	.optsdcc -mmcs51 --model-small
;--------------------------------------------------------
; Public variables in this module
;--------------------------------------------------------
	.globl _jm_long_completion_tail
	.globl _jm_d4b3_d724
	.globl _jm_d4b3_dc55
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
	.area	OSEG    (OVR,DATA)
	.area	OSEG    (OVR,DATA)
_jm_d4b3_d724_s_10000_5:
	.ds 3
_jm_d4b3_d724_sloc0_1_0:
	.ds 3
_jm_d4b3_d724_sloc1_1_0:
	.ds 1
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
;Allocation info for local variables in function 'jm_d4b3_dc55'
;------------------------------------------------------------
;s             Allocated to registers r5 r6 r7 
;------------------------------------------------------------
;	jm_w2_irq_completion24.c:13: void jm_d4b3_dc55(jm_d4b3_gate *s){
;	-----------------------------------------
;	 function jm_d4b3_dc55
;	-----------------------------------------
_jm_d4b3_dc55:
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
;	jm_w2_irq_completion24.c:14: s->e8=2u;
	mov	a,#0x02
	add	a, r5
	mov	r2,a
	clr	a
	addc	a, r6
	mov	r3,a
	mov	ar4,r7
	mov	dpl,r2
	mov	dph,r3
	mov	b,r4
	mov	a,#0x02
	lcall	__gptrput
;	jm_w2_irq_completion24.c:15: s->ie=(uint8_t)(s->ie&0x7eu);
	inc	r5
	cjne	r5,#0x00,00103$
	inc	r6
00103$:
	mov	dpl,r5
	mov	dph,r6
	mov	b,r7
	lcall	__gptrget
	mov	r4,a
	anl	ar4,#0x7e
	mov	dpl,r5
	mov	dph,r6
	mov	b,r7
	mov	a,r4
;	jm_w2_irq_completion24.c:16: }
	ljmp	__gptrput
;------------------------------------------------------------
;Allocation info for local variables in function 'jm_d4b3_d724'
;------------------------------------------------------------
;s             Allocated with name '_jm_d4b3_d724_s_10000_5'
;sloc0         Allocated with name '_jm_d4b3_d724_sloc0_1_0'
;sloc1         Allocated with name '_jm_d4b3_d724_sloc1_1_0'
;------------------------------------------------------------
;	jm_w2_irq_completion24.c:19: void jm_d4b3_d724(jm_d4b3_gate *s){
;	-----------------------------------------
;	 function jm_d4b3_d724
;	-----------------------------------------
_jm_d4b3_d724:
	mov	_jm_d4b3_d724_s_10000_5,dpl
	mov	(_jm_d4b3_d724_s_10000_5 + 1),dph
	mov	(_jm_d4b3_d724_s_10000_5 + 2),b
;	jm_w2_irq_completion24.c:20: if(s->control21&8u){
	mov	r2,_jm_d4b3_d724_s_10000_5
	mov	r3,(_jm_d4b3_d724_s_10000_5 + 1)
	mov	r4,(_jm_d4b3_d724_s_10000_5 + 2)
	mov	dpl,r2
	mov	dph,r3
	mov	b,r4
	lcall	__gptrget
	mov	r1,a
	jb	acc.3,00127$
	ret
00127$:
;	jm_w2_irq_completion24.c:21: s->ie=(uint8_t)((s->ie&0x7eu)|((s->control21&4u)?1u:0u)|
	mov	a,#0x01
	add	a, _jm_d4b3_d724_s_10000_5
	mov	_jm_d4b3_d724_sloc0_1_0,a
	clr	a
	addc	a, (_jm_d4b3_d724_s_10000_5 + 1)
	mov	(_jm_d4b3_d724_sloc0_1_0 + 1),a
	mov	(_jm_d4b3_d724_sloc0_1_0 + 2),(_jm_d4b3_d724_s_10000_5 + 2)
	mov	dpl,_jm_d4b3_d724_sloc0_1_0
	mov	dph,(_jm_d4b3_d724_sloc0_1_0 + 1)
	mov	b,(_jm_d4b3_d724_sloc0_1_0 + 2)
	lcall	__gptrget
	mov	r0,a
	anl	ar0,#0x7e
	mov	a,r1
	jnb	acc.2,00105$
	mov	_jm_d4b3_d724_sloc1_1_0,#0x01
	sjmp	00106$
00105$:
	mov	_jm_d4b3_d724_sloc1_1_0,#0x00
00106$:
	mov	r7,_jm_d4b3_d724_sloc1_1_0
	mov	a,r0
	orl	ar7,a
;	jm_w2_irq_completion24.c:22: ((s->control21&2u)?0x80u:0u));
	mov	a,r1
	jnb	acc.1,00107$
	mov	r6,#0x80
	sjmp	00108$
00107$:
	mov	r6,#0x00
00108$:
	mov	a,r6
	orl	ar7,a
	mov	dpl,_jm_d4b3_d724_sloc0_1_0
	mov	dph,(_jm_d4b3_d724_sloc0_1_0 + 1)
	mov	b,(_jm_d4b3_d724_sloc0_1_0 + 2)
	mov	a,r7
	lcall	__gptrput
;	jm_w2_irq_completion24.c:23: s->e8=s->saved_e8;
	mov	a,#0x02
	add	a, _jm_d4b3_d724_s_10000_5
	mov	_jm_d4b3_d724_sloc0_1_0,a
	clr	a
	addc	a, (_jm_d4b3_d724_s_10000_5 + 1)
	mov	(_jm_d4b3_d724_sloc0_1_0 + 1),a
	mov	(_jm_d4b3_d724_sloc0_1_0 + 2),(_jm_d4b3_d724_s_10000_5 + 2)
	mov	a,#0x03
	add	a, _jm_d4b3_d724_s_10000_5
	mov	r0,a
	clr	a
	addc	a, (_jm_d4b3_d724_s_10000_5 + 1)
	mov	r1,a
	mov	r7,(_jm_d4b3_d724_s_10000_5 + 2)
	mov	dpl,r0
	mov	dph,r1
	mov	b,r7
	lcall	__gptrget
	mov	dpl,_jm_d4b3_d724_sloc0_1_0
	mov	dph,(_jm_d4b3_d724_sloc0_1_0 + 1)
	mov	b,(_jm_d4b3_d724_sloc0_1_0 + 2)
	lcall	__gptrput
;	jm_w2_irq_completion24.c:24: s->control21=(uint8_t)(s->control21&~8u);
	mov	dpl,r2
	mov	dph,r3
	mov	b,r4
	lcall	__gptrget
	mov	r7,a
	anl	ar7,#0xf7
	mov	dpl,r2
	mov	dph,r3
	mov	b,r4
	mov	a,r7
;	jm_w2_irq_completion24.c:26: }
	ljmp	__gptrput
;------------------------------------------------------------
;Allocation info for local variables in function 'jm_long_completion_tail'
;------------------------------------------------------------
;s             Allocated to registers r5 r6 r7 
;i             Allocated to registers r4 
;a             Allocated to registers 
;------------------------------------------------------------
;	jm_w2_irq_completion24.c:30: void jm_long_completion_tail(jm_long_complete *s){
;	-----------------------------------------
;	 function jm_long_completion_tail
;	-----------------------------------------
_jm_long_completion_tail:
	mov	r5, dpl
	mov	r6, dph
	mov	r7, b
;	jm_w2_irq_completion24.c:32: W(0x7094u,0);
	mov	_jm_xwrite_PARM_2,#0x00
	mov	dptr,#0x7094
	push	ar7
	push	ar6
	push	ar5
	lcall	_jm_xwrite
;	jm_w2_irq_completion24.c:33: W(0x7018u,0x21u);
	mov	_jm_xwrite_PARM_2,#0x21
	mov	dptr,#0x7018
	lcall	_jm_xwrite
	pop	ar5
	pop	ar6
	pop	ar7
;	jm_w2_irq_completion24.c:34: for(i=0;i<12u;i++){a=R((uint16_t)(0x343eu+i));W((uint16_t)(0x6300u+i),a);}
	mov	r4,#0x00
00102$:
	mov	ar3,r4
	mov	r2,#0x00
	mov	a,#0x3e
	add	a, r3
	mov	r0,a
	mov	a,#0x34
	addc	a, r2
	mov	r1,a
	mov	dpl,r0
	mov	dph,r1
	push	ar7
	push	ar6
	push	ar5
	push	ar4
	push	ar3
	push	ar2
	lcall	_jm_xread
	mov	_jm_xwrite_PARM_2,dpl
	pop	ar2
	pop	ar3
	mov	a,#0x63
	add	a, r2
	mov	r2,a
	mov	dpl,r3
	mov	dph,r2
	lcall	_jm_xwrite
	pop	ar4
	pop	ar5
	pop	ar6
	pop	ar7
	inc	r4
	cjne	r4,#0x0c,00119$
00119$:
	jc	00102$
;	jm_w2_irq_completion24.c:35: W(0x6310u,8u);W(0x6311u,0);W(0x6312u,s->mapped);W(0x6313u,0x27u);
	mov	_jm_xwrite_PARM_2,#0x08
	mov	dptr,#0x6310
	push	ar7
	push	ar6
	push	ar5
	lcall	_jm_xwrite
	mov	_jm_xwrite_PARM_2,#0x00
	mov	dptr,#0x6311
	lcall	_jm_xwrite
	pop	ar5
	pop	ar6
	pop	ar7
	mov	a,#0x02
	add	a, r5
	mov	r2,a
	clr	a
	addc	a, r6
	mov	r3,a
	mov	ar4,r7
	mov	dpl,r2
	mov	dph,r3
	mov	b,r4
	lcall	__gptrget
	mov	_jm_xwrite_PARM_2,a
	mov	dptr,#0x6312
	push	ar7
	push	ar6
	push	ar5
	lcall	_jm_xwrite
	mov	_jm_xwrite_PARM_2,#0x27
	mov	dptr,#0x6313
	lcall	_jm_xwrite
	pop	ar5
	pop	ar6
	pop	ar7
;	jm_w2_irq_completion24.c:36: s->foreground=0xabd3;
	mov	dpl,r5
	mov	dph,r6
	mov	b,r7
	mov	a,#0xd3
	lcall	__gptrput
	inc	dptr
	mov	a,#0xab
;	jm_w2_irq_completion24.c:37: }
	ljmp	__gptrput
	.area CSEG    (CODE)
	.area CONST   (CODE)
	.area XINIT   (CODE)
	.area CABS    (ABS,CODE)
