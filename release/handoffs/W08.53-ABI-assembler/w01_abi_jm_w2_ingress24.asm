;--------------------------------------------------------
; File Created by SDCC : free open source ISO C Compiler
; Version 4.5.0 #15242 (Linux)
;--------------------------------------------------------
	.module jm_w2_ingress24
	
	.optsdcc -mmcs51 --model-small
;--------------------------------------------------------
; Public variables in this module
;--------------------------------------------------------
	.globl _jm_ingress_select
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
_jm_ingress_select_s_10000_3:
	.ds 3
_jm_ingress_select_sloc0_1_0:
	.ds 3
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
;Allocation info for local variables in function 'jm_ingress_select'
;------------------------------------------------------------
;s             Allocated with name '_jm_ingress_select_s_10000_3'
;a             Allocated to registers 
;i             Allocated to registers r7 
;sloc0         Allocated with name '_jm_ingress_select_sloc0_1_0'
;------------------------------------------------------------
;	jm_w2_ingress24.c:8: void jm_ingress_select(jm_ingress*s){
;	-----------------------------------------
;	 function jm_ingress_select
;	-----------------------------------------
_jm_ingress_select:
	ar7 = 0x07
	ar6 = 0x06
	ar5 = 0x05
	ar4 = 0x04
	ar3 = 0x03
	ar2 = 0x02
	ar1 = 0x01
	ar0 = 0x00
	mov	_jm_ingress_select_s_10000_3,dpl
	mov	(_jm_ingress_select_s_10000_3 + 1),dph
	mov	(_jm_ingress_select_s_10000_3 + 2),b
;	jm_w2_ingress24.c:10: s->logical=R(0x780d)>>5;s->mapped=s->table[s->logical];
	mov	a,#0x04
	add	a, _jm_ingress_select_s_10000_3
	mov	r2,a
	clr	a
	addc	a, (_jm_ingress_select_s_10000_3 + 1)
	mov	r3,a
	mov	r4,(_jm_ingress_select_s_10000_3 + 2)
	mov	dptr,#0x780d
	push	ar4
	push	ar3
	push	ar2
	lcall	_jm_xread
	mov	r1, dpl
	pop	ar2
	pop	ar3
	pop	ar4
	mov	a,r1
	swap	a
	rr	a
	anl	a,#0x07
	mov	r1,a
	mov	dpl,r2
	mov	dph,r3
	mov	b,r4
	lcall	__gptrput
	mov	a,#0x05
	add	a, _jm_ingress_select_s_10000_3
	mov	_jm_ingress_select_sloc0_1_0,a
	clr	a
	addc	a, (_jm_ingress_select_s_10000_3 + 1)
	mov	(_jm_ingress_select_sloc0_1_0 + 1),a
	mov	(_jm_ingress_select_sloc0_1_0 + 2),(_jm_ingress_select_s_10000_3 + 2)
	mov	a,#0x0d
	add	a, _jm_ingress_select_s_10000_3
	mov	r5,a
	clr	a
	addc	a, (_jm_ingress_select_s_10000_3 + 1)
	mov	r6,a
	mov	r7,(_jm_ingress_select_s_10000_3 + 2)
	mov	a,r1
	add	a, r5
	mov	r5,a
	clr	a
	addc	a, r6
	mov	r6,a
	mov	dpl,r5
	mov	dph,r6
	mov	b,r7
	lcall	__gptrget
	mov	dpl,_jm_ingress_select_sloc0_1_0
	mov	dph,(_jm_ingress_select_sloc0_1_0 + 1)
	mov	b,(_jm_ingress_select_sloc0_1_0 + 2)
	lcall	__gptrput
;	jm_w2_ingress24.c:11: if(R(0x780c)&0x10){a=R(0x41f2);W(0x41f2,a|((uint8_t)(1u<<s->logical)));}
	mov	dptr,#0x780c
	push	ar4
	push	ar3
	push	ar2
	lcall	_jm_xread
	mov	a, dpl
	pop	ar2
	pop	ar3
	pop	ar4
	jnb	acc.4,00102$
	mov	dptr,#0x41f2
	push	ar4
	push	ar3
	push	ar2
	lcall	_jm_xread
	mov	r7, dpl
	pop	ar2
	pop	ar3
	pop	ar4
	mov	dpl,r2
	mov	dph,r3
	mov	b,r4
	lcall	__gptrget
	mov	b, a
	inc	b
	mov	a,#0x01
	sjmp	00159$
00158$:
	add	a,acc
00159$:
	djnz	b,00158$
	orl	a,r7
	mov	_jm_xwrite_PARM_2,a
	mov	dptr,#0x41f2
	lcall	_jm_xwrite
00102$:
;	jm_w2_ingress24.c:12: a=R(0x7019);W(0x7019,a&0x7f);
	mov	dptr,#0x7019
	lcall	_jm_xread
	mov	a, dpl
	anl	a,#0x7f
	mov	_jm_xwrite_PARM_2,a
	mov	dptr,#0x7019
	lcall	_jm_xwrite
;	jm_w2_ingress24.c:13: a=R(0x5056);W(0x5056,a|2);
	mov	dptr,#0x5056
	lcall	_jm_xread
	mov	a, dpl
	orl	a,#0x02
	mov	_jm_xwrite_PARM_2,a
	mov	dptr,#0x5056
	lcall	_jm_xwrite
;	jm_w2_ingress24.c:14: s->flag24|=0x10;
	mov	a,#0x0c
	add	a, _jm_ingress_select_s_10000_3
	mov	r5,a
	clr	a
	addc	a, (_jm_ingress_select_s_10000_3 + 1)
	mov	r6,a
	mov	r7,(_jm_ingress_select_s_10000_3 + 2)
	mov	dpl,r5
	mov	dph,r6
	mov	b,r7
	lcall	__gptrget
	mov	r4,a
	orl	ar4,#0x10
	mov	dpl,r5
	mov	dph,r6
	mov	b,r7
	mov	a,r4
	lcall	__gptrput
;	jm_w2_ingress24.c:15: for(i=0;i<6;i++)W(0x341c+i,0);
	mov	r7,#0x00
00107$:
	mov	ar5,r7
	mov	r6,#0x00
	mov	a,#0x1c
	add	a, r5
	mov	r5,a
	mov	a,#0x34
	addc	a, r6
	mov	r6,a
	mov	dpl,r5
	mov	dph,r6
	mov	_jm_xwrite_PARM_2,#0x00
	push	ar7
	lcall	_jm_xwrite
	pop	ar7
	inc	r7
	cjne	r7,#0x06,00160$
00160$:
	jc	00107$
;	jm_w2_ingress24.c:16: s->status=3;s->error=0;s->flag23&=0xfd;s->flag20&=0xfb;
	mov	a,#0x06
	add	a, _jm_ingress_select_s_10000_3
	mov	r5,a
	clr	a
	addc	a, (_jm_ingress_select_s_10000_3 + 1)
	mov	r6,a
	mov	r7,(_jm_ingress_select_s_10000_3 + 2)
	mov	dpl,r5
	mov	dph,r6
	mov	b,r7
	mov	a,#0x03
	lcall	__gptrput
	mov	a,#0x07
	add	a, _jm_ingress_select_s_10000_3
	mov	r5,a
	clr	a
	addc	a, (_jm_ingress_select_s_10000_3 + 1)
	mov	r6,a
	mov	r7,(_jm_ingress_select_s_10000_3 + 2)
	mov	dpl,r5
	mov	dph,r6
	mov	b,r7
	clr	a
	lcall	__gptrput
	mov	a,#0x0b
	add	a, _jm_ingress_select_s_10000_3
	mov	r5,a
	clr	a
	addc	a, (_jm_ingress_select_s_10000_3 + 1)
	mov	r6,a
	mov	r7,(_jm_ingress_select_s_10000_3 + 2)
	mov	dpl,r5
	mov	dph,r6
	mov	b,r7
	lcall	__gptrget
	mov	r4,a
	anl	ar4,#0xfd
	mov	dpl,r5
	mov	dph,r6
	mov	b,r7
	mov	a,r4
	lcall	__gptrput
	mov	a,#0x08
	add	a, _jm_ingress_select_s_10000_3
	mov	r2,a
	clr	a
	addc	a, (_jm_ingress_select_s_10000_3 + 1)
	mov	r3,a
	mov	r4,(_jm_ingress_select_s_10000_3 + 2)
	mov	dpl,r2
	mov	dph,r3
	mov	b,r4
	lcall	__gptrget
	mov	r1,a
	anl	ar1,#0xfb
	mov	dpl,r2
	mov	dph,r3
	mov	b,r4
	mov	a,r1
	lcall	__gptrput
;	jm_w2_ingress24.c:17: for(i=0;i<4;i++)W(0x3498+i,0);
	mov	r4,#0x00
00109$:
	mov	ar2,r4
	mov	r3,#0x00
	mov	a,#0x98
	add	a, r2
	mov	r2,a
	mov	a,#0x34
	addc	a, r3
	mov	r3,a
	mov	dpl,r2
	mov	dph,r3
	mov	_jm_xwrite_PARM_2,#0x00
	push	ar7
	push	ar6
	push	ar5
	push	ar4
	lcall	_jm_xwrite
	pop	ar4
	pop	ar5
	pop	ar6
	pop	ar7
	inc	r4
	cjne	r4,#0x04,00162$
00162$:
	jc	00109$
;	jm_w2_ingress24.c:18: s->flag22&=0xef;s->flag23&=0xfe;
	mov	a,#0x0a
	add	a, _jm_ingress_select_s_10000_3
	mov	r2,a
	clr	a
	addc	a, (_jm_ingress_select_s_10000_3 + 1)
	mov	r3,a
	mov	r4,(_jm_ingress_select_s_10000_3 + 2)
	mov	dpl,r2
	mov	dph,r3
	mov	b,r4
	lcall	__gptrget
	mov	r1,a
	anl	ar1,#0xef
	mov	dpl,r2
	mov	dph,r3
	mov	b,r4
	mov	a,r1
	lcall	__gptrput
	mov	dpl,r5
	mov	dph,r6
	mov	b,r7
	lcall	__gptrget
	mov	r1,a
	anl	ar1,#0xfe
	mov	dpl,r5
	mov	dph,r6
	mov	b,r7
	mov	a,r1
	lcall	__gptrput
;	jm_w2_ingress24.c:19: a=R(0x5082);W(0x5082,a&0xf9);
	mov	dptr,#0x5082
	push	ar4
	push	ar3
	push	ar2
	lcall	_jm_xread
	mov	a, dpl
	anl	a,#0xf9
	mov	_jm_xwrite_PARM_2,a
	mov	dptr,#0x5082
	lcall	_jm_xwrite
	pop	ar2
	pop	ar3
	pop	ar4
;	jm_w2_ingress24.c:20: if(!(s->flag21&0x80))s->flag22|=0x10;
	mov	a,#0x09
	add	a, _jm_ingress_select_s_10000_3
	mov	r5,a
	clr	a
	addc	a, (_jm_ingress_select_s_10000_3 + 1)
	mov	r6,a
	mov	r7,(_jm_ingress_select_s_10000_3 + 2)
	mov	dpl,r5
	mov	dph,r6
	mov	b,r7
	lcall	__gptrget
	jb	acc.7,00106$
	mov	dpl,r2
	mov	dph,r3
	mov	b,r4
	lcall	__gptrget
	mov	r1,a
	orl	ar1,#0x10
	mov	dpl,r2
	mov	dph,r3
	mov	b,r4
	mov	a,r1
	lcall	__gptrput
00106$:
;	jm_w2_ingress24.c:21: s->flag22|=2;s->flag21&=0xef;
	mov	dpl,r2
	mov	dph,r3
	mov	b,r4
	lcall	__gptrget
	mov	r1,a
	orl	ar1,#0x02
	mov	dpl,r2
	mov	dph,r3
	mov	b,r4
	mov	a,r1
	lcall	__gptrput
	mov	dpl,r5
	mov	dph,r6
	mov	b,r7
	lcall	__gptrget
	mov	r4,a
	anl	ar4,#0xef
	mov	dpl,r5
	mov	dph,r6
	mov	b,r7
	mov	a,r4
	lcall	__gptrput
;	jm_w2_ingress24.c:22: s->response=0x7b0d;s->foreground=0x7710;
	mov	a,#0x02
	add	a, _jm_ingress_select_s_10000_3
	mov	r5,a
	clr	a
	addc	a, (_jm_ingress_select_s_10000_3 + 1)
	mov	r6,a
	mov	r7,(_jm_ingress_select_s_10000_3 + 2)
	mov	dpl,r5
	mov	dph,r6
	mov	b,r7
	mov	a,#0x0d
	lcall	__gptrput
	inc	dptr
	mov	a,#0x7b
	lcall	__gptrput
	mov	r5,_jm_ingress_select_s_10000_3
	mov	r6,(_jm_ingress_select_s_10000_3 + 1)
	mov	r7,(_jm_ingress_select_s_10000_3 + 2)
	mov	dpl,r5
	mov	dph,r6
	mov	b,r7
	mov	a,#0x10
	lcall	__gptrput
	inc	dptr
	mov	a,#0x77
;	jm_w2_ingress24.c:23: }
	ljmp	__gptrput
	.area CSEG    (CODE)
	.area CONST   (CODE)
	.area XINIT   (CODE)
	.area CABS    (ABS,CODE)
