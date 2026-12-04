;--------------------------------------------------------
; File Created by SDCC : free open source ISO C Compiler
; Version 4.5.0 #15242 (Linux)
;--------------------------------------------------------
	.module jm_w2_b2ea_tail24
	
	.optsdcc -mmcs51 --model-small
;--------------------------------------------------------
; Public variables in this module
;--------------------------------------------------------
	.globl _jm_b2ea_stage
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
;Allocation info for local variables in function 'jm_b2ea_stage'
;------------------------------------------------------------
;i             Allocated to registers r7 
;a             Allocated to registers 
;------------------------------------------------------------
;	jm_w2_b2ea_tail24.c:9: void jm_b2ea_stage(void){
;	-----------------------------------------
;	 function jm_b2ea_stage
;	-----------------------------------------
_jm_b2ea_stage:
	ar7 = 0x07
	ar6 = 0x06
	ar5 = 0x05
	ar4 = 0x04
	ar3 = 0x03
	ar2 = 0x02
	ar1 = 0x01
	ar0 = 0x00
;	jm_w2_b2ea_tail24.c:11: W(0x7018u,0x21u);
	mov	_jm_xwrite_PARM_2,#0x21
	mov	dptr,#0x7018
	lcall	_jm_xwrite
;	jm_w2_b2ea_tail24.c:12: for(i=0;i<12u;i++){a=R((uint16_t)(0x342cu+i));W((uint16_t)(0x6300u+i),a);}
	mov	r7,#0x00
00102$:
	mov	ar6,r7
	mov	r5,#0x00
	mov	a,#0x2c
	add	a, r6
	mov	r3,a
	mov	a,#0x34
	addc	a, r5
	mov	r4,a
	mov	dpl,r3
	mov	dph,r4
	push	ar7
	push	ar6
	push	ar5
	lcall	_jm_xread
	mov	_jm_xwrite_PARM_2,dpl
	pop	ar5
	pop	ar6
	mov	a,#0x63
	add	a, r5
	mov	r5,a
	mov	dpl,r6
	mov	dph,r5
	lcall	_jm_xwrite
	pop	ar7
	inc	r7
	cjne	r7,#0x0c,00119$
00119$:
	jc	00102$
;	jm_w2_b2ea_tail24.c:13: W(0x6310u,8u);W(0x6311u,0);W(0x6312u,0x0fu);W(0x6313u,0x27u);
	mov	_jm_xwrite_PARM_2,#0x08
	mov	dptr,#0x6310
	lcall	_jm_xwrite
	mov	_jm_xwrite_PARM_2,#0x00
	mov	dptr,#0x6311
	lcall	_jm_xwrite
	mov	_jm_xwrite_PARM_2,#0x0f
	mov	dptr,#0x6312
	lcall	_jm_xwrite
	mov	_jm_xwrite_PARM_2,#0x27
	mov	dptr,#0x6313
;	jm_w2_b2ea_tail24.c:14: }
	ljmp	_jm_xwrite
	.area CSEG    (CODE)
	.area CONST   (CODE)
	.area XINIT   (CODE)
	.area CABS    (ABS,CODE)
