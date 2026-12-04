;--------------------------------------------------------
; File Created by SDCC : free open source ISO C Compiler
; Version 4.5.0 #15242 (Linux)
;--------------------------------------------------------
	.module jm_w2_long_submit24
	
	.optsdcc -mmcs51 --model-small
;--------------------------------------------------------
; Public variables in this module
;--------------------------------------------------------
	.globl _jm_long_submit
	.globl _jm_xwrite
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
;Allocation info for local variables in function 'jm_long_submit'
;------------------------------------------------------------
;port1         Allocated to registers r7 
;------------------------------------------------------------
;	jm_w2_long_submit24.c:6: void jm_long_submit(uint8_t port1){
;	-----------------------------------------
;	 function jm_long_submit
;	-----------------------------------------
_jm_long_submit:
	ar7 = 0x07
	ar6 = 0x06
	ar5 = 0x05
	ar4 = 0x04
	ar3 = 0x03
	ar2 = 0x02
	ar1 = 0x01
	ar0 = 0x00
	mov	r7, dpl
;	jm_w2_long_submit24.c:7: W(0x637c,0);
	mov	_jm_xwrite_PARM_2,#0x00
	mov	dptr,#0x637c
	push	ar7
	lcall	_jm_xwrite
	pop	ar7
;	jm_w2_long_submit24.c:8: W(0x637d,port1?0x58:0x11);
	mov	a,r7
	jz	00106$
	mov	r6,#0x58
	sjmp	00107$
00106$:
	mov	r6,#0x11
00107$:
	mov	_jm_xwrite_PARM_2,r6
	mov	dptr,#0x637d
	push	ar7
	lcall	_jm_xwrite
;	jm_w2_long_submit24.c:9: W(0x637e,0);
	mov	_jm_xwrite_PARM_2,#0x00
	mov	dptr,#0x637e
	lcall	_jm_xwrite
;	jm_w2_long_submit24.c:10: W(0x637f,0);
	mov	_jm_xwrite_PARM_2,#0x00
	mov	dptr,#0x637f
	lcall	_jm_xwrite
	pop	ar7
;	jm_w2_long_submit24.c:11: if(port1)W(0x5051,0x75);
	mov	a,r7
	jz	00102$
	mov	_jm_xwrite_PARM_2,#0x75
	mov	dptr,#0x5051
	push	ar7
	lcall	_jm_xwrite
	pop	ar7
	sjmp	00103$
00102$:
;	jm_w2_long_submit24.c:12: else W(0x007a,0x80);
	mov	_jm_xwrite_PARM_2,#0x80
	mov	dptr,#0x007a
	push	ar7
	lcall	_jm_xwrite
	pop	ar7
00103$:
;	jm_w2_long_submit24.c:13: W(0x6387,port1?3:1);
	mov	a,r7
	jz	00108$
	mov	r7,#0x03
	sjmp	00109$
00108$:
	mov	r7,#0x01
00109$:
	mov	_jm_xwrite_PARM_2,r7
	mov	dptr,#0x6387
;	jm_w2_long_submit24.c:14: }
	ljmp	_jm_xwrite
	.area CSEG    (CODE)
	.area CONST   (CODE)
	.area XINIT   (CODE)
	.area CABS    (ABS,CODE)
