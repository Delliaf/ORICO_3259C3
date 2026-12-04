;--------------------------------------------------------
; File Created by SDCC : free open source ISO C Compiler
; Version 4.5.0 #15242 (Linux)
;--------------------------------------------------------
	.module jm_w2_short_control24
	
	.optsdcc -mmcs51 --model-small
;--------------------------------------------------------
; Public variables in this module
;--------------------------------------------------------
	.globl _jm_short_final_enable
	.globl _jm_short_submit_preset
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
;Allocation info for local variables in function 'jm_short_submit_preset'
;------------------------------------------------------------
;port1         Allocated to registers r7 
;p             Allocated to registers r6 r7 
;------------------------------------------------------------
;	jm_w2_short_control24.c:8: void jm_short_submit_preset(uint8_t port1){
;	-----------------------------------------
;	 function jm_short_submit_preset
;	-----------------------------------------
_jm_short_submit_preset:
	ar7 = 0x07
	ar6 = 0x06
	ar5 = 0x05
	ar4 = 0x04
	ar3 = 0x03
	ar2 = 0x02
	ar1 = 0x01
	ar0 = 0x00
;	jm_w2_short_control24.c:9: uint16_t p=port1?0x5044u:0x0104u;
	mov	a,dpl
	jz	00103$
	mov	r6,#0x44
	mov	r7,#0x50
	sjmp	00104$
00103$:
	mov	r6,#0x04
	mov	r7,#0x01
00104$:
;	jm_w2_short_control24.c:10: W(p+0u,0);W(p+1u,0x64u);W(p+2u,0);W(p+3u,0);
	mov	_jm_xwrite_PARM_2,#0x00
	mov	dpl, r6
	mov	dph, r7
	push	ar7
	push	ar6
	lcall	_jm_xwrite
	pop	ar6
	pop	ar7
	mov	a,#0x01
	add	a, r6
	mov	r4,a
	clr	a
	addc	a, r7
	mov	r5,a
	mov	dpl,r4
	mov	dph,r5
	mov	_jm_xwrite_PARM_2,#0x64
	push	ar7
	push	ar6
	lcall	_jm_xwrite
	pop	ar6
	pop	ar7
	mov	a,#0x02
	add	a, r6
	mov	r4,a
	clr	a
	addc	a, r7
	mov	r5,a
	mov	dpl,r4
	mov	dph,r5
	mov	_jm_xwrite_PARM_2,#0x00
	push	ar7
	push	ar6
	lcall	_jm_xwrite
	pop	ar6
	pop	ar7
	mov	a,#0x03
	add	a, r6
	mov	r6,a
	clr	a
	addc	a, r7
	mov	r7,a
	mov	dpl,r6
	mov	dph,r7
	mov	_jm_xwrite_PARM_2,#0x00
;	jm_w2_short_control24.c:11: }
	ljmp	_jm_xwrite
;------------------------------------------------------------
;Allocation info for local variables in function 'jm_short_final_enable'
;------------------------------------------------------------
;port1         Allocated to registers r7 
;------------------------------------------------------------
;	jm_w2_short_control24.c:12: void jm_short_final_enable(uint8_t port1){
;	-----------------------------------------
;	 function jm_short_final_enable
;	-----------------------------------------
_jm_short_final_enable:
;	jm_w2_short_control24.c:13: if(port1){W(0x5050u,0x52u);}
	mov	a,dpl
	jz	00102$
	mov	_jm_xwrite_PARM_2,#0x52
	mov	dptr,#0x5050
	ljmp	_jm_xwrite
00102$:
;	jm_w2_short_control24.c:14: else{W(0x008au,0xa0u);W(0x0084u,0xffu);}
	mov	_jm_xwrite_PARM_2,#0xa0
	mov	dptr,#0x008a
	lcall	_jm_xwrite
	mov	_jm_xwrite_PARM_2,#0xff
	mov	dptr,#0x0084
;	jm_w2_short_control24.c:15: }
	ljmp	_jm_xwrite
	.area CSEG    (CODE)
	.area CONST   (CODE)
	.area XINIT   (CODE)
	.area CABS    (ABS,CODE)
