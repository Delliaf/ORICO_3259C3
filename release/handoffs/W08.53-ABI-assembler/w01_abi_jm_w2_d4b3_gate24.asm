;--------------------------------------------------------
; File Created by SDCC : free open source ISO C Compiler
; Version 4.5.0 #15242 (Linux)
;--------------------------------------------------------
	.module jm_w2_d4b3_gate24
	
	.optsdcc -mmcs51 --model-small
;--------------------------------------------------------
; Public variables in this module
;--------------------------------------------------------
	.globl _jm_d4b3_gate_prefix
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
_jm_d4b3_gate_prefix_s_10000_1:
	.ds 3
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
;Allocation info for local variables in function 'jm_d4b3_gate_prefix'
;------------------------------------------------------------
;s             Allocated with name '_jm_d4b3_gate_prefix_s_10000_1'
;------------------------------------------------------------
;	jm_w2_d4b3_gate24.c:8: uint8_t jm_d4b3_gate_prefix(jm_d4b3_gate *s){
;	-----------------------------------------
;	 function jm_d4b3_gate_prefix
;	-----------------------------------------
_jm_d4b3_gate_prefix:
	ar7 = 0x07
	ar6 = 0x06
	ar5 = 0x05
	ar4 = 0x04
	ar3 = 0x03
	ar2 = 0x02
	ar1 = 0x01
	ar0 = 0x00
	mov	_jm_d4b3_gate_prefix_s_10000_1,dpl
	mov	(_jm_d4b3_gate_prefix_s_10000_1 + 1),dph
	mov	(_jm_d4b3_gate_prefix_s_10000_1 + 2),b
;	jm_w2_d4b3_gate24.c:9: if(!(s->control21&0x08u)){
	mov	r2,_jm_d4b3_gate_prefix_s_10000_1
	mov	r3,(_jm_d4b3_gate_prefix_s_10000_1 + 1)
	mov	r4,(_jm_d4b3_gate_prefix_s_10000_1 + 2)
	mov	dpl,r2
	mov	dph,r3
	mov	b,r4
	lcall	__gptrget
	mov	r1,a
	jb	acc.3,00102$
;	jm_w2_d4b3_gate24.c:10: s->control21=(uint8_t)((s->control21&~0x0eu)|0x08u|
	mov	a,#0xf1
	anl	a,r1
	orl	a,#0x08
	mov	r1,a
;	jm_w2_d4b3_gate24.c:11: ((s->ie&1u)?0x04u:0u)|((s->ie&0x80u)?0x02u:0u));
	mov	a,#0x01
	add	a, _jm_d4b3_gate_prefix_s_10000_1
	mov	r0,a
	clr	a
	addc	a, (_jm_d4b3_gate_prefix_s_10000_1 + 1)
	mov	r6,a
	mov	r7,(_jm_d4b3_gate_prefix_s_10000_1 + 2)
	mov	dpl,r0
	mov	dph,r6
	mov	b,r7
	lcall	__gptrget
	mov	r7,a
	jnb	acc.0,00105$
	mov	r6,#0x04
	sjmp	00106$
00105$:
	mov	r6,#0x00
00106$:
	mov	a,r1
	orl	ar6,a
	mov	a,r7
	jnb	acc.7,00107$
	mov	r7,#0x02
	sjmp	00108$
00107$:
	mov	r7,#0x00
00108$:
	mov	a,r7
	orl	ar6,a
	mov	dpl,r2
	mov	dph,r3
	mov	b,r4
	mov	a,r6
	lcall	__gptrput
;	jm_w2_d4b3_gate24.c:12: s->saved_e8=s->e8;
	mov	a,#0x03
	add	a, _jm_d4b3_gate_prefix_s_10000_1
	mov	r5,a
	clr	a
	addc	a, (_jm_d4b3_gate_prefix_s_10000_1 + 1)
	mov	r6,a
	mov	r7,(_jm_d4b3_gate_prefix_s_10000_1 + 2)
	mov	a,#0x02
	add	a, _jm_d4b3_gate_prefix_s_10000_1
	mov	r2,a
	clr	a
	addc	a, (_jm_d4b3_gate_prefix_s_10000_1 + 1)
	mov	r3,a
	mov	r4,(_jm_d4b3_gate_prefix_s_10000_1 + 2)
	mov	dpl,r2
	mov	dph,r3
	mov	b,r4
	lcall	__gptrget
	mov	dpl,r5
	mov	dph,r6
	mov	b,r7
	lcall	__gptrput
;	jm_w2_d4b3_gate24.c:13: return 0;
	mov	dpl, #0x00
	ret
00102$:
;	jm_w2_d4b3_gate24.c:15: return 1;
	mov	dpl, #0x01
;	jm_w2_d4b3_gate24.c:16: }
	ret
	.area CSEG    (CODE)
	.area CONST   (CODE)
	.area XINIT   (CODE)
	.area CABS    (ABS,CODE)
