;--------------------------------------------------------
; File Created by SDCC : free open source ISO C Compiler
; Version 4.5.0 #15242 (Linux)
;--------------------------------------------------------
	.module jm_w2_status_wait24
	
	.optsdcc -mmcs51 --model-small
;--------------------------------------------------------
; Public variables in this module
;--------------------------------------------------------
	.globl _jm_status_followup
	.globl _jm_foreground_ready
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
_jm_status_followup_s_10000_4:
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
;Allocation info for local variables in function 'jm_status_followup'
;------------------------------------------------------------
;s             Allocated with name '_jm_status_followup_s_10000_4'
;a             Allocated to registers 
;------------------------------------------------------------
;	jm_w2_status_wait24.c:9: uint8_t jm_status_followup(jm_status*s){
;	-----------------------------------------
;	 function jm_status_followup
;	-----------------------------------------
_jm_status_followup:
	ar7 = 0x07
	ar6 = 0x06
	ar5 = 0x05
	ar4 = 0x04
	ar3 = 0x03
	ar2 = 0x02
	ar1 = 0x01
	ar0 = 0x00
	mov	_jm_status_followup_s_10000_4,dpl
	mov	(_jm_status_followup_s_10000_4 + 1),dph
	mov	(_jm_status_followup_s_10000_4 + 2),b
;	jm_w2_status_wait24.c:11: if(!jm_foreground_ready(s->flag20&1u))return 0;
	mov	a,#0x04
	add	a, _jm_status_followup_s_10000_4
	mov	r2,a
	clr	a
	addc	a, (_jm_status_followup_s_10000_4 + 1)
	mov	r3,a
	mov	r4,(_jm_status_followup_s_10000_4 + 2)
	mov	dpl,r2
	mov	dph,r3
	mov	b,r4
	lcall	__gptrget
	mov	r1,a
	mov	a,#0x01
	anl	a,r1
	mov	dpl,a
	push	ar4
	push	ar3
	push	ar2
	lcall	_jm_foreground_ready
	mov	a, dpl
	pop	ar2
	pop	ar3
	pop	ar4
	jnz	00102$
	mov	dpl,a
	ret
00102$:
;	jm_w2_status_wait24.c:12: s->foreground=0x551c;
	mov	r0,_jm_status_followup_s_10000_4
	mov	r1,(_jm_status_followup_s_10000_4 + 1)
	mov	r7,(_jm_status_followup_s_10000_4 + 2)
	mov	dpl,r0
	mov	dph,r1
	mov	b,r7
	mov	a,#0x1c
	lcall	__gptrput
	inc	dptr
	mov	a,#0x55
	lcall	__gptrput
;	jm_w2_status_wait24.c:13: s->flag24&=0xa7u;
	mov	a,#0x05
	add	a, _jm_status_followup_s_10000_4
	mov	r5,a
	clr	a
	addc	a, (_jm_status_followup_s_10000_4 + 1)
	mov	r6,a
	mov	r7,(_jm_status_followup_s_10000_4 + 2)
	mov	dpl,r5
	mov	dph,r6
	mov	b,r7
	lcall	__gptrget
	mov	r1,a
	anl	ar1,#0xa7
	mov	dpl,r5
	mov	dph,r6
	mov	b,r7
	mov	a,r1
	lcall	__gptrput
;	jm_w2_status_wait24.c:14: W(0x3fcf,0xff);W(0x4b0d,0);W(0x4b0e,0xff);
	mov	_jm_xwrite_PARM_2,#0xff
	mov	dptr,#0x3fcf
	push	ar7
	push	ar6
	push	ar5
	push	ar4
	push	ar3
	push	ar2
	lcall	_jm_xwrite
	mov	_jm_xwrite_PARM_2,#0x00
	mov	dptr,#0x4b0d
	lcall	_jm_xwrite
	mov	_jm_xwrite_PARM_2,#0xff
	mov	dptr,#0x4b0e
	lcall	_jm_xwrite
;	jm_w2_status_wait24.c:15: if(R(0x78e0))s->flag24|=1u;else s->flag24&=0xfeu;
	mov	dptr,#0x78e0
	lcall	_jm_xread
	mov	a, dpl
	pop	ar2
	pop	ar3
	pop	ar4
	pop	ar5
	pop	ar6
	pop	ar7
	jz	00104$
	mov	dpl,r5
	mov	dph,r6
	mov	b,r7
	lcall	__gptrget
	mov	r1,a
	orl	ar1,#0x01
	mov	dpl,r5
	mov	dph,r6
	mov	b,r7
	mov	a,r1
	lcall	__gptrput
	sjmp	00105$
00104$:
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
00105$:
;	jm_w2_status_wait24.c:16: if(s->flag20&4u)return 1;
	mov	dpl,r2
	mov	dph,r3
	mov	b,r4
	lcall	__gptrget
	mov	r7,a
	jnb	acc.2,00107$
	mov	dpl, #0x01
	ret
00107$:
;	jm_w2_status_wait24.c:17: if(s->flag20&1u){while(R(0x50e2)){a=R(0x502f);W(0x502f,a|0x80);}}
	mov	a,r7
	jnb	acc.0,00112$
00108$:
	mov	dptr,#0x50e2
	lcall	_jm_xread
	mov	a, dpl
	jz	00113$
	mov	dptr,#0x502f
	lcall	_jm_xread
	mov	a, dpl
	orl	a,#0x80
	mov	_jm_xwrite_PARM_2,a
	mov	dptr,#0x502f
	lcall	_jm_xwrite
	sjmp	00108$
00112$:
;	jm_w2_status_wait24.c:18: else{W(0x008b,0);W(0x008b,0);}
	mov	_jm_xwrite_PARM_2,#0x00
	mov	dptr,#0x008b
	lcall	_jm_xwrite
	mov	_jm_xwrite_PARM_2,#0x00
	mov	dptr,#0x008b
	lcall	_jm_xwrite
00113$:
;	jm_w2_status_wait24.c:19: return 1;
	mov	dpl, #0x01
;	jm_w2_status_wait24.c:20: }
	ret
	.area CSEG    (CODE)
	.area CONST   (CODE)
	.area XINIT   (CODE)
	.area CABS    (ABS,CODE)
