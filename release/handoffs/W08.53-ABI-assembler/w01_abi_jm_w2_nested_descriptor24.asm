;--------------------------------------------------------
; File Created by SDCC : free open source ISO C Compiler
; Version 4.5.0 #15242 (Linux)
;--------------------------------------------------------
	.module jm_w2_nested_descriptor24
	
	.optsdcc -mmcs51 --model-small
;--------------------------------------------------------
; Public variables in this module
;--------------------------------------------------------
	.globl _jm_long_descriptor_prefix
	.globl _jm_nested_response_finish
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
_jm_long_descriptor_prefix_s_10000_6:
	.ds 3
;--------------------------------------------------------
; overlayable items in internal ram
;--------------------------------------------------------
	.area	OSEG    (OVR,DATA)
_jm_nested_response_finish_s_10000_3:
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
;Allocation info for local variables in function 'jm_nested_response_finish'
;------------------------------------------------------------
;s             Allocated with name '_jm_nested_response_finish_s_10000_3'
;------------------------------------------------------------
;	jm_w2_nested_descriptor24.c:16: uint8_t jm_nested_response_finish(jm_nested_response*s){
;	-----------------------------------------
;	 function jm_nested_response_finish
;	-----------------------------------------
_jm_nested_response_finish:
	ar7 = 0x07
	ar6 = 0x06
	ar5 = 0x05
	ar4 = 0x04
	ar3 = 0x03
	ar2 = 0x02
	ar1 = 0x01
	ar0 = 0x00
	mov	_jm_nested_response_finish_s_10000_3,dpl
	mov	(_jm_nested_response_finish_s_10000_3 + 1),dph
	mov	(_jm_nested_response_finish_s_10000_3 + 2),b
;	jm_w2_nested_descriptor24.c:17: s->saved_response=s->response;
	mov	a,#0x04
	add	a, _jm_nested_response_finish_s_10000_3
	mov	r2,a
	clr	a
	addc	a, (_jm_nested_response_finish_s_10000_3 + 1)
	mov	r3,a
	mov	r4,(_jm_nested_response_finish_s_10000_3 + 2)
	mov	a,#0x02
	add	a, _jm_nested_response_finish_s_10000_3
	mov	r0,a
	clr	a
	addc	a, (_jm_nested_response_finish_s_10000_3 + 1)
	mov	r1,a
	mov	r7,(_jm_nested_response_finish_s_10000_3 + 2)
	mov	dpl,r0
	mov	dph,r1
	mov	b,r7
	lcall	__gptrget
	mov	r5,a
	inc	dptr
	lcall	__gptrget
	mov	r6,a
	mov	dpl,r2
	mov	dph,r3
	mov	b,r4
	mov	a,r5
	lcall	__gptrput
	inc	dptr
	mov	a,r6
	lcall	__gptrput
;	jm_w2_nested_descriptor24.c:18: switch(s->response){
	mov	dpl,r0
	mov	dph,r1
	mov	b,r7
	lcall	__gptrget
	mov	r0,a
	inc	dptr
	lcall	__gptrget
	mov	r1,a
	cjne	r0,#0x3a,00134$
	cjne	r1,#0x67,00134$
	sjmp	00105$
00134$:
	cjne	r0,#0x52,00135$
	cjne	r1,#0xd2,00135$
	sjmp	00102$
00135$:
;	jm_w2_nested_descriptor24.c:20: case 0xd252:s->carry=1;break;
	cjne	r0,#0x97,00104$
	cjne	r1,#0xd2,00104$
	sjmp	00103$
00102$:
	mov	a,#0x07
	add	a, _jm_nested_response_finish_s_10000_3
	mov	r5,a
	clr	a
	addc	a, (_jm_nested_response_finish_s_10000_3 + 1)
	mov	r6,a
	mov	r7,(_jm_nested_response_finish_s_10000_3 + 2)
	mov	dpl,r5
	mov	dph,r6
	mov	b,r7
	mov	a,#0x01
	lcall	__gptrput
;	jm_w2_nested_descriptor24.c:21: case 0xd297:s->carry=0;break;
	sjmp	00105$
00103$:
	mov	a,#0x07
	add	a, _jm_nested_response_finish_s_10000_3
	mov	r5,a
	clr	a
	addc	a, (_jm_nested_response_finish_s_10000_3 + 1)
	mov	r6,a
	mov	r7,(_jm_nested_response_finish_s_10000_3 + 2)
	mov	dpl,r5
	mov	dph,r6
	mov	b,r7
	clr	a
	lcall	__gptrput
;	jm_w2_nested_descriptor24.c:22: default:return 0;
	sjmp	00105$
00104$:
	mov	dpl, #0x00
;	jm_w2_nested_descriptor24.c:23: }
	ret
00105$:
;	jm_w2_nested_descriptor24.c:24: if(!(s->flag22&2u))s->foreground=0xa58d;
	mov	a,#0x06
	add	a, _jm_nested_response_finish_s_10000_3
	mov	r5,a
	clr	a
	addc	a, (_jm_nested_response_finish_s_10000_3 + 1)
	mov	r6,a
	mov	r7,(_jm_nested_response_finish_s_10000_3 + 2)
	mov	dpl,r5
	mov	dph,r6
	mov	b,r7
	lcall	__gptrget
	jb	acc.1,00107$
	mov	r5,_jm_nested_response_finish_s_10000_3
	mov	r6,(_jm_nested_response_finish_s_10000_3 + 1)
	mov	r7,(_jm_nested_response_finish_s_10000_3 + 2)
	mov	dpl,r5
	mov	dph,r6
	mov	b,r7
	mov	a,#0x8d
	lcall	__gptrput
	inc	dptr
	mov	a,#0xa5
	lcall	__gptrput
00107$:
;	jm_w2_nested_descriptor24.c:25: return 1;
	mov	dpl, #0x01
;	jm_w2_nested_descriptor24.c:26: }
	ret
;------------------------------------------------------------
;Allocation info for local variables in function 'jm_long_descriptor_prefix'
;------------------------------------------------------------
;s             Allocated with name '_jm_long_descriptor_prefix_s_10000_6'
;i             Allocated to registers r1 
;v             Allocated to registers 
;------------------------------------------------------------
;	jm_w2_nested_descriptor24.c:31: void jm_long_descriptor_prefix(jm_long_prefix*s){
;	-----------------------------------------
;	 function jm_long_descriptor_prefix
;	-----------------------------------------
_jm_long_descriptor_prefix:
	mov	_jm_long_descriptor_prefix_s_10000_6,dpl
	mov	(_jm_long_descriptor_prefix_s_10000_6 + 1),dph
	mov	(_jm_long_descriptor_prefix_s_10000_6 + 2),b
;	jm_w2_nested_descriptor24.c:33: if(s->secondary){
	mov	a,#0x02
	add	a, _jm_long_descriptor_prefix_s_10000_6
	mov	r2,a
	clr	a
	addc	a, (_jm_long_descriptor_prefix_s_10000_6 + 1)
	mov	r3,a
	mov	r4,(_jm_long_descriptor_prefix_s_10000_6 + 2)
	mov	dpl,r2
	mov	dph,r3
	mov	b,r4
	lcall	__gptrget
	jz	00115$
;	jm_w2_nested_descriptor24.c:34: for(i=0;i<4;i++){v=R((uint16_t)(0x4c07u+i));W((uint16_t)(0x638cu+i),v);}
	mov	r1,#0x00
00105$:
	mov	ar0,r1
	mov	r7,#0x00
	mov	a,#0x07
	add	a, r0
	mov	r5,a
	mov	a,#0x4c
	addc	a, r7
	mov	r6,a
	mov	dpl,r5
	mov	dph,r6
	push	ar7
	push	ar4
	push	ar3
	push	ar2
	push	ar1
	push	ar0
	lcall	_jm_xread
	mov	_jm_xwrite_PARM_2,dpl
	pop	ar0
	pop	ar1
	pop	ar2
	pop	ar3
	pop	ar4
	pop	ar7
	mov	a,#0x8c
	add	a, r0
	mov	r0,a
	mov	a,#0x63
	addc	a, r7
	mov	r7,a
	mov	dpl,r0
	mov	dph,r7
	push	ar4
	push	ar3
	push	ar2
	push	ar1
	lcall	_jm_xwrite
	pop	ar1
	pop	ar2
	pop	ar3
	pop	ar4
	inc	r1
	cjne	r1,#0x04,00151$
00151$:
	jc	00105$
;	jm_w2_nested_descriptor24.c:36: for(i=0;i<4;i++){v=R((uint16_t)(0x4c07u+i));W((uint16_t)(0x6318u+i),v);}
00115$:
	mov	r7,#0x00
00107$:
	mov	ar6,r7
	mov	r5,#0x00
	mov	a,#0x07
	add	a, r6
	mov	r0,a
	mov	a,#0x4c
	addc	a, r5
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
	pop	ar4
	pop	ar5
	pop	ar6
	mov	a,#0x18
	add	a, r6
	mov	r6,a
	mov	a,#0x63
	addc	a, r5
	mov	r5,a
	mov	dpl,r6
	mov	dph,r5
	push	ar4
	push	ar3
	push	ar2
	lcall	_jm_xwrite
	pop	ar2
	pop	ar3
	pop	ar4
	pop	ar7
	inc	r7
	cjne	r7,#0x04,00153$
00153$:
	jc	00107$
;	jm_w2_nested_descriptor24.c:37: s->next=s->secondary?0x67b5:0x674b;
	mov	r5,_jm_long_descriptor_prefix_s_10000_6
	mov	r6,(_jm_long_descriptor_prefix_s_10000_6 + 1)
	mov	r7,(_jm_long_descriptor_prefix_s_10000_6 + 2)
	mov	dpl,r2
	mov	dph,r3
	mov	b,r4
	lcall	__gptrget
	jz	00111$
	mov	r3,#0xb5
	mov	r4,#0x67
	sjmp	00112$
00111$:
	mov	r3,#0x4b
	mov	r4,#0x67
00112$:
	mov	dpl,r5
	mov	dph,r6
	mov	b,r7
	mov	a,r3
	lcall	__gptrput
	inc	dptr
	mov	a,r4
;	jm_w2_nested_descriptor24.c:38: }
	ljmp	__gptrput
	.area CSEG    (CODE)
	.area CONST   (CODE)
	.area XINIT   (CODE)
	.area CABS    (ABS,CODE)
