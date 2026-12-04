;--------------------------------------------------------
; File Created by SDCC : free open source ISO C Compiler
; Version 4.5.0 #15242 (Linux)
;--------------------------------------------------------
	.module jm_w2_inquiry24
	
	.optsdcc -mmcs51 --model-small
;--------------------------------------------------------
; Public variables in this module
;--------------------------------------------------------
	.globl _jm_inquiry_b1
	.globl _jm_cdb_control
	.globl _jm_xwrite
	.globl _jm_xread
	.globl _jm_cdb_control_PARM_2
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
_jm_cdb_control_PARM_2:
	.ds 1
_jm_inquiry_b1_s_10000_8:
	.ds 3
_jm_inquiry_b1_sloc0_1_0:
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
;Allocation info for local variables in function 'reject'
;------------------------------------------------------------
;s             Allocated to registers r5 r6 r7 
;------------------------------------------------------------
;	jm_w2_inquiry24.c:8: static void reject(jm_inquiry*s){
;	-----------------------------------------
;	 function reject
;	-----------------------------------------
_reject:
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
;	jm_w2_inquiry24.c:9: if(s->logical<15)W(0x3488u+s->logical,4);
	mov	ar2,r5
	mov	ar3,r6
	mov	ar4,r7
	mov	dpl,r2
	mov	dph,r3
	mov	b,r4
	lcall	__gptrget
	mov	r4,a
	cjne	r4,#0x0f,00111$
00111$:
	jnc	00102$
	mov	r3,#0x00
	mov	a,#0x88
	add	a, r4
	mov	r4,a
	mov	a,#0x34
	addc	a, r3
	mov	r3,a
	mov	dpl,r4
	mov	dph,r3
	mov	_jm_xwrite_PARM_2,#0x04
	push	ar7
	push	ar6
	push	ar5
	lcall	_jm_xwrite
	pop	ar5
	pop	ar6
	pop	ar7
00102$:
;	jm_w2_inquiry24.c:10: s->status=3;s->error=1;
	mov	a,#0x04
	add	a, r5
	mov	r2,a
	clr	a
	addc	a, r6
	mov	r3,a
	mov	ar4,r7
	mov	dpl,r2
	mov	dph,r3
	mov	b,r4
	mov	a,#0x03
	lcall	__gptrput
	mov	a,#0x05
	add	a, r5
	mov	r5,a
	clr	a
	addc	a, r6
	mov	r6,a
	mov	dpl,r5
	mov	dph,r6
	mov	b,r7
	mov	a,#0x01
;	jm_w2_inquiry24.c:11: }
	ljmp	__gptrput
;------------------------------------------------------------
;Allocation info for local variables in function 'jm_cdb_control'
;------------------------------------------------------------
;offset        Allocated with name '_jm_cdb_control_PARM_2'
;s             Allocated to registers r5 r6 r7 
;------------------------------------------------------------
;	jm_w2_inquiry24.c:12: uint8_t jm_cdb_control(jm_inquiry*s,uint8_t offset){
;	-----------------------------------------
;	 function jm_cdb_control
;	-----------------------------------------
_jm_cdb_control:
	mov	r5, dpl
	mov	r6, dph
	mov	r7, b
;	jm_w2_inquiry24.c:13: if(R(0x35dfu+offset)){reject(s);return 1;}
	mov	r4,_jm_cdb_control_PARM_2
	mov	r3,#0x00
	mov	a,#0xdf
	add	a, r4
	mov	r4,a
	mov	a,#0x35
	addc	a, r3
	mov	r3,a
	mov	dpl,r4
	mov	dph,r3
	push	ar7
	push	ar6
	push	ar5
	lcall	_jm_xread
	mov	a, dpl
	pop	ar5
	pop	ar6
	pop	ar7
	jz	00102$
	mov	dpl, r5
	mov	dph, r6
	mov	b, r7
	lcall	_reject
	mov	dpl, #0x01
	ret
00102$:
;	jm_w2_inquiry24.c:14: return 0;
	mov	dpl, #0x00
;	jm_w2_inquiry24.c:15: }
	ret
;------------------------------------------------------------
;Allocation info for local variables in function 'jm_inquiry_b1'
;------------------------------------------------------------
;s             Allocated with name '_jm_inquiry_b1_s_10000_8'
;a             Allocated to registers r2 r7 
;n             Allocated to registers r4 r3 
;requested     Allocated to registers r7 r5 
;h             Allocated to registers r7 
;l             Allocated to registers r6 
;b             Allocated to registers r7 
;c             Allocated to registers r6 
;sloc0         Allocated with name '_jm_inquiry_b1_sloc0_1_0'
;------------------------------------------------------------
;	jm_w2_inquiry24.c:17: void jm_inquiry_b1(jm_inquiry*s){
;	-----------------------------------------
;	 function jm_inquiry_b1
;	-----------------------------------------
_jm_inquiry_b1:
;	jm_w2_inquiry24.c:19: if(jm_cdb_control(s,5))return;
	mov	_jm_inquiry_b1_s_10000_8,dpl
	mov	(_jm_inquiry_b1_s_10000_8 + 1),dph
	mov	(_jm_inquiry_b1_s_10000_8 + 2),b
	mov	_jm_cdb_control_PARM_2,#0x05
	lcall	_jm_cdb_control
	mov	a, dpl
	jz	00102$
	ret
00102$:
;	jm_w2_inquiry24.c:20: if(R(0x35e0)&2){reject(s);return;}
	mov	dptr,#0x35e0
	lcall	_jm_xread
	mov	a, dpl
	jnb	acc.1,00137$
	mov	dpl, _jm_inquiry_b1_s_10000_8
	mov	dph, (_jm_inquiry_b1_s_10000_8 + 1)
	mov	b, (_jm_inquiry_b1_s_10000_8 + 2)
	ljmp	_reject
;	jm_w2_inquiry24.c:21: for(a=0x3a00;a<0x3b00;a++)W(a,0);
00137$:
	mov	r3,#0x00
	mov	r4,#0x3a
00131$:
	mov	_jm_xwrite_PARM_2,#0x00
	mov	dpl, r3
	mov	dph, r4
	push	ar4
	push	ar3
	lcall	_jm_xwrite
	pop	ar3
	pop	ar4
	inc	r3
	cjne	r3,#0x00,00229$
	inc	r4
00229$:
	mov	ar1,r3
	mov	ar2,r4
	mov	a,#0x100 - 0x3b
	add	a,r2
	jnc	00131$
;	jm_w2_inquiry24.c:22: if(s->logical<s->count)W(0x3a00,0);
	mov	r2,_jm_inquiry_b1_s_10000_8
	mov	r3,(_jm_inquiry_b1_s_10000_8 + 1)
	mov	r4,(_jm_inquiry_b1_s_10000_8 + 2)
	mov	dpl,r2
	mov	dph,r3
	mov	b,r4
	lcall	__gptrget
	mov	r1,a
	mov	a,#0x02
	add	a, _jm_inquiry_b1_s_10000_8
	mov	_jm_inquiry_b1_sloc0_1_0,a
	clr	a
	addc	a, (_jm_inquiry_b1_s_10000_8 + 1)
	mov	(_jm_inquiry_b1_sloc0_1_0 + 1),a
	mov	(_jm_inquiry_b1_sloc0_1_0 + 2),(_jm_inquiry_b1_s_10000_8 + 2)
	mov	dpl,_jm_inquiry_b1_sloc0_1_0
	mov	dph,(_jm_inquiry_b1_sloc0_1_0 + 1)
	mov	b,(_jm_inquiry_b1_sloc0_1_0 + 2)
	lcall	__gptrget
	mov	r0,a
	clr	c
	mov	a,r1
	subb	a,r0
	jnc	00113$
	mov	_jm_xwrite_PARM_2,#0x00
	mov	dptr,#0x3a00
	push	ar4
	push	ar3
	push	ar2
	lcall	_jm_xwrite
	pop	ar2
	pop	ar3
	pop	ar4
	ljmp	00114$
00113$:
;	jm_w2_inquiry24.c:23: else if(R(0x3457)==s->logical)W(0x3a00,5);
	mov	dptr,#0x3457
	push	ar4
	push	ar3
	push	ar2
	lcall	_jm_xread
	mov	r1, dpl
	pop	ar2
	pop	ar3
	pop	ar4
	mov	dpl,r2
	mov	dph,r3
	mov	b,r4
	lcall	__gptrget
	mov	r0,a
	mov	a,r1
	cjne	a,ar0,00110$
	mov	_jm_xwrite_PARM_2,#0x05
	mov	dptr,#0x3a00
	push	ar4
	push	ar3
	push	ar2
	lcall	_jm_xwrite
	pop	ar2
	pop	ar3
	pop	ar4
	sjmp	00114$
00110$:
;	jm_w2_inquiry24.c:24: else if(R(0x3458)==s->logical)W(0x3a00,13);
	mov	dptr,#0x3458
	push	ar4
	push	ar3
	push	ar2
	lcall	_jm_xread
	mov	r1, dpl
	pop	ar2
	pop	ar3
	pop	ar4
	mov	dpl,r2
	mov	dph,r3
	mov	b,r4
	lcall	__gptrget
	mov	r0,a
	mov	a,r1
	cjne	a,ar0,00107$
	mov	_jm_xwrite_PARM_2,#0x0d
	mov	dptr,#0x3a00
	push	ar4
	push	ar3
	push	ar2
	lcall	_jm_xwrite
	pop	ar2
	pop	ar3
	pop	ar4
	sjmp	00114$
00107$:
;	jm_w2_inquiry24.c:25: else W(0x3a00,127);
	mov	_jm_xwrite_PARM_2,#0x7f
	mov	dptr,#0x3a00
	push	ar4
	push	ar3
	push	ar2
	lcall	_jm_xwrite
	pop	ar2
	pop	ar3
	pop	ar4
00114$:
;	jm_w2_inquiry24.c:26: if(!(R(0x35e0)&1)){(void)R(0x35e1);reject(s);return;} /* non-EVPD B1 is invalid */
	mov	dptr,#0x35e0
	push	ar4
	push	ar3
	push	ar2
	lcall	_jm_xread
	mov	a, dpl
	pop	ar2
	pop	ar3
	pop	ar4
	jb	acc.0,00116$
	mov	dptr,#0x35e1
	lcall	_jm_xread
	mov	dpl, _jm_inquiry_b1_s_10000_8
	mov	dph, (_jm_inquiry_b1_s_10000_8 + 1)
	mov	b, (_jm_inquiry_b1_s_10000_8 + 2)
	ljmp	_reject
00116$:
;	jm_w2_inquiry24.c:27: b=R(0x35e1);W(0x3a01,b);(void)R(0x35e1);
	mov	dptr,#0x35e1
	push	ar4
	push	ar3
	push	ar2
	lcall	_jm_xread
	mov	_jm_xwrite_PARM_2,dpl
	mov	dptr,#0x3a01
	lcall	_jm_xwrite
	mov	dptr,#0x35e1
	lcall	_jm_xread
	pop	ar2
	pop	ar3
	pop	ar4
;	jm_w2_inquiry24.c:28: if(s->logical>=s->count)reject(s);
	mov	dpl,r2
	mov	dph,r3
	mov	b,r4
	lcall	__gptrget
	mov	r1,a
	mov	dpl,_jm_inquiry_b1_sloc0_1_0
	mov	dph,(_jm_inquiry_b1_sloc0_1_0 + 1)
	mov	b,(_jm_inquiry_b1_sloc0_1_0 + 2)
	lcall	__gptrget
	mov	r0,a
	clr	c
	mov	a,r1
	subb	a,r0
	jc	00127$
	mov	dpl, _jm_inquiry_b1_s_10000_8
	mov	dph, (_jm_inquiry_b1_s_10000_8 + 1)
	mov	b, (_jm_inquiry_b1_s_10000_8 + 2)
	lcall	_reject
	ljmp	00128$
00127$:
;	jm_w2_inquiry24.c:30: W(0x3a03,0x3c);
	mov	_jm_xwrite_PARM_2,#0x3c
	mov	dptr,#0x3a03
	push	ar4
	push	ar3
	push	ar2
	lcall	_jm_xwrite
	pop	ar2
	pop	ar3
	pop	ar4
;	jm_w2_inquiry24.c:31: if(s->mode==14){
	mov	a,#0x03
	add	a, _jm_inquiry_b1_s_10000_8
	mov	r0,a
	clr	a
	addc	a, (_jm_inquiry_b1_s_10000_8 + 1)
	mov	r1,a
	mov	r7,(_jm_inquiry_b1_s_10000_8 + 2)
	mov	dpl,r0
	mov	dph,r1
	mov	b,r7
	lcall	__gptrget
	mov	r0,a
	cjne	r0,#0x0e,00238$
	sjmp	00239$
00238$:
	ljmp	00124$
00239$:
;	jm_w2_inquiry24.c:32: if(R(0x3fa9u+s->logical))W(0x3a05,1);
	mov	dpl,r2
	mov	dph,r3
	mov	b,r4
	lcall	__gptrget
	mov	r7,a
	mov	r6,#0x00
	mov	a,#0xa9
	add	a, r7
	mov	r7,a
	mov	a,#0x3f
	addc	a, r6
	mov	r6,a
	mov	dpl,r7
	mov	dph,r6
	push	ar4
	push	ar3
	push	ar2
	lcall	_jm_xread
	mov	a, dpl
	pop	ar2
	pop	ar3
	pop	ar4
	jz	00118$
	mov	_jm_xwrite_PARM_2,#0x01
	mov	dptr,#0x3a05
	lcall	_jm_xwrite
	ljmp	00125$
00118$:
;	jm_w2_inquiry24.c:33: else{a=0x4c00u+(uint8_t)(2u*s->logical);h=R(a);l=R(a+1);W(0x3a04,h);W(0x3a05,l);}
	mov	dpl,r2
	mov	dph,r3
	mov	b,r4
	lcall	__gptrget
	add	a,acc
	mov	r2,a
	mov	r7,#0x00
	mov	a,#0x4c
	add	a, r7
	mov	r7,a
	mov	dpl, r2
	mov	dph, r7
	push	ar7
	push	ar2
	lcall	_jm_xread
	mov	r6, dpl
	pop	ar2
	pop	ar7
	inc	r2
	cjne	r2,#0x00,00241$
	inc	r7
00241$:
	mov	dpl,r2
	mov	dph,r7
	push	ar6
	lcall	_jm_xread
	mov	r7, dpl
	pop	ar6
	mov	_jm_xwrite_PARM_2,r6
	mov	dptr,#0x3a04
	push	ar7
	lcall	_jm_xwrite
	pop	ar7
	mov	_jm_xwrite_PARM_2,r7
	mov	dptr,#0x3a05
	lcall	_jm_xwrite
	sjmp	00125$
00124$:
;	jm_w2_inquiry24.c:35: b=R(0x4c02);c=R(0x4c03);h=R(0x4c00);l=R(0x4c01);
	mov	dptr,#0x4c02
	lcall	_jm_xread
	mov	r7, dpl
	mov	dptr,#0x4c03
	push	ar7
	lcall	_jm_xread
	mov	r6, dpl
	mov	dptr,#0x4c00
	push	ar6
	lcall	_jm_xread
	mov	r5, dpl
	mov	dptr,#0x4c01
	push	ar5
	lcall	_jm_xread
	mov	r4, dpl
	pop	ar5
	pop	ar6
	pop	ar7
;	jm_w2_inquiry24.c:36: if(b!=h||c!=l){h=0;l=0;}W(0x3a04,h);W(0x3a05,l);
	mov	a,r7
	cjne	a,ar5,00120$
	mov	a,r6
	cjne	a,ar4,00244$
	sjmp	00121$
00244$:
00120$:
	mov	r5,#0x00
	mov	r4,#0x00
00121$:
	mov	_jm_xwrite_PARM_2,r5
	mov	dptr,#0x3a04
	push	ar4
	lcall	_jm_xwrite
	pop	ar4
	mov	_jm_xwrite_PARM_2,r4
	mov	dptr,#0x3a05
	lcall	_jm_xwrite
00125$:
;	jm_w2_inquiry24.c:38: W(0x3a07,2);n=(uint16_t)R(0x3a03)+4;W(0x341c,(uint8_t)(n>>8));W(0x341d,(uint8_t)n);
	mov	_jm_xwrite_PARM_2,#0x02
	mov	dptr,#0x3a07
	lcall	_jm_xwrite
	mov	dptr,#0x3a03
	lcall	_jm_xread
	mov	r7, dpl
	mov	r6,#0x00
	mov	a,#0x04
	add	a, r7
	mov	r7,a
	clr	a
	addc	a, r6
	mov	r6,a
	mov	_jm_xwrite_PARM_2,r6
	mov	dptr,#0x341c
	push	ar7
	push	ar6
	lcall	_jm_xwrite
	pop	ar6
	pop	ar7
	mov	_jm_xwrite_PARM_2,r7
	mov	dptr,#0x341d
	lcall	_jm_xwrite
00128$:
;	jm_w2_inquiry24.c:40: s->status=4;
	mov	a,#0x04
	add	a, _jm_inquiry_b1_s_10000_8
	mov	r5,a
	clr	a
	addc	a, (_jm_inquiry_b1_s_10000_8 + 1)
	mov	r6,a
	mov	r7,(_jm_inquiry_b1_s_10000_8 + 2)
	mov	dpl,r5
	mov	dph,r6
	mov	b,r7
	mov	a,#0x04
	lcall	__gptrput
;	jm_w2_inquiry24.c:41: h=R(0x35e2);l=R(0x35e3);requested=((uint16_t)h<<8)|l;
	mov	dptr,#0x35e2
	lcall	_jm_xread
	mov	r7, dpl
	mov	dptr,#0x35e3
	push	ar7
	lcall	_jm_xread
	mov	r6, dpl
	pop	ar7
	mov	ar5,r7
	clr	a
	mov	r7,a
	mov	r4,a
	mov	a,r6
	orl	ar7,a
	mov	a,r4
	orl	ar5,a
;	jm_w2_inquiry24.c:42: l=R(0x341d);h=R(0x341c);n=((uint16_t)h<<8)|l;
	mov	dptr,#0x341d
	push	ar7
	push	ar5
	lcall	_jm_xread
	mov	r6, dpl
	pop	ar5
	mov	dptr,#0x341c
	push	ar6
	push	ar5
	lcall	_jm_xread
	mov	r4, dpl
	pop	ar5
	pop	ar6
	pop	ar7
	mov	ar3,r4
	clr	a
	mov	r4,a
	mov	r2,a
	mov	a,r6
	orl	ar4,a
	mov	a,r2
	orl	ar3,a
;	jm_w2_inquiry24.c:43: if(n>requested){h=R(0x35e2);l=R(0x35e3);W(0x341c,h);W(0x341d,l);}
	clr	c
	mov	a,r7
	subb	a,r4
	mov	a,r5
	subb	a,r3
	jnc	00133$
	mov	dptr,#0x35e2
	lcall	_jm_xread
	mov	r7, dpl
	mov	dptr,#0x35e3
	push	ar7
	lcall	_jm_xread
	mov	r6, dpl
	pop	ar7
	mov	_jm_xwrite_PARM_2,r7
	mov	dptr,#0x341c
	push	ar6
	lcall	_jm_xwrite
	pop	ar6
	mov	_jm_xwrite_PARM_2,r6
	mov	dptr,#0x341d
;	jm_w2_inquiry24.c:44: }
	ljmp	_jm_xwrite
00133$:
	ret
	.area CSEG    (CODE)
	.area CONST   (CODE)
	.area XINIT   (CODE)
	.area CABS    (ABS,CODE)
