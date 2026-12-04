;--------------------------------------------------------
; File Created by SDCC : free open source ISO C Compiler
; Version 4.5.0 #15242 (Linux)
;--------------------------------------------------------
	.module jm_w2_queue_admission24
	
	.optsdcc -mmcs51 --model-small
;--------------------------------------------------------
; Public variables in this module
;--------------------------------------------------------
	.globl _jm_queue_deferred_gate
	.globl _jm_queue_admission
	.globl _jm_ingress_select
	.globl _jm_xwrite
	.globl _jm_xread
	.globl _jm_queue_admission_PARM_2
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
_jm_queue_admission_PARM_2:
	.ds 3
_jm_queue_admission_s_10000_4:
	.ds 3
_jm_queue_admission_src_10000_5:
	.ds 2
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
;Allocation info for local variables in function 'jm_queue_admission'
;------------------------------------------------------------
;slot_state    Allocated with name '_jm_queue_admission_PARM_2'
;s             Allocated with name '_jm_queue_admission_s_10000_4'
;slot          Allocated to registers r4 
;a             Allocated to registers 
;i             Allocated to registers r2 
;src           Allocated with name '_jm_queue_admission_src_10000_5'
;------------------------------------------------------------
;	jm_w2_queue_admission24.c:14: uint8_t jm_queue_admission(jm_ingress *s,uint8_t slot_state[2]){
;	-----------------------------------------
;	 function jm_queue_admission
;	-----------------------------------------
_jm_queue_admission:
	ar7 = 0x07
	ar6 = 0x06
	ar5 = 0x05
	ar4 = 0x04
	ar3 = 0x03
	ar2 = 0x02
	ar1 = 0x01
	ar0 = 0x00
	mov	_jm_queue_admission_s_10000_4,dpl
	mov	(_jm_queue_admission_s_10000_4 + 1),dph
	mov	(_jm_queue_admission_s_10000_4 + 2),b
;	jm_w2_queue_admission24.c:16: if(R(0x78e5)){s->foreground=0xc7b7;return 2;}
	mov	dptr,#0x78e5
	lcall	_jm_xread
	mov	a, dpl
	jz	00102$
	mov	r2,_jm_queue_admission_s_10000_4
	mov	r3,(_jm_queue_admission_s_10000_4 + 1)
	mov	r4,(_jm_queue_admission_s_10000_4 + 2)
	mov	dpl,r2
	mov	dph,r3
	mov	b,r4
	mov	a,#0xb7
	lcall	__gptrput
	inc	dptr
	mov	a,#0xc7
	lcall	__gptrput
	mov	dpl, #0x02
	ret
00102$:
;	jm_w2_queue_admission24.c:17: W(0x4235,0xff);
	mov	_jm_xwrite_PARM_2,#0xff
	mov	dptr,#0x4235
	lcall	_jm_xwrite
;	jm_w2_queue_admission24.c:18: if(!(s->flag24&8u))return 0;
	mov	a,#0x0c
	add	a, _jm_queue_admission_s_10000_4
	mov	r2,a
	clr	a
	addc	a, (_jm_queue_admission_s_10000_4 + 1)
	mov	r3,a
	mov	r4,(_jm_queue_admission_s_10000_4 + 2)
	mov	dpl,r2
	mov	dph,r3
	mov	b,r4
	lcall	__gptrget
	jb	acc.3,00104$
	mov	dpl, #0x00
	ret
00104$:
;	jm_w2_queue_admission24.c:19: slot=0xff;
	mov	r4,#0xff
;	jm_w2_queue_admission24.c:20: if(R(0x78e2)){a=R(0x3fad);slot=R(0x3fafu+a);}
	mov	dptr,#0x78e2
	push	ar4
	lcall	_jm_xread
	mov	a, dpl
	pop	ar4
	jz	00106$
	mov	dptr,#0x3fad
	lcall	_jm_xread
	mov	r3, dpl
	mov	r2,#0x00
	mov	a,#0xaf
	add	a, r3
	mov	r3,a
	mov	a,#0x3f
	addc	a, r2
	mov	r2,a
	mov	dpl,r3
	mov	dph,r2
	lcall	_jm_xread
	mov	r4, dpl
00106$:
;	jm_w2_queue_admission24.c:21: W(0x4b0a,slot);
	mov	_jm_xwrite_PARM_2,r4
	mov	dptr,#0x4b0a
	push	ar4
	lcall	_jm_xwrite
	pop	ar4
;	jm_w2_queue_admission24.c:22: if(slot!=0xff){a=R(0x4b0a);W(0x3fcf,a);}
	cjne	r4,#0xff,00222$
	sjmp	00108$
00222$:
	mov	dptr,#0x4b0a
	lcall	_jm_xread
	mov	_jm_xwrite_PARM_2,dpl
	mov	dptr,#0x3fcf
	lcall	_jm_xwrite
00108$:
;	jm_w2_queue_admission24.c:23: if(!R(0x78e0))return 3;
	mov	dptr,#0x78e0
	lcall	_jm_xread
	mov	a, dpl
	jnz	00110$
	mov	dpl, #0x03
	ret
00110$:
;	jm_w2_queue_admission24.c:24: if(R(0x3fcf)>=32u)return 3;
	mov	dptr,#0x3fcf
	lcall	_jm_xread
	mov	r4, dpl
	cjne	r4,#0x20,00224$
00224$:
	jc	00112$
	mov	dpl, #0x03
	ret
00112$:
;	jm_w2_queue_admission24.c:25: slot=R(0x3fcf);src=0x3000u+(uint16_t)slot*32u;
	mov	dptr,#0x3fcf
	lcall	_jm_xread
	mov	r4, dpl
	clr	a
	rl	a
	anl	a,#0xe0
	xch	a,r4
	swap	a
	rl	a
	xch	a,r4
	xrl	a,r4
	xch	a,r4
	anl	a,#0xe0
	xch	a,r4
	xrl	a,r4
	add	a,#0x30
	mov	r3,a
	mov	_jm_queue_admission_src_10000_5,r4
	mov	(_jm_queue_admission_src_10000_5 + 1),r3
;	jm_w2_queue_admission24.c:26: for(i=0;i<32u;i++){a=R(src+i);W(0x35d0u+i,a);}
	mov	r2,#0x00
00123$:
	mov	ar1,r2
	mov	r0,_jm_queue_admission_src_10000_5
	mov	r4,(_jm_queue_admission_src_10000_5 + 1)
	mov	r3,#0x00
	mov	a,r1
	add	a, r0
	mov	r0,a
	mov	a,r3
	addc	a, r4
	mov	r4,a
	mov	dpl,r0
	mov	dph,r4
	push	ar3
	push	ar2
	push	ar1
	lcall	_jm_xread
	mov	_jm_xwrite_PARM_2,dpl
	pop	ar1
	pop	ar2
	pop	ar3
	mov	a,#0xd0
	add	a, r1
	mov	r1,a
	mov	a,#0x35
	addc	a, r3
	mov	r3,a
	mov	dpl,r1
	mov	dph,r3
	push	ar2
	lcall	_jm_xwrite
	pop	ar2
	inc	r2
	cjne	r2,#0x20,00226$
00226$:
	jc	00123$
;	jm_w2_queue_admission24.c:29: slot=R(0x3fcf);slot_state[0]=R(0x41f3u+2u*slot);slot_state[1]=R(0x41f4u+2u*slot);
	mov	dptr,#0x3fcf
	lcall	_jm_xread
	mov	r4, dpl
	mov	r1,_jm_queue_admission_PARM_2
	mov	r2,(_jm_queue_admission_PARM_2 + 1)
	mov	r3,(_jm_queue_admission_PARM_2 + 2)
	mov	ar0,r4
	mov	r4,#0x00
	mov	a,r0
	add	a,r0
	mov	r0,a
	mov	a,r4
	rlc	a
	mov	r4,a
	mov	a,#0xf3
	add	a, r0
	mov	r6,a
	mov	a,#0x41
	addc	a, r4
	mov	r7,a
	mov	dpl,r6
	mov	dph,r7
	push	ar4
	push	ar3
	push	ar2
	push	ar1
	push	ar0
	lcall	_jm_xread
	mov	r7, dpl
	pop	ar0
	pop	ar1
	pop	ar2
	pop	ar3
	pop	ar4
	mov	dpl,r1
	mov	dph,r2
	mov	b,r3
	mov	a,r7
	lcall	__gptrput
	inc	r1
	cjne	r1,#0x00,00228$
	inc	r2
00228$:
	mov	a,#0xf4
	add	a, r0
	mov	r0,a
	mov	a,#0x41
	addc	a, r4
	mov	r4,a
	mov	dpl,r0
	mov	dph,r4
	push	ar3
	push	ar2
	push	ar1
	lcall	_jm_xread
	mov	r7, dpl
	pop	ar1
	pop	ar2
	pop	ar3
	mov	dpl,r1
	mov	dph,r2
	mov	b,r3
	mov	a,r7
	lcall	__gptrput
;	jm_w2_queue_admission24.c:30: a=R(0x3fcf);W(0x7806,a);
	mov	dptr,#0x3fcf
	lcall	_jm_xread
	mov	_jm_xwrite_PARM_2,dpl
	mov	dptr,#0x7806
	lcall	_jm_xwrite
;	jm_w2_queue_admission24.c:31: if(!(R(0x780c)&1u))return 3;
	mov	dptr,#0x780c
	lcall	_jm_xread
	mov	a, dpl
	jb	acc.0,00115$
	mov	dpl, #0x03
	ret
00115$:
;	jm_w2_queue_admission24.c:32: if(R(0x4b0a)!=0xff && !(R(0x780c)&0x20u))return 3;
	mov	dptr,#0x4b0a
	lcall	_jm_xread
	mov	r7, dpl
	cjne	r7,#0xff,00230$
	sjmp	00117$
00230$:
	mov	dptr,#0x780c
	lcall	_jm_xread
	mov	a, dpl
	jb	acc.5,00117$
	mov	dpl, #0x03
	ret
00117$:
;	jm_w2_queue_admission24.c:33: a=R(0x780c);W(0x780c,a|0x0cu);
	mov	dptr,#0x780c
	lcall	_jm_xread
	mov	a, dpl
	orl	a,#0x0c
	mov	_jm_xwrite_PARM_2,a
	mov	dptr,#0x780c
	lcall	_jm_xwrite
;	jm_w2_queue_admission24.c:34: if(R(0x780c)&0x20u){
	mov	dptr,#0x780c
	lcall	_jm_xread
	mov	a, dpl
	jnb	acc.5,00122$
;	jm_w2_queue_admission24.c:35: if(R(0x78e2)){
	mov	dptr,#0x78e2
	lcall	_jm_xread
	mov	a, dpl
	jz	00122$
;	jm_w2_queue_admission24.c:36: W(0x78e2,0x80);a=R(0x3fad);W(0x3fafu+a,0xff);
	mov	_jm_xwrite_PARM_2,#0x80
	mov	dptr,#0x78e2
	lcall	_jm_xwrite
	mov	dptr,#0x3fad
	lcall	_jm_xread
	mov	r7, dpl
	mov	r6,#0x00
	mov	a,#0xaf
	add	a, r7
	mov	r7,a
	mov	a,#0x3f
	addc	a, r6
	mov	r6,a
	mov	dpl,r7
	mov	dph,r6
	mov	_jm_xwrite_PARM_2,#0xff
	lcall	_jm_xwrite
;	jm_w2_queue_admission24.c:37: a=R(0x3fad);W(0x3fad,(uint8_t)(a+1));a=R(0x3fad);W(0x3fad,a&31u);
	mov	dptr,#0x3fad
	lcall	_jm_xread
	mov	r7, dpl
	inc	r7
	mov	_jm_xwrite_PARM_2,r7
	mov	dptr,#0x3fad
	lcall	_jm_xwrite
	mov	dptr,#0x3fad
	lcall	_jm_xread
	mov	a, dpl
	anl	a,#0x1f
	mov	_jm_xwrite_PARM_2,a
	mov	dptr,#0x3fad
	lcall	_jm_xwrite
00122$:
;	jm_w2_queue_admission24.c:40: jm_ingress_select(s);return 1;
	mov	dpl, _jm_queue_admission_s_10000_4
	mov	dph, (_jm_queue_admission_s_10000_4 + 1)
	mov	b, (_jm_queue_admission_s_10000_4 + 2)
	lcall	_jm_ingress_select
	mov	dpl, #0x01
;	jm_w2_queue_admission24.c:41: }
	ret
;------------------------------------------------------------
;Allocation info for local variables in function 'jm_queue_deferred_gate'
;------------------------------------------------------------
;s             Allocated to registers r5 r6 r7 
;------------------------------------------------------------
;	jm_w2_queue_admission24.c:42: uint8_t jm_queue_deferred_gate(jm_ingress *s){
;	-----------------------------------------
;	 function jm_queue_deferred_gate
;	-----------------------------------------
_jm_queue_deferred_gate:
	mov	r5, dpl
	mov	r6, dph
	mov	r7, b
;	jm_w2_queue_admission24.c:43: if(!R(0x78e5)){s->foreground=0x551c;return 0;}
	mov	dptr,#0x78e5
	push	ar7
	push	ar6
	push	ar5
	lcall	_jm_xread
	mov	a, dpl
	pop	ar5
	pop	ar6
	pop	ar7
	jnz	00102$
	mov	ar2,r5
	mov	ar3,r6
	mov	ar4,r7
	mov	dpl,r2
	mov	dph,r3
	mov	b,r4
	mov	a,#0x1c
	lcall	__gptrput
	inc	dptr
	mov	a,#0x55
	lcall	__gptrput
	mov	dpl, #0x00
	ret
00102$:
;	jm_w2_queue_admission24.c:44: if(R(0x78e4)){
	mov	dptr,#0x78e4
	push	ar7
	push	ar6
	push	ar5
	lcall	_jm_xread
	mov	a, dpl
	pop	ar5
	pop	ar6
	pop	ar7
	jz	00106$
;	jm_w2_queue_admission24.c:45: W(0x78e4,0x80);
	mov	_jm_xwrite_PARM_2,#0x80
	mov	dptr,#0x78e4
	push	ar7
	push	ar6
	push	ar5
	lcall	_jm_xwrite
;	jm_w2_queue_admission24.c:46: if(R(0x4b04)&1u)return 3; /* alternate recovery outside this slice */
	mov	dptr,#0x4b04
	lcall	_jm_xread
	mov	a, dpl
	pop	ar5
	pop	ar6
	pop	ar7
	jnb	acc.0,00104$
	mov	dpl, #0x03
	ret
00104$:
;	jm_w2_queue_admission24.c:47: s->foreground=0xd2c5;return 2;
	mov	ar2,r5
	mov	ar3,r6
	mov	ar4,r7
	mov	dpl,r2
	mov	dph,r3
	mov	b,r4
	mov	a,#0xc5
	lcall	__gptrput
	inc	dptr
	mov	a,#0xd2
	lcall	__gptrput
	mov	dpl, #0x02
	ret
00106$:
;	jm_w2_queue_admission24.c:49: if(R(0x78e3)){s->foreground=0xc7b7;return 3;} /* delegated route outside this slice */
	mov	dptr,#0x78e3
	push	ar7
	push	ar6
	push	ar5
	lcall	_jm_xread
	mov	a, dpl
	pop	ar5
	pop	ar6
	pop	ar7
	jz	00108$
	mov	dpl,r5
	mov	dph,r6
	mov	b,r7
	mov	a,#0xb7
	lcall	__gptrput
	inc	dptr
	mov	a,#0xc7
	lcall	__gptrput
	mov	dpl, #0x03
	ret
00108$:
;	jm_w2_queue_admission24.c:50: return 0;
	mov	dpl, #0x00
;	jm_w2_queue_admission24.c:51: }
	ret
	.area CSEG    (CODE)
	.area CONST   (CODE)
	.area XINIT   (CODE)
	.area CABS    (ABS,CODE)
