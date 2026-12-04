;--------------------------------------------------------
; File Created by SDCC : free open source ISO C Compiler
; Version 4.5.0 #15242 (Linux)
;--------------------------------------------------------
	.module jm_w2_data_prepare24
	
	.optsdcc -mmcs51 --model-small
;--------------------------------------------------------
; Public variables in this module
;--------------------------------------------------------
	.globl _jm_data_prepare_turn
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
_tag_sloc0_1_0:
	.ds 3
_jm_data_prepare_turn_s_10000_21:
	.ds 3
_jm_data_prepare_turn_target_10000_22:
	.ds 2
_jm_data_prepare_turn_sloc0_1_0:
	.ds 1
_jm_data_prepare_turn_sloc1_1_0:
	.ds 1
_jm_data_prepare_turn_sloc2_1_0:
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
;Allocation info for local variables in function 'pack_length'
;------------------------------------------------------------
;s             Allocated to registers r5 r6 r7 
;a             Allocated to registers r3 
;i             Allocated to registers r7 
;b             Allocated to registers r4 
;dst           Allocated to registers r5 r6 
;------------------------------------------------------------
;	jm_w2_data_prepare24.c:10: static void pack_length(jm_data_prepare*s){
;	-----------------------------------------
;	 function pack_length
;	-----------------------------------------
_pack_length:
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
;	jm_w2_data_prepare24.c:11: uint8_t a,i,b=0;uint16_t dst=(s->flag20&1u)?0x5040:0x0100;
	mov	r4,#0x00
	mov	a,#0x05
	add	a, r5
	mov	r5,a
	clr	a
	addc	a, r6
	mov	r6,a
	mov	dpl,r5
	mov	dph,r6
	mov	b,r7
	lcall	__gptrget
	mov	r7,a
	jnb	acc.0,00118$
	mov	r5,#0x40
	mov	r6,#0x50
	sjmp	00119$
00118$:
	mov	r5,#0x00
	mov	r6,#0x01
00119$:
;	jm_w2_data_prepare24.c:12: if(s->flag20&4u){
	mov	a,r7
	jb	acc.2,00194$
	ljmp	00103$
00194$:
;	jm_w2_data_prepare24.c:13: for(i=0;i<4;i++)W(0x341eu+i,0);
	mov	r7,#0x00
00110$:
	mov	ar3,r7
	mov	r2,#0x00
	mov	a,#0x1e
	add	a, r3
	mov	r3,a
	mov	a,#0x34
	addc	a, r2
	mov	r2,a
	mov	dpl,r3
	mov	dph,r2
	mov	_jm_xwrite_PARM_2,#0x00
	push	ar7
	push	ar6
	push	ar5
	lcall	_jm_xwrite
	pop	ar5
	pop	ar6
	pop	ar7
	inc	r7
	cjne	r7,#0x04,00195$
00195$:
	jc	00110$
;	jm_w2_data_prepare24.c:14: a=R(0x341c);b=R(0x341d);W(0x341e,0);W(0x341f,0);W(0x3420,a);W(0x3421,b);
	mov	dptr,#0x341c
	push	ar6
	push	ar5
	lcall	_jm_xread
	mov	r7, dpl
	pop	ar5
	pop	ar6
	mov	dptr,#0x341d
	push	ar7
	push	ar6
	push	ar5
	lcall	_jm_xread
	mov	r4, dpl
	mov	_jm_xwrite_PARM_2,#0x00
	mov	dptr,#0x341e
	push	ar4
	lcall	_jm_xwrite
	mov	_jm_xwrite_PARM_2,#0x00
	mov	dptr,#0x341f
	lcall	_jm_xwrite
	pop	ar4
	pop	ar5
	pop	ar6
	pop	ar7
	mov	_jm_xwrite_PARM_2,r7
	mov	dptr,#0x3420
	push	ar6
	push	ar5
	push	ar4
	lcall	_jm_xwrite
	pop	ar4
	mov	_jm_xwrite_PARM_2,r4
	mov	dptr,#0x3421
	push	ar4
	lcall	_jm_xwrite
	pop	ar4
	pop	ar5
	pop	ar6
00103$:
;	jm_w2_data_prepare24.c:16: a=R(0x3421);W(dst,a);
	mov	dptr,#0x3421
	push	ar6
	push	ar5
	push	ar4
	lcall	_jm_xread
	mov	_jm_xwrite_PARM_2,dpl
	pop	ar4
	pop	ar5
	pop	ar6
	mov	dpl, r5
	mov	dph, r6
	push	ar6
	push	ar5
	push	ar4
	lcall	_jm_xwrite
	pop	ar4
	pop	ar5
	pop	ar6
;	jm_w2_data_prepare24.c:17: for(i=0;i<4;i++){a=R(0x341eu+i);if(i==2)b=a;}
	mov	r7,#0x00
00112$:
	mov	ar3,r7
	mov	r2,#0x00
	mov	a,#0x1e
	add	a, r3
	mov	r3,a
	mov	a,#0x34
	addc	a, r2
	mov	r2,a
	mov	dpl,r3
	mov	dph,r2
	push	ar7
	push	ar6
	push	ar5
	push	ar4
	lcall	_jm_xread
	mov	r3, dpl
	pop	ar4
	pop	ar5
	pop	ar6
	pop	ar7
	cjne	r7,#0x02,00113$
	mov	ar4,r3
00113$:
	inc	r7
	cjne	r7,#0x04,00199$
00199$:
	jc	00112$
;	jm_w2_data_prepare24.c:18: W(dst+1,b);W(dst+2,0);W(dst+3,0);
	mov	a,#0x01
	add	a, r5
	mov	r3,a
	clr	a
	addc	a, r6
	mov	r7,a
	mov	dpl,r3
	mov	dph,r7
	mov	_jm_xwrite_PARM_2,r4
	push	ar6
	push	ar5
	push	ar4
	lcall	_jm_xwrite
	pop	ar4
	pop	ar5
	pop	ar6
	mov	a,#0x02
	add	a, r5
	mov	r3,a
	clr	a
	addc	a, r6
	mov	r7,a
	mov	dpl,r3
	mov	dph,r7
	mov	_jm_xwrite_PARM_2,#0x00
	push	ar6
	push	ar5
	push	ar4
	lcall	_jm_xwrite
	pop	ar4
	pop	ar5
	pop	ar6
	mov	a,#0x03
	add	a, r5
	mov	r5,a
	clr	a
	addc	a, r6
	mov	r6,a
	mov	dpl,r5
	mov	dph,r6
	mov	_jm_xwrite_PARM_2,#0x00
	push	ar4
	lcall	_jm_xwrite
;	jm_w2_data_prepare24.c:19: a=R(0x3421);W(0x349b,a);
	mov	dptr,#0x3421
	lcall	_jm_xread
	mov	_jm_xwrite_PARM_2,dpl
	mov	dptr,#0x349b
	lcall	_jm_xwrite
	pop	ar4
;	jm_w2_data_prepare24.c:20: for(i=0;i<4;i++){a=R(0x341eu+i);if(i==2)b=a;}
	mov	r7,#0x00
00114$:
	mov	ar6,r7
	mov	r5,#0x00
	mov	a,#0x1e
	add	a, r6
	mov	r6,a
	mov	a,#0x34
	addc	a, r5
	mov	r5,a
	mov	dpl,r6
	mov	dph,r5
	push	ar7
	push	ar4
	lcall	_jm_xread
	mov	r6, dpl
	pop	ar4
	pop	ar7
	cjne	r7,#0x02,00115$
	mov	ar4,r6
00115$:
	inc	r7
	cjne	r7,#0x04,00203$
00203$:
	jc	00114$
;	jm_w2_data_prepare24.c:21: W(0x349a,b);W(0x3499,0);W(0x3498,0);
	mov	_jm_xwrite_PARM_2,r4
	mov	dptr,#0x349a
	lcall	_jm_xwrite
	mov	_jm_xwrite_PARM_2,#0x00
	mov	dptr,#0x3499
	lcall	_jm_xwrite
	mov	_jm_xwrite_PARM_2,#0x00
	mov	dptr,#0x3498
;	jm_w2_data_prepare24.c:22: }
	ljmp	_jm_xwrite
;------------------------------------------------------------
;Allocation info for local variables in function 'pack_count'
;------------------------------------------------------------
;s             Allocated to registers r5 r6 r7 
;i             Allocated to registers r5 
;a             Allocated to registers 
;dst           Allocated to registers r6 r7 
;------------------------------------------------------------
;	jm_w2_data_prepare24.c:23: static void pack_count(jm_data_prepare*s){
;	-----------------------------------------
;	 function pack_count
;	-----------------------------------------
_pack_count:
	mov	r5, dpl
	mov	r6, dph
	mov	r7, b
;	jm_w2_data_prepare24.c:24: uint8_t i,a;uint16_t dst=(s->flag20&1u)?0x5040:0x0100;
	mov	a,#0x05
	add	a, r5
	mov	r5,a
	clr	a
	addc	a, r6
	mov	r6,a
	mov	dpl,r5
	mov	dph,r6
	mov	b,r7
	lcall	__gptrget
	jnb	acc.0,00109$
	mov	r6,#0x40
	mov	r7,#0x50
	sjmp	00110$
00109$:
	mov	r6,#0x00
	mov	r7,#0x01
00110$:
;	jm_w2_data_prepare24.c:25: for(i=0;i<4;i++){a=R(0x4c07u+i);W(dst+i,a);}
	mov	r5,#0x00
00103$:
	mov	ar4,r5
	mov	r3,#0x00
	mov	a,#0x07
	add	a, r4
	mov	r1,a
	mov	a,#0x4c
	addc	a, r3
	mov	r2,a
	mov	dpl,r1
	mov	dph,r2
	push	ar7
	push	ar6
	push	ar5
	push	ar4
	push	ar3
	lcall	_jm_xread
	mov	_jm_xwrite_PARM_2,dpl
	pop	ar3
	pop	ar4
	pop	ar5
	pop	ar6
	pop	ar7
	mov	ar1,r6
	mov	ar2,r7
	mov	a,r4
	add	a, r1
	mov	r4,a
	mov	a,r3
	addc	a, r2
	mov	r3,a
	mov	dpl,r4
	mov	dph,r3
	push	ar7
	push	ar6
	push	ar5
	lcall	_jm_xwrite
	pop	ar5
	pop	ar6
	pop	ar7
	inc	r5
	cjne	r5,#0x04,00142$
00142$:
	jc	00103$
;	jm_w2_data_prepare24.c:26: for(i=0;i<4;i++){a=R(0x4c07u+i);W(0x349bu-i,a);}
	mov	r7,#0x00
00105$:
	mov	ar6,r7
	mov	r5,#0x00
	mov	a,#0x07
	add	a, r6
	mov	r3,a
	mov	a,#0x4c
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
	mov	a,#0x9b
	clr	c
	subb	a,r6
	mov	r6,a
	mov	a,#0x34
	subb	a,r5
	mov	r5,a
	mov	dpl,r6
	mov	dph,r5
	lcall	_jm_xwrite
	pop	ar7
	inc	r7
	cjne	r7,#0x04,00144$
00144$:
	jc	00105$
;	jm_w2_data_prepare24.c:27: }
	ret
;------------------------------------------------------------
;Allocation info for local variables in function 'tag'
;------------------------------------------------------------
;s             Allocated to registers r5 r6 r7 
;hi            Allocated to registers r4 
;lo            Allocated to registers r3 
;a             Allocated to registers 
;sloc0         Allocated with name '_tag_sloc0_1_0'
;------------------------------------------------------------
;	jm_w2_data_prepare24.c:28: static void tag(jm_data_prepare*s){
;	-----------------------------------------
;	 function tag
;	-----------------------------------------
_tag:
	mov	r5, dpl
	mov	r6, dph
	mov	r7, b
;	jm_w2_data_prepare24.c:29: uint8_t hi=R(0x35d1),lo=R(0x35d2),a;
	mov	dptr,#0x35d1
	push	ar7
	push	ar6
	push	ar5
	lcall	_jm_xread
	mov	r4, dpl
	mov	dptr,#0x35d2
	push	ar4
	lcall	_jm_xread
	mov	r3, dpl
;	jm_w2_data_prepare24.c:30: W(0x50ec,0);
	mov	_jm_xwrite_PARM_2,#0x00
	mov	dptr,#0x50ec
	push	ar3
	lcall	_jm_xwrite
	pop	ar3
	pop	ar4
	pop	ar5
	pop	ar6
	pop	ar7
;	jm_w2_data_prepare24.c:31: if(s->flag20&4u){W(0x5078,lo);W(0x5079,hi);s->flag24&=0xbf;W(0x4b0d,0);W(0x4b0e,255);a=R(0x4b0c);W(0x4b0c,a&0xfd);}
	mov	a,#0x05
	add	a, r5
	mov	r0,a
	clr	a
	addc	a, r6
	mov	r1,a
	mov	ar2,r7
	mov	dpl,r0
	mov	dph,r1
	mov	b,r2
	lcall	__gptrget
	jnb	acc.2,00102$
	mov	_jm_xwrite_PARM_2,r3
	mov	dptr,#0x5078
	push	ar7
	push	ar6
	push	ar5
	push	ar4
	lcall	_jm_xwrite
	pop	ar4
	mov	_jm_xwrite_PARM_2,r4
	mov	dptr,#0x5079
	lcall	_jm_xwrite
	pop	ar5
	pop	ar6
	pop	ar7
	mov	a,#0x07
	add	a, r5
	mov	_tag_sloc0_1_0,a
	clr	a
	addc	a, r6
	mov	(_tag_sloc0_1_0 + 1),a
	mov	(_tag_sloc0_1_0 + 2),r7
	mov	dpl,_tag_sloc0_1_0
	mov	dph,(_tag_sloc0_1_0 + 1)
	mov	b,(_tag_sloc0_1_0 + 2)
	lcall	__gptrget
	mov	r2,a
	anl	ar2,#0xbf
	mov	dpl,_tag_sloc0_1_0
	mov	dph,(_tag_sloc0_1_0 + 1)
	mov	b,(_tag_sloc0_1_0 + 2)
	mov	a,r2
	lcall	__gptrput
	mov	_jm_xwrite_PARM_2,#0x00
	mov	dptr,#0x4b0d
	lcall	_jm_xwrite
	mov	_jm_xwrite_PARM_2,#0xff
	mov	dptr,#0x4b0e
	lcall	_jm_xwrite
	mov	dptr,#0x4b0c
	lcall	_jm_xread
	mov	a, dpl
	anl	a,#0xfd
	mov	_jm_xwrite_PARM_2,a
	mov	dptr,#0x4b0c
	ljmp	_jm_xwrite
00102$:
;	jm_w2_data_prepare24.c:32: else{W(0x5070,lo);W(0x5071,hi);s->flag24|=0x40;W(0x4b0d,hi);W(0x4b0e,lo);a=R(0x4b0c);W(0x4b0c,a&0xfb);}
	mov	_jm_xwrite_PARM_2,r3
	mov	dptr,#0x5070
	push	ar7
	push	ar6
	push	ar5
	push	ar4
	push	ar3
	lcall	_jm_xwrite
	pop	ar3
	pop	ar4
	mov	_jm_xwrite_PARM_2,r4
	mov	dptr,#0x5071
	push	ar4
	push	ar3
	lcall	_jm_xwrite
	pop	ar3
	pop	ar4
	pop	ar5
	pop	ar6
	pop	ar7
	mov	a,#0x07
	add	a, r5
	mov	r5,a
	clr	a
	addc	a, r6
	mov	r6,a
	mov	dpl,r5
	mov	dph,r6
	mov	b,r7
	lcall	__gptrget
	mov	r2,a
	orl	ar2,#0x40
	mov	dpl,r5
	mov	dph,r6
	mov	b,r7
	mov	a,r2
	lcall	__gptrput
	mov	_jm_xwrite_PARM_2,r4
	mov	dptr,#0x4b0d
	push	ar3
	lcall	_jm_xwrite
	pop	ar3
	mov	_jm_xwrite_PARM_2,r3
	mov	dptr,#0x4b0e
	lcall	_jm_xwrite
	mov	dptr,#0x4b0c
	lcall	_jm_xread
	mov	a, dpl
	anl	a,#0xfb
	mov	_jm_xwrite_PARM_2,a
	mov	dptr,#0x4b0c
;	jm_w2_data_prepare24.c:33: }
	ljmp	_jm_xwrite
;------------------------------------------------------------
;Allocation info for local variables in function 'jm_data_prepare_turn'
;------------------------------------------------------------
;s             Allocated with name '_jm_data_prepare_turn_s_10000_21'
;hi            Allocated to registers r7 
;lo            Allocated to registers r6 
;a             Allocated to registers 
;target        Allocated with name '_jm_data_prepare_turn_target_10000_22'
;sloc0         Allocated with name '_jm_data_prepare_turn_sloc0_1_0'
;sloc1         Allocated with name '_jm_data_prepare_turn_sloc1_1_0'
;sloc2         Allocated with name '_jm_data_prepare_turn_sloc2_1_0'
;------------------------------------------------------------
;	jm_w2_data_prepare24.c:34: void jm_data_prepare_turn(jm_data_prepare*s){
;	-----------------------------------------
;	 function jm_data_prepare_turn
;	-----------------------------------------
_jm_data_prepare_turn:
	mov	_jm_data_prepare_turn_s_10000_21,dpl
	mov	(_jm_data_prepare_turn_s_10000_21 + 1),dph
	mov	(_jm_data_prepare_turn_s_10000_21 + 2),b
;	jm_w2_data_prepare24.c:36: if(s->foreground==0xcc0f){
	mov	r2,_jm_data_prepare_turn_s_10000_21
	mov	r3,(_jm_data_prepare_turn_s_10000_21 + 1)
	mov	r4,(_jm_data_prepare_turn_s_10000_21 + 2)
	mov	dpl,r2
	mov	dph,r3
	mov	b,r4
	lcall	__gptrget
	mov	r0,a
	inc	dptr
	lcall	__gptrget
	mov	r1,a
	cjne	r0,#0x0f,00213$
	cjne	r1,#0xcc,00213$
	sjmp	00214$
00213$:
	ljmp	00104$
00214$:
;	jm_w2_data_prepare24.c:37: if(!(R(0x006b)&0x80u))return;
	mov	dptr,#0x006b
	push	ar4
	push	ar3
	push	ar2
	lcall	_jm_xread
	mov	a, dpl
	pop	ar2
	pop	ar3
	pop	ar4
	jb	acc.7,00102$
	ret
00102$:
;	jm_w2_data_prepare24.c:38: hi=R(0x35d1);lo=R(0x35d2);
	mov	dptr,#0x35d1
	push	ar4
	push	ar3
	push	ar2
	lcall	_jm_xread
	mov	_jm_data_prepare_turn_sloc0_1_0,dpl
	mov	dptr,#0x35d2
	lcall	_jm_xread
	mov	_jm_data_prepare_turn_sloc1_1_0,dpl
	pop	ar2
	pop	ar3
	pop	ar4
;	jm_w2_data_prepare24.c:39: W(0x351e,(s->flag20&4u)?6:7);W(0x351f,hi);W(0x3520,lo);
	mov	a,#0x05
	add	a, _jm_data_prepare_turn_s_10000_21
	mov	r5,a
	clr	a
	addc	a, (_jm_data_prepare_turn_s_10000_21 + 1)
	mov	r6,a
	mov	r7,(_jm_data_prepare_turn_s_10000_21 + 2)
	mov	dpl,r5
	mov	dph,r6
	mov	b,r7
	lcall	__gptrget
	jnb	acc.2,00134$
	mov	r7,#0x06
	sjmp	00135$
00134$:
	mov	r7,#0x07
00135$:
	mov	_jm_xwrite_PARM_2,r7
	mov	dptr,#0x351e
	push	ar4
	push	ar3
	push	ar2
	lcall	_jm_xwrite
	mov	_jm_xwrite_PARM_2,_jm_data_prepare_turn_sloc0_1_0
	mov	dptr,#0x351f
	lcall	_jm_xwrite
	mov	_jm_xwrite_PARM_2,_jm_data_prepare_turn_sloc1_1_0
	mov	dptr,#0x3520
	lcall	_jm_xwrite
;	jm_w2_data_prepare24.c:40: a=R(0x0082);W(0x0082,a&0x3f);W(0x0068,4);
	mov	dptr,#0x0082
	lcall	_jm_xread
	mov	a, dpl
	anl	a,#0x3f
	mov	_jm_xwrite_PARM_2,a
	mov	dptr,#0x0082
	lcall	_jm_xwrite
	mov	_jm_xwrite_PARM_2,#0x04
	mov	dptr,#0x0068
	lcall	_jm_xwrite
;	jm_w2_data_prepare24.c:41: s->e8=2;s->ie&=0x7e;
	mov	a,#0x09
	add	a, _jm_data_prepare_turn_s_10000_21
	mov	r5,a
	clr	a
	addc	a, (_jm_data_prepare_turn_s_10000_21 + 1)
	mov	r6,a
	mov	r7,(_jm_data_prepare_turn_s_10000_21 + 2)
	mov	dpl,r5
	mov	dph,r6
	mov	b,r7
	mov	a,#0x02
	lcall	__gptrput
	mov	a,#0x08
	add	a, _jm_data_prepare_turn_s_10000_21
	mov	_jm_data_prepare_turn_sloc2_1_0,a
	clr	a
	addc	a, (_jm_data_prepare_turn_s_10000_21 + 1)
	mov	(_jm_data_prepare_turn_sloc2_1_0 + 1),a
	mov	(_jm_data_prepare_turn_sloc2_1_0 + 2),(_jm_data_prepare_turn_s_10000_21 + 2)
	mov	dpl,_jm_data_prepare_turn_sloc2_1_0
	mov	dph,(_jm_data_prepare_turn_sloc2_1_0 + 1)
	mov	b,(_jm_data_prepare_turn_sloc2_1_0 + 2)
	lcall	__gptrget
	mov	r7,a
	anl	ar7,#0x7e
	mov	dpl,_jm_data_prepare_turn_sloc2_1_0
	mov	dph,(_jm_data_prepare_turn_sloc2_1_0 + 1)
	mov	b,(_jm_data_prepare_turn_sloc2_1_0 + 2)
	mov	a,r7
	lcall	__gptrput
;	jm_w2_data_prepare24.c:42: a=R(0x351e);W(0x1480,a);W(0x1481,0);hi=R(0x351f);lo=R(0x3520);W(0x1482,hi);W(0x1483,lo);
	mov	dptr,#0x351e
	lcall	_jm_xread
	mov	_jm_xwrite_PARM_2,dpl
	mov	dptr,#0x1480
	lcall	_jm_xwrite
	mov	_jm_xwrite_PARM_2,#0x00
	mov	dptr,#0x1481
	lcall	_jm_xwrite
	mov	dptr,#0x351f
	lcall	_jm_xread
	mov	r7, dpl
	pop	ar2
	pop	ar3
	pop	ar4
	mov	dptr,#0x3520
	push	ar7
	push	ar4
	push	ar3
	push	ar2
	lcall	_jm_xread
	mov	r6, dpl
	pop	ar2
	pop	ar3
	pop	ar4
	pop	ar7
	mov	_jm_xwrite_PARM_2,r7
	mov	dptr,#0x1482
	push	ar6
	push	ar4
	push	ar3
	push	ar2
	lcall	_jm_xwrite
	pop	ar2
	pop	ar3
	pop	ar4
	pop	ar6
	mov	_jm_xwrite_PARM_2,r6
	mov	dptr,#0x1483
	push	ar4
	push	ar3
	push	ar2
	lcall	_jm_xwrite
;	jm_w2_data_prepare24.c:43: s->ie|=0x81;W(0x006b,0);s->foreground=0x9530;return;
	mov	dpl,_jm_data_prepare_turn_sloc2_1_0
	mov	dph,(_jm_data_prepare_turn_sloc2_1_0 + 1)
	mov	b,(_jm_data_prepare_turn_sloc2_1_0 + 2)
	lcall	__gptrget
	mov	r7,a
	orl	ar7,#0x81
	mov	dpl,_jm_data_prepare_turn_sloc2_1_0
	mov	dph,(_jm_data_prepare_turn_sloc2_1_0 + 1)
	mov	b,(_jm_data_prepare_turn_sloc2_1_0 + 2)
	mov	a,r7
	lcall	__gptrput
	mov	_jm_xwrite_PARM_2,#0x00
	mov	dptr,#0x006b
	lcall	_jm_xwrite
	pop	ar2
	pop	ar3
	pop	ar4
	mov	dpl,r2
	mov	dph,r3
	mov	b,r4
	mov	a,#0x30
	lcall	__gptrput
	inc	dptr
	mov	a,#0x95
	ljmp	__gptrput
00104$:
;	jm_w2_data_prepare24.c:45: if(s->foreground==0x9530){if(!(R(0x006b)&0x80u))return;}
	cjne	r0,#0x30,00113$
	cjne	r1,#0x95,00113$
	mov	dptr,#0x006b
	push	ar4
	push	ar3
	push	ar2
	lcall	_jm_xread
	mov	a, dpl
	pop	ar2
	pop	ar3
	pop	ar4
	jb	acc.7,00114$
	ret
00113$:
;	jm_w2_data_prepare24.c:46: else if(s->foreground==0x7ff5){if(!(R(0x50e5)&1u))return;}
	cjne	r0,#0xf5,00110$
	cjne	r1,#0x7f,00110$
	mov	dptr,#0x50e5
	push	ar4
	push	ar3
	push	ar2
	lcall	_jm_xread
	mov	a, dpl
	pop	ar2
	pop	ar3
	pop	ar4
	jb	acc.0,00114$
	ret
00110$:
;	jm_w2_data_prepare24.c:47: else return;
	ret
00114$:
;	jm_w2_data_prepare24.c:48: switch(s->status){
	mov	a,#0x02
	add	a, _jm_data_prepare_turn_s_10000_21
	mov	r5,a
	clr	a
	addc	a, (_jm_data_prepare_turn_s_10000_21 + 1)
	mov	r6,a
	mov	r7,(_jm_data_prepare_turn_s_10000_21 + 2)
	mov	dpl,r5
	mov	dph,r6
	mov	b,r7
	lcall	__gptrget
	mov  r1,a
	add	a,#0xff - 0x0f
	jnc	00223$
	ljmp	00124$
00223$:
	mov	a,r1
	add	a,#(00224$-3-.)
	movc	a,@a+pc
	mov	dpl,a
	mov	a,r1
	add	a,#(00225$-3-.)
	movc	a,@a+pc
	mov	dph,a
	clr	a
	jmp	@a+dptr
00224$:
	.db	00124$
	.db	00124$
	.db	00124$
	.db	00124$
	.db	00115$
	.db	00117$
	.db	00121$
	.db	00121$
	.db	00121$
	.db	00121$
	.db	00117$
	.db	00124$
	.db	00124$
	.db	00124$
	.db	00123$
	.db	00123$
00225$:
	.db	00124$>>8
	.db	00124$>>8
	.db	00124$>>8
	.db	00124$>>8
	.db	00115$>>8
	.db	00117$>>8
	.db	00121$>>8
	.db	00121$>>8
	.db	00121$>>8
	.db	00121$>>8
	.db	00117$>>8
	.db	00124$>>8
	.db	00124$>>8
	.db	00124$>>8
	.db	00123$>>8
	.db	00123$>>8
;	jm_w2_data_prepare24.c:49: case 4:pack_length(s);target=0x9b39;break;
00115$:
	mov	dpl, _jm_data_prepare_turn_s_10000_21
	mov	dph, (_jm_data_prepare_turn_s_10000_21 + 1)
	mov	b, (_jm_data_prepare_turn_s_10000_21 + 2)
	push	ar4
	push	ar3
	push	ar2
	lcall	_pack_length
	pop	ar2
	pop	ar3
	pop	ar4
	mov	_jm_data_prepare_turn_target_10000_22,#0x39
	mov	(_jm_data_prepare_turn_target_10000_22 + 1),#0x9b
	ljmp	00127$
;	jm_w2_data_prepare24.c:50: case 5:case 10:pack_length(s);target=0xd228;break;
00117$:
	mov	dpl, _jm_data_prepare_turn_s_10000_21
	mov	dph, (_jm_data_prepare_turn_s_10000_21 + 1)
	mov	b, (_jm_data_prepare_turn_s_10000_21 + 2)
	push	ar4
	push	ar3
	push	ar2
	lcall	_pack_length
	pop	ar2
	pop	ar3
	pop	ar4
	mov	_jm_data_prepare_turn_target_10000_22,#0x28
	mov	(_jm_data_prepare_turn_target_10000_22 + 1),#0xd2
	ljmp	00127$
;	jm_w2_data_prepare24.c:51: case 6:case 7:case 8:case 9:pack_count(s);target=0xd228;break;
00121$:
	mov	dpl, _jm_data_prepare_turn_s_10000_21
	mov	dph, (_jm_data_prepare_turn_s_10000_21 + 1)
	mov	b, (_jm_data_prepare_turn_s_10000_21 + 2)
	push	ar4
	push	ar3
	push	ar2
	lcall	_pack_count
	pop	ar2
	pop	ar3
	pop	ar4
	mov	_jm_data_prepare_turn_target_10000_22,#0x28
	mov	(_jm_data_prepare_turn_target_10000_22 + 1),#0xd2
	ljmp	00127$
;	jm_w2_data_prepare24.c:52: case 14:case 15:pack_count(s);target=0x673b;break;
00123$:
	mov	dpl, _jm_data_prepare_turn_s_10000_21
	mov	dph, (_jm_data_prepare_turn_s_10000_21 + 1)
	mov	b, (_jm_data_prepare_turn_s_10000_21 + 2)
	push	ar4
	push	ar3
	push	ar2
	lcall	_pack_count
	pop	ar2
	pop	ar3
	pop	ar4
	mov	_jm_data_prepare_turn_target_10000_22,#0x3b
	mov	(_jm_data_prepare_turn_target_10000_22 + 1),#0x67
	ljmp	00127$
;	jm_w2_data_prepare24.c:53: default:if(s->logical<15)W(0x3488u+s->logical,0x37);s->status=3;s->error=1;s->foreground=0xa58d;return;
00124$:
	push	ar5
	push	ar6
	push	ar7
	mov	a,#0x04
	add	a, _jm_data_prepare_turn_s_10000_21
	mov	r5,a
	clr	a
	addc	a, (_jm_data_prepare_turn_s_10000_21 + 1)
	mov	r6,a
	mov	r7,(_jm_data_prepare_turn_s_10000_21 + 2)
	mov	dpl,r5
	mov	dph,r6
	mov	b,r7
	lcall	__gptrget
	mov	_jm_data_prepare_turn_sloc2_1_0,a
	clr	c
	subb	a,#0x0f
	pop	ar7
	pop	ar6
	pop	ar5
	jnc	00126$
	push	ar5
	push	ar6
	push	ar7
	mov	r7,_jm_data_prepare_turn_sloc2_1_0
	mov	r6,#0x00
	mov	a,#0x88
	add	a, r7
	mov	r7,a
	mov	a,#0x34
	addc	a, r6
	mov	r6,a
	mov	dpl,r7
	mov	dph,r6
	mov	_jm_xwrite_PARM_2,#0x37
	push	ar7
	push	ar6
	push	ar5
	push	ar4
	push	ar3
	push	ar2
	lcall	_jm_xwrite
	pop	ar2
	pop	ar3
	pop	ar4
	pop	ar5
	pop	ar6
	pop	ar7
;	jm_w2_data_prepare24.c:47: else return;
	pop	ar7
	pop	ar6
	pop	ar5
;	jm_w2_data_prepare24.c:53: default:if(s->logical<15)W(0x3488u+s->logical,0x37);s->status=3;s->error=1;s->foreground=0xa58d;return;
00126$:
	mov	dpl,r5
	mov	dph,r6
	mov	b,r7
	mov	a,#0x03
	lcall	__gptrput
	add	a, _jm_data_prepare_turn_s_10000_21
	mov	r5,a
	clr	a
	addc	a, (_jm_data_prepare_turn_s_10000_21 + 1)
	mov	r6,a
	mov	r7,(_jm_data_prepare_turn_s_10000_21 + 2)
	mov	dpl,r5
	mov	dph,r6
	mov	b,r7
	mov	a,#0x01
	lcall	__gptrput
	mov	dpl,r2
	mov	dph,r3
	mov	b,r4
	mov	a,#0x8d
	lcall	__gptrput
	inc	dptr
	mov	a,#0xa5
;	jm_w2_data_prepare24.c:54: }
	ljmp	__gptrput
00127$:
;	jm_w2_data_prepare24.c:55: if(s->foreground==0x7ff5)tag(s);
	mov	dpl,r2
	mov	dph,r3
	mov	b,r4
	lcall	__gptrget
	mov	r6,a
	inc	dptr
	lcall	__gptrget
	mov	r7,a
	cjne	r6,#0xf5,00129$
	cjne	r7,#0x7f,00129$
	mov	dpl, _jm_data_prepare_turn_s_10000_21
	mov	dph, (_jm_data_prepare_turn_s_10000_21 + 1)
	mov	b, (_jm_data_prepare_turn_s_10000_21 + 2)
	push	ar4
	push	ar3
	push	ar2
	lcall	_tag
	pop	ar2
	pop	ar3
	pop	ar4
00129$:
;	jm_w2_data_prepare24.c:56: if(target==0xd228)s->flag22|=0x10;
	mov	r6,_jm_data_prepare_turn_target_10000_22
	mov	r7,(_jm_data_prepare_turn_target_10000_22 + 1)
	cjne	r6,#0x28,00131$
	cjne	r7,#0xd2,00131$
	mov	a,#0x06
	add	a, _jm_data_prepare_turn_s_10000_21
	mov	r5,a
	clr	a
	addc	a, (_jm_data_prepare_turn_s_10000_21 + 1)
	mov	r6,a
	mov	r7,(_jm_data_prepare_turn_s_10000_21 + 2)
	mov	dpl,r5
	mov	dph,r6
	mov	b,r7
	lcall	__gptrget
	mov	r1,a
	orl	ar1,#0x10
	mov	dpl,r5
	mov	dph,r6
	mov	b,r7
	mov	a,r1
	lcall	__gptrput
00131$:
;	jm_w2_data_prepare24.c:57: s->foreground=target;
	mov	dpl,r2
	mov	dph,r3
	mov	b,r4
	mov	a,_jm_data_prepare_turn_target_10000_22
	lcall	__gptrput
	inc	dptr
	mov	a,(_jm_data_prepare_turn_target_10000_22 + 1)
;	jm_w2_data_prepare24.c:58: }
	ljmp	__gptrput
	.area CSEG    (CODE)
	.area CONST   (CODE)
	.area XINIT   (CODE)
	.area CABS    (ABS,CODE)
