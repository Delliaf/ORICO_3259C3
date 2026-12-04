;--------------------------------------------------------
; File Created by SDCC : free open source ISO C Compiler
; Version 4.5.0 #15242 (Linux)
;--------------------------------------------------------
	.module jm_w2_foreground24
	
	.optsdcc -mmcs51 --model-small
;--------------------------------------------------------
; Public variables in this module
;--------------------------------------------------------
	.globl _jm_engine_busy
	.globl _jm_status_ready
	.globl _jm_foreground_ready
	.globl _jm_foreground_select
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
_reject_PARM_2:
	.ds 1
_jm_foreground_select_nonzero_10000_6:
	.ds 1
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
_jm_foreground_ready_sloc0_1_0:
	.ds 1
_jm_status_ready_sloc0_1_0:
	.ds 1
_jm_engine_busy_sloc0_1_0:
	.ds 1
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
;code          Allocated with name '_reject_PARM_2'
;s             Allocated to registers r5 r6 r7 
;------------------------------------------------------------
;	jm_w2_foreground24.c:10: static void reject(jm_foreground*s,uint8_t code){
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
;	jm_w2_foreground24.c:11: if(s->logical<15)W(0x3488u+s->logical,code);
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
	mov	_jm_xwrite_PARM_2,_reject_PARM_2
	push	ar7
	push	ar6
	push	ar5
	lcall	_jm_xwrite
	pop	ar5
	pop	ar6
	pop	ar7
00102$:
;	jm_w2_foreground24.c:12: s->status=3;s->error=1;s->flag20&=0xfbu;s->foreground=0xa58d;
	mov	a,#0x02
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
	add	a, r5
	mov	r2,a
	clr	a
	addc	a, r6
	mov	r3,a
	mov	ar4,r7
	mov	dpl,r2
	mov	dph,r3
	mov	b,r4
	mov	a,#0x01
	lcall	__gptrput
	mov	a,#0x05
	add	a, r5
	mov	r2,a
	clr	a
	addc	a, r6
	mov	r3,a
	mov	ar4,r7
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
	mov	dpl,r5
	mov	dph,r6
	mov	b,r7
	mov	a,#0x8d
	lcall	__gptrput
	inc	dptr
	mov	a,#0xa5
;	jm_w2_foreground24.c:13: }
	ljmp	__gptrput
;------------------------------------------------------------
;Allocation info for local variables in function 'jm_foreground_select'
;------------------------------------------------------------
;s             Allocated to registers r5 r6 r7 
;i             Allocated to registers r3 
;a             Allocated to registers 
;nonzero       Allocated with name '_jm_foreground_select_nonzero_10000_6'
;------------------------------------------------------------
;	jm_w2_foreground24.c:14: void jm_foreground_select(jm_foreground*s){
;	-----------------------------------------
;	 function jm_foreground_select
;	-----------------------------------------
_jm_foreground_select:
	mov	r5, dpl
	mov	r6, dph
	mov	r7, b
;	jm_w2_foreground24.c:15: uint8_t i,a,nonzero=0;
	mov	_jm_foreground_select_nonzero_10000_6,#0x00
;	jm_w2_foreground24.c:16: if((s->flag22&2u)&&R(0x3456)==0)return;
	mov	a,#0x06
	add	a, r5
	mov	r1,a
	clr	a
	addc	a, r6
	mov	r2,a
	mov	ar3,r7
	mov	dpl,r1
	mov	dph,r2
	mov	b,r3
	lcall	__gptrget
	jnb	acc.1,00102$
	mov	dptr,#0x3456
	push	ar7
	push	ar6
	push	ar5
	lcall	_jm_xread
	mov	a, dpl
	pop	ar5
	pop	ar6
	pop	ar7
	jnz	00102$
	ret
00102$:
;	jm_w2_foreground24.c:17: switch(s->status){
	mov	a,#0x02
	add	a, r5
	mov	r1,a
	clr	a
	addc	a, r6
	mov	r2,a
	mov	ar3,r7
	mov	dpl,r1
	mov	dph,r2
	mov	b,r3
	lcall	__gptrget
	mov  r3,a
	add	a,#0xff - 0x0f
	jnc	00231$
	ljmp	00124$
00231$:
	mov	a,r3
	add	a,#(00232$-3-.)
	movc	a,@a+pc
	mov	dpl,a
	mov	a,r3
	add	a,#(00233$-3-.)
	movc	a,@a+pc
	mov	dph,a
	clr	a
	jmp	@a+dptr
00232$:
	.db	00124$
	.db	00124$
	.db	00124$
	.db	00104$
	.db	00105$
	.db	00111$
	.db	00111$
	.db	00125$
	.db	00111$
	.db	00125$
	.db	00114$
	.db	00124$
	.db	00124$
	.db	00124$
	.db	00141$
	.db	00141$
00233$:
	.db	00124$>>8
	.db	00124$>>8
	.db	00124$>>8
	.db	00104$>>8
	.db	00105$>>8
	.db	00111$>>8
	.db	00111$>>8
	.db	00125$>>8
	.db	00111$>>8
	.db	00125$>>8
	.db	00114$>>8
	.db	00124$>>8
	.db	00124$>>8
	.db	00124$>>8
	.db	00141$>>8
	.db	00141$>>8
;	jm_w2_foreground24.c:18: case 3:s->flag20&=0xfbu;s->foreground=0xa58d;return;
00104$:
	mov	a,#0x05
	add	a, r5
	mov	r1,a
	clr	a
	addc	a, r6
	mov	r2,a
	mov	ar3,r7
	mov	dpl,r1
	mov	dph,r2
	mov	b,r3
	lcall	__gptrget
	mov	r0,a
	anl	ar0,#0xfb
	mov	dpl,r1
	mov	dph,r2
	mov	b,r3
	mov	a,r0
	lcall	__gptrput
	mov	ar1,r5
	mov	ar2,r6
	mov	ar3,r7
	mov	dpl,r1
	mov	dph,r2
	mov	b,r3
	mov	a,#0x8d
	lcall	__gptrput
	inc	dptr
	mov	a,#0xa5
	ljmp	__gptrput
;	jm_w2_foreground24.c:19: case 4:
00105$:
;	jm_w2_foreground24.c:20: s->flag20|=4u;
	mov	a,#0x05
	add	a, r5
	mov	r1,a
	clr	a
	addc	a, r6
	mov	r2,a
	mov	ar3,r7
	mov	dpl,r1
	mov	dph,r2
	mov	b,r3
	lcall	__gptrget
	mov	r0,a
	orl	ar0,#0x04
	mov	dpl,r1
	mov	dph,r2
	mov	b,r3
	mov	a,r0
	lcall	__gptrput
;	jm_w2_foreground24.c:21: if(!R(0x341c)&&!R(0x341d)){s->foreground=0xa58d;return;}
	mov	dptr,#0x341c
	push	ar7
	push	ar6
	push	ar5
	lcall	_jm_xread
	mov	a, dpl
	pop	ar5
	pop	ar6
	pop	ar7
	jz	00234$
	ljmp	00125$
00234$:
	mov	dptr,#0x341d
	push	ar7
	push	ar6
	push	ar5
	lcall	_jm_xread
	mov	a, dpl
	pop	ar5
	pop	ar6
	pop	ar7
	jz	00235$
	ljmp	00125$
00235$:
	mov	ar1,r5
	mov	ar2,r6
	mov	ar3,r7
	mov	dpl,r1
	mov	dph,r2
	mov	b,r3
	mov	a,#0x8d
	lcall	__gptrput
	inc	dptr
	mov	a,#0xa5
	ljmp	__gptrput
;	jm_w2_foreground24.c:23: case 5:case 6:case 8:s->flag20|=4u;break;
00111$:
	mov	a,#0x05
	add	a, r5
	mov	r1,a
	clr	a
	addc	a, r6
	mov	r2,a
	mov	ar3,r7
	mov	dpl,r1
	mov	dph,r2
	mov	b,r3
	lcall	__gptrget
	mov	r0,a
	orl	ar0,#0x04
	mov	dpl,r1
	mov	dph,r2
	mov	b,r3
	mov	a,r0
	lcall	__gptrput
	ljmp	00125$
;	jm_w2_foreground24.c:25: case 10:s->flag20&=0xfbu;break;
00114$:
	mov	a,#0x05
	add	a, r5
	mov	r1,a
	clr	a
	addc	a, r6
	mov	r2,a
	mov	ar3,r7
	mov	dpl,r1
	mov	dph,r2
	mov	b,r3
	lcall	__gptrget
	mov	r0,a
	anl	ar0,#0xfb
	mov	dpl,r1
	mov	dph,r2
	mov	b,r3
	mov	a,r0
	lcall	__gptrput
	ljmp	00125$
;	jm_w2_foreground24.c:27: for(i=0;i<2;i++){a=R(0x343eu+i);W(0x705cu+i,a);}
00141$:
	mov	r3,#0x00
00126$:
	mov	ar2,r3
	mov	ar1,r2
	mov	r2,#0x00
	mov	a,#0x3e
	add	a, r1
	mov	r0,a
	mov	a,#0x34
	addc	a, r2
	mov	r4,a
	mov	dpl,r0
	mov	dph,r4
	push	ar7
	push	ar6
	push	ar5
	push	ar3
	push	ar2
	push	ar1
	lcall	_jm_xread
	mov	_jm_xwrite_PARM_2,dpl
	pop	ar1
	pop	ar2
	mov	a,#0x5c
	add	a, r1
	mov	r1,a
	mov	a,#0x70
	addc	a, r2
	mov	r2,a
	mov	dpl,r1
	mov	dph,r2
	lcall	_jm_xwrite
	pop	ar3
	pop	ar5
	pop	ar6
	pop	ar7
	inc	r3
	cjne	r3,#0x02,00236$
00236$:
	jc	00126$
;	jm_w2_foreground24.c:28: for(i=0;i<4;i++){a=R(0x7060u+i);W(0x4c07u+i,a);}
	mov	r4,#0x00
00128$:
	mov	ar3,r4
	mov	r2,#0x00
	mov	a,#0x60
	add	a, r3
	mov	r0,a
	mov	a,#0x70
	addc	a, r2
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
	mov	a,#0x07
	add	a, r3
	mov	r3,a
	mov	a,#0x4c
	addc	a, r2
	mov	r2,a
	mov	dpl,r3
	mov	dph,r2
	lcall	_jm_xwrite
	pop	ar4
	pop	ar5
	pop	ar6
	pop	ar7
	inc	r4
	cjne	r4,#0x04,00238$
00238$:
	jc	00128$
;	jm_w2_foreground24.c:29: for(i=0;i<4;i++){if(R(0x4c07u+i)){nonzero=1;break;}}
	mov	r4,#0x00
00130$:
	mov	ar3,r4
	mov	r2,#0x00
	mov	a,#0x07
	add	a, r3
	mov	r3,a
	mov	a,#0x4c
	addc	a, r2
	mov	r2,a
	mov	dpl,r3
	mov	dph,r2
	push	ar7
	push	ar6
	push	ar5
	push	ar4
	lcall	_jm_xread
	mov	a, dpl
	pop	ar4
	pop	ar5
	pop	ar6
	pop	ar7
	jz	00131$
	mov	_jm_foreground_select_nonzero_10000_6,#0x01
	sjmp	00121$
00131$:
	inc	r4
	cjne	r4,#0x04,00241$
00241$:
	jc	00130$
00121$:
;	jm_w2_foreground24.c:30: if(!nonzero){reject(s,4);return;}
	mov	a,_jm_foreground_select_nonzero_10000_6
	jnz	00125$
	mov	_reject_PARM_2,#0x04
	mov	dpl, r5
	mov	dph, r6
	mov	b, r7
;	jm_w2_foreground24.c:32: default:reject(s,0x37);return;
	ljmp	_reject
00124$:
	mov	_reject_PARM_2,#0x37
	mov	dpl, r5
	mov	dph, r6
	mov	b, r7
;	jm_w2_foreground24.c:33: }
	ljmp	_reject
00125$:
;	jm_w2_foreground24.c:34: s->foreground=(s->flag20&1u)?0x7ff5:0xcc0f;
	mov	ar2,r5
	mov	ar3,r6
	mov	ar4,r7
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
	jnb	acc.0,00134$
	mov	r6,#0xf5
	mov	r7,#0x7f
	sjmp	00135$
00134$:
	mov	r6,#0x0f
	mov	r7,#0xcc
00135$:
	mov	dpl,r2
	mov	dph,r3
	mov	b,r4
	mov	a,r6
	lcall	__gptrput
	inc	dptr
	mov	a,r7
;	jm_w2_foreground24.c:35: }
	ljmp	__gptrput
;------------------------------------------------------------
;Allocation info for local variables in function 'jm_foreground_ready'
;------------------------------------------------------------
;direction     Allocated to registers r7 
;------------------------------------------------------------
;	jm_w2_foreground24.c:36: uint8_t jm_foreground_ready(uint8_t direction){
;	-----------------------------------------
;	 function jm_foreground_ready
;	-----------------------------------------
_jm_foreground_ready:
;	jm_w2_foreground24.c:37: return direction?(R(0x50e5)&1u)!=0:(R(0x006b)&0x80u)!=0;
	mov	a,dpl
	jz	00103$
	mov	dptr,#0x50e5
	lcall	_jm_xread
	mov	a,dpl
	anl	a,#0x01
	cjne	a,#0x01,00112$
00112$:
	cpl	c
	mov	_jm_foreground_ready_sloc0_1_0,c
	clr	a
	rlc	a
	mov	r7,a
	sjmp	00104$
00103$:
	mov	dptr,#0x006b
	lcall	_jm_xread
	mov	a,dpl
	anl	a,#0x80
	cjne	a,#0x01,00113$
00113$:
	cpl	c
	mov	_jm_foreground_ready_sloc0_1_0,c
	clr	a
	rlc	a
	mov	r7,a
00104$:
	mov	dpl, r7
;	jm_w2_foreground24.c:38: }
	ret
;------------------------------------------------------------
;Allocation info for local variables in function 'jm_status_ready'
;------------------------------------------------------------
;direction     Allocated to registers r7 
;------------------------------------------------------------
;	jm_w2_foreground24.c:39: uint8_t jm_status_ready(uint8_t direction){
;	-----------------------------------------
;	 function jm_status_ready
;	-----------------------------------------
_jm_status_ready:
;	jm_w2_foreground24.c:40: return direction?R(0x50e6)==8:(R(0x007b)&1u)!=0;
	mov	a,dpl
	jz	00103$
	mov	dptr,#0x50e6
	lcall	_jm_xread
	mov	r7, dpl
	clr	a
	cjne	r7,#0x08,00112$
	inc	a
00112$:
	mov	r7,a
	sjmp	00104$
00103$:
	mov	dptr,#0x007b
	lcall	_jm_xread
	mov	a,dpl
	anl	a,#0x01
	cjne	a,#0x01,00114$
00114$:
	cpl	c
	mov	_jm_status_ready_sloc0_1_0,c
	clr	a
	rlc	a
	mov	r7,a
00104$:
	mov	dpl, r7
;	jm_w2_foreground24.c:41: }
	ret
;------------------------------------------------------------
;Allocation info for local variables in function 'jm_engine_busy'
;------------------------------------------------------------
;	jm_w2_foreground24.c:42: uint8_t jm_engine_busy(void){
;	-----------------------------------------
;	 function jm_engine_busy
;	-----------------------------------------
_jm_engine_busy:
;	jm_w2_foreground24.c:43: return (R(0x7026)&1u)||(R(0x6387)&1u)||(R(0x714c)&1u);
	mov	dptr,#0x7026
	lcall	_jm_xread
	mov	a,dpl
	anl	a,#0x01
	jnz	00104$
	mov	dptr,#0x6387
	lcall	_jm_xread
	mov	a,dpl
	anl	a,#0x01
	jnz	00104$
	mov	dptr,#0x714c
	lcall	_jm_xread
	mov	a,dpl
	anl	a,#0x01
	jnz	00104$
;	assignBit
	clr	_jm_engine_busy_sloc0_1_0
	sjmp	00105$
00104$:
;	assignBit
	setb	_jm_engine_busy_sloc0_1_0
00105$:
	mov	c,_jm_engine_busy_sloc0_1_0
	clr	a
	rlc	a
	mov	dpl,a
;	jm_w2_foreground24.c:44: }
	ret
	.area CSEG    (CODE)
	.area CONST   (CODE)
	.area XINIT   (CODE)
	.area CABS    (ABS,CODE)
