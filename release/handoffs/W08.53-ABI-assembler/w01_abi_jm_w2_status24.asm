;--------------------------------------------------------
; File Created by SDCC : free open source ISO C Compiler
; Version 4.5.0 #15242 (Linux)
;--------------------------------------------------------
	.module jm_w2_status24
	
	.optsdcc -mmcs51 --model-small
;--------------------------------------------------------
; Public variables in this module
;--------------------------------------------------------
	.globl _jm_status_prepare
	.globl _jm_engine_busy
	.globl _jm_status_ready
	.globl _jm_foreground_ready
	.globl _jm_cread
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
_copy_PARM_2:
	.ds 2
_copy_PARM_3:
	.ds 1
_clear_PARM_2:
	.ds 1
_jm_status_prepare_s_10000_14:
	.ds 3
_jm_status_prepare_i_10000_15:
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
;Allocation info for local variables in function 'copy'
;------------------------------------------------------------
;src           Allocated with name '_copy_PARM_2'
;n             Allocated with name '_copy_PARM_3'
;dst           Allocated to registers r6 r7 
;i             Allocated to registers r5 
;a             Allocated to registers 
;------------------------------------------------------------
;	jm_w2_status24.c:15: static void copy(uint16_t dst,uint16_t src,uint8_t n){uint8_t i,a;for(i=0;i<n;i++){a=R(src+i);W(dst+i,a);}}
;	-----------------------------------------
;	 function copy
;	-----------------------------------------
_copy:
	ar7 = 0x07
	ar6 = 0x06
	ar5 = 0x05
	ar4 = 0x04
	ar3 = 0x03
	ar2 = 0x02
	ar1 = 0x01
	ar0 = 0x00
	mov	r6, dpl
	mov	r7, dph
	mov	r5,#0x00
00103$:
	clr	c
	mov	a,r5
	subb	a,_copy_PARM_3
	jnc	00105$
	mov	ar4,r5
	mov	r2,_copy_PARM_2
	mov	r3,(_copy_PARM_2 + 1)
	mov	ar1,r4
	mov	r4,#0x00
	mov	a,r1
	add	a, r2
	mov	r2,a
	mov	a,r4
	addc	a, r3
	mov	r3,a
	mov	dpl,r2
	mov	dph,r3
	push	ar7
	push	ar6
	push	ar5
	push	ar4
	push	ar1
	lcall	_jm_xread
	mov	_jm_xwrite_PARM_2,dpl
	pop	ar1
	pop	ar4
	pop	ar5
	pop	ar6
	pop	ar7
	mov	ar2,r6
	mov	ar3,r7
	mov	a,r1
	add	a, r2
	mov	r1,a
	mov	a,r4
	addc	a, r3
	mov	r4,a
	mov	dpl,r1
	mov	dph,r4
	push	ar7
	push	ar6
	push	ar5
	lcall	_jm_xwrite
	pop	ar5
	pop	ar6
	pop	ar7
	inc	r5
	sjmp	00103$
00105$:
	ret
;------------------------------------------------------------
;Allocation info for local variables in function 'clear'
;------------------------------------------------------------
;n             Allocated with name '_clear_PARM_2'
;dst           Allocated to registers r6 r7 
;i             Allocated to registers r5 
;------------------------------------------------------------
;	jm_w2_status24.c:16: static void clear(uint16_t dst,uint8_t n){uint8_t i;for(i=0;i<n;i++)W(dst+i,0);}
;	-----------------------------------------
;	 function clear
;	-----------------------------------------
_clear:
	mov	r6, dpl
	mov	r7, dph
	mov	r5,#0x00
00103$:
	clr	c
	mov	a,r5
	subb	a,_clear_PARM_2
	jnc	00105$
	mov	ar4,r5
	mov	ar2,r6
	mov	ar3,r7
	mov	ar1,r4
	mov	r4,#0x00
	mov	a,r1
	add	a, r2
	mov	r2,a
	mov	a,r4
	addc	a, r3
	mov	r3,a
	mov	dpl,r2
	mov	dph,r3
	mov	_jm_xwrite_PARM_2,r4
	push	ar7
	push	ar6
	push	ar5
	lcall	_jm_xwrite
	pop	ar5
	pop	ar6
	pop	ar7
	inc	r5
	sjmp	00103$
00105$:
	ret
;------------------------------------------------------------
;Allocation info for local variables in function 'jm_status_prepare'
;------------------------------------------------------------
;s             Allocated with name '_jm_status_prepare_s_10000_14'
;a             Allocated to registers 
;b             Allocated to registers 
;hi            Allocated to registers r4 
;lo            Allocated to registers 
;n             Allocated to registers r1 
;i             Allocated with name '_jm_status_prepare_i_10000_15'
;------------------------------------------------------------
;	jm_w2_status24.c:17: uint8_t jm_status_prepare(jm_status*s){
;	-----------------------------------------
;	 function jm_status_prepare
;	-----------------------------------------
_jm_status_prepare:
	mov	_jm_status_prepare_s_10000_14,dpl
	mov	(_jm_status_prepare_s_10000_14 + 1),dph
	mov	(_jm_status_prepare_s_10000_14 + 2),b
;	jm_w2_status24.c:19: if(!jm_foreground_ready(s->flag20&1u)||!jm_status_ready(s->flag20&1u)||jm_engine_busy())return 0;
	mov	a,#0x04
	add	a, _jm_status_prepare_s_10000_14
	mov	r2,a
	clr	a
	addc	a, (_jm_status_prepare_s_10000_14 + 1)
	mov	r3,a
	mov	r4,(_jm_status_prepare_s_10000_14 + 2)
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
	jz	00101$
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
	lcall	_jm_status_ready
	mov	a, dpl
	pop	ar2
	pop	ar3
	pop	ar4
	jz	00101$
	push	ar4
	push	ar3
	push	ar2
	lcall	_jm_engine_busy
	mov	a, dpl
	pop	ar2
	pop	ar3
	pop	ar4
	jz	00102$
00101$:
	mov	dpl, #0x00
	ret
00102$:
;	jm_w2_status24.c:20: W(0x5051,0x80);s->flag24&=0xbf;W(0x4b0d,0);W(0x4b0e,0xff);
	mov	_jm_xwrite_PARM_2,#0x80
	mov	dptr,#0x5051
	push	ar4
	push	ar3
	push	ar2
	lcall	_jm_xwrite
	pop	ar2
	pop	ar3
	pop	ar4
	mov	a,#0x05
	add	a, _jm_status_prepare_s_10000_14
	mov	r0,a
	clr	a
	addc	a, (_jm_status_prepare_s_10000_14 + 1)
	mov	r1,a
	mov	r7,(_jm_status_prepare_s_10000_14 + 2)
	mov	dpl,r0
	mov	dph,r1
	mov	b,r7
	lcall	__gptrget
	mov	r6,a
	anl	ar6,#0xbf
	mov	dpl,r0
	mov	dph,r1
	mov	b,r7
	mov	a,r6
	lcall	__gptrput
	mov	_jm_xwrite_PARM_2,#0x00
	mov	dptr,#0x4b0d
	push	ar7
	push	ar4
	push	ar3
	push	ar2
	push	ar1
	push	ar0
	lcall	_jm_xwrite
	mov	_jm_xwrite_PARM_2,#0xff
	mov	dptr,#0x4b0e
	lcall	_jm_xwrite
	pop	ar0
	pop	ar1
	pop	ar2
	pop	ar3
	pop	ar4
	pop	ar7
;	jm_w2_status24.c:21: if(!(s->flag24&0x20)&&!(s->flag20&4)){
	mov	dpl,r0
	mov	dph,r1
	mov	b,r7
	lcall	__gptrget
	jb	acc.5,00109$
	mov	dpl,r2
	mov	dph,r3
	mov	b,r4
	lcall	__gptrget
	mov	r7,a
	jb	acc.2,00109$
;	jm_w2_status24.c:22: if(s->flag20&1)W(0x50ec,4);else{a=R(0x0082);W(0x0082,(a&0x3f)|0x40);}
	mov	a,r7
	jnb	acc.0,00106$
	mov	_jm_xwrite_PARM_2,#0x04
	mov	dptr,#0x50ec
	push	ar4
	push	ar3
	push	ar2
	lcall	_jm_xwrite
	pop	ar2
	pop	ar3
	pop	ar4
	sjmp	00109$
00106$:
	mov	dptr,#0x0082
	push	ar4
	push	ar3
	push	ar2
	lcall	_jm_xread
	mov	a, dpl
	anl	a,#0x3f
	orl	a,#0x40
	mov	_jm_xwrite_PARM_2,a
	mov	dptr,#0x0082
	lcall	_jm_xwrite
	pop	ar2
	pop	ar3
	pop	ar4
00109$:
;	jm_w2_status24.c:24: clear(0x4b10,16);W(0x4b10,3);hi=R(0x35d1);lo=R(0x35d2);W(0x4b12,hi);W(0x4b13,lo);W(0x4b16,s->error?2:0);
	mov	_clear_PARM_2,#0x10
	mov	dptr,#0x4b10
	push	ar4
	push	ar3
	push	ar2
	lcall	_clear
	mov	_jm_xwrite_PARM_2,#0x03
	mov	dptr,#0x4b10
	lcall	_jm_xwrite
	mov	dptr,#0x35d1
	lcall	_jm_xread
	mov	r7, dpl
	pop	ar2
	pop	ar3
	pop	ar4
	mov	dptr,#0x35d2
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
	mov	dptr,#0x4b12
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
	mov	dptr,#0x4b13
	push	ar4
	push	ar3
	push	ar2
	lcall	_jm_xwrite
	pop	ar2
	pop	ar3
	pop	ar4
	mov	a,#0x03
	add	a, _jm_status_prepare_s_10000_14
	mov	r5,a
	clr	a
	addc	a, (_jm_status_prepare_s_10000_14 + 1)
	mov	r6,a
	mov	r7,(_jm_status_prepare_s_10000_14 + 2)
	mov	dpl,r5
	mov	dph,r6
	mov	b,r7
	lcall	__gptrget
	jz	00134$
	mov	a,#0x02
00134$:
	mov	_jm_xwrite_PARM_2, a
	mov	dptr,#0x4b16
	push	ar4
	push	ar3
	push	ar2
	lcall	_jm_xwrite
	pop	ar2
	pop	ar3
	pop	ar4
;	jm_w2_status24.c:25: a=R(0x3488u+s->logical);
	mov	a,#0x02
	add	a, _jm_status_prepare_s_10000_14
	mov	r5,a
	clr	a
	addc	a, (_jm_status_prepare_s_10000_14 + 1)
	mov	r6,a
	mov	r7,(_jm_status_prepare_s_10000_14 + 2)
	mov	dpl,r5
	mov	dph,r6
	mov	b,r7
	lcall	__gptrget
	mov	r0,a
	mov	r1,#0x00
	mov	a,#0x88
	add	a, r0
	mov	r0,a
	mov	a,#0x34
	addc	a, r1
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
	mov	a, dpl
	pop	ar2
	pop	ar3
	pop	ar4
	pop	ar5
	pop	ar6
	pop	ar7
;	jm_w2_status24.c:26: if(a){
	jnz	00264$
	ljmp	00114$
00264$:
;	jm_w2_status24.c:27: clear(0x3a00,128);W(0x3a00,0x70);W(0x3a07,0x0a);
	push	ar2
	push	ar3
	push	ar4
	mov	_clear_PARM_2,#0x80
	mov	dptr,#0x3a00
	push	ar7
	push	ar6
	push	ar5
	push	ar4
	push	ar3
	push	ar2
	lcall	_clear
	mov	_jm_xwrite_PARM_2,#0x70
	mov	dptr,#0x3a00
	lcall	_jm_xwrite
	mov	_jm_xwrite_PARM_2,#0x0a
	mov	dptr,#0x3a07
	lcall	_jm_xwrite
	pop	ar2
	pop	ar3
	pop	ar4
	pop	ar5
	pop	ar6
	pop	ar7
;	jm_w2_status24.c:28: a=R(0x3488u+s->logical);W(0x3a02,jm_cread(0x5bebu+3u*a));W(0x3a0c,jm_cread(0x5becu+3u*a));
	mov	dpl,r5
	mov	dph,r6
	mov	b,r7
	lcall	__gptrget
	mov	r0,a
	mov	r1,#0x00
	mov	a,#0x88
	add	a, r0
	mov	r0,a
	mov	a,#0x34
	addc	a, r1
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
	mov	r1, dpl
	mov	__mulint_PARM_2,r1
	mov	(__mulint_PARM_2 + 1),#0x00
	mov	dptr,#0x0003
	lcall	__mulint
	mov	r0, dpl
	mov	r1, dph
	pop	ar2
	pop	ar3
	pop	ar4
	mov	a,#0xeb
	add	a, r0
	mov	r3,a
	mov	a,#0x5b
	addc	a, r1
	mov	r4,a
	mov	dpl,r3
	mov	dph,r4
	push	ar4
	push	ar3
	push	ar2
	push	ar1
	push	ar0
	lcall	_jm_cread
	mov	_jm_xwrite_PARM_2,dpl
	mov	dptr,#0x3a02
	lcall	_jm_xwrite
	pop	ar0
	pop	ar1
	mov	a,#0xec
	add	a, r0
	mov	r0,a
	mov	a,#0x5b
	addc	a, r1
	mov	r1,a
	mov	dpl,r0
	mov	dph,r1
	lcall	_jm_cread
	mov	_jm_xwrite_PARM_2,dpl
	mov	dptr,#0x3a0c
	lcall	_jm_xwrite
	pop	ar2
	pop	ar3
	pop	ar4
	pop	ar5
	pop	ar6
	pop	ar7
;	jm_w2_status24.c:29: a=R(0x3488u+s->logical);W(0x3a0d,jm_cread(0x5bedu+3u*a));
	mov	dpl,r5
	mov	dph,r6
	mov	b,r7
	lcall	__gptrget
	mov	r4,a
	mov	r3,#0x00
	mov	a,#0x88
	add	a, r4
	mov	r4,a
	mov	a,#0x34
	addc	a, r3
	mov	r3,a
	mov	dpl,r4
	mov	dph,r3
	push	ar7
	push	ar6
	push	ar5
	push	ar3
	push	ar2
	lcall	_jm_xread
	mov	r4, dpl
	pop	ar2
	pop	ar3
	mov	__mulint_PARM_2,r4
	mov	(__mulint_PARM_2 + 1),#0x00
	mov	dptr,#0x0003
	push	ar4
	push	ar3
	push	ar2
	lcall	__mulint
	mov	a, dpl
	mov	b, dph
	pop	ar2
	pop	ar3
	pop	ar4
	add	a, #0xed
	mov	r3,a
	mov	a,#0x5b
	addc	a, b
	mov	r4,a
	mov	dpl,r3
	mov	dph,r4
	push	ar4
	push	ar3
	push	ar2
	lcall	_jm_cread
	mov	_jm_xwrite_PARM_2,dpl
	mov	dptr,#0x3a0d
	lcall	_jm_xwrite
	pop	ar2
	pop	ar3
	pop	ar4
	pop	ar5
	pop	ar6
	pop	ar7
;	jm_w2_status24.c:30: for(i=0;i<4;i++){a=R(0x4c0bu+i);W(0x3a03u+i,a);}
	mov	_jm_status_prepare_i_10000_15,#0x00
;	jm_w2_status24.c:19: if(!jm_foreground_ready(s->flag20&1u)||!jm_status_ready(s->flag20&1u)||jm_engine_busy())return 0;
	pop	ar4
	pop	ar3
	pop	ar2
;	jm_w2_status24.c:30: for(i=0;i<4;i++){a=R(0x4c0bu+i);W(0x3a03u+i,a);}
00128$:
	push	ar5
	push	ar6
	push	ar7
	mov	r0,_jm_status_prepare_i_10000_15
	mov	r1,#0x00
	mov	a,#0x0b
	add	a, r0
	mov	r6,a
	mov	a,#0x4c
	addc	a, r1
	mov	r7,a
	mov	dpl,r6
	mov	dph,r7
	push	ar7
	push	ar6
	push	ar5
	push	ar4
	push	ar3
	push	ar2
	push	ar1
	push	ar0
	lcall	_jm_xread
	mov	_jm_xwrite_PARM_2,dpl
	pop	ar0
	pop	ar1
	mov	a,#0x03
	add	a, r0
	mov	r0,a
	mov	a,#0x3a
	addc	a, r1
	mov	r1,a
	mov	dpl,r0
	mov	dph,r1
	lcall	_jm_xwrite
	pop	ar2
	pop	ar3
	pop	ar4
	pop	ar5
	pop	ar6
	pop	ar7
	inc	_jm_status_prepare_i_10000_15
	clr	c
	mov	a,_jm_status_prepare_i_10000_15
	subb	a,#0x04
	pop	ar7
	pop	ar6
	pop	ar5
	jc	00128$
;	jm_w2_status24.c:31: for(i=0;i<4;i++){a=R(0x4c0fu+i);W(0x3a08u+i,a);}
	mov	_jm_status_prepare_i_10000_15,#0x00
00130$:
	push	ar5
	push	ar6
	push	ar7
	mov	r0,_jm_status_prepare_i_10000_15
	mov	r1,#0x00
	mov	a,#0x0f
	add	a, r0
	mov	r6,a
	mov	a,#0x4c
	addc	a, r1
	mov	r7,a
	mov	dpl,r6
	mov	dph,r7
	push	ar7
	push	ar6
	push	ar5
	push	ar4
	push	ar3
	push	ar2
	push	ar1
	push	ar0
	lcall	_jm_xread
	mov	_jm_xwrite_PARM_2,dpl
	pop	ar0
	pop	ar1
	mov	a,#0x08
	add	a, r0
	mov	r0,a
	mov	a,#0x3a
	addc	a, r1
	mov	r1,a
	mov	dpl,r0
	mov	dph,r1
	lcall	_jm_xwrite
	pop	ar2
	pop	ar3
	pop	ar4
	pop	ar5
	pop	ar6
	pop	ar7
	inc	_jm_status_prepare_i_10000_15
	clr	c
	mov	a,_jm_status_prepare_i_10000_15
	subb	a,#0x04
	pop	ar7
	pop	ar6
	pop	ar5
	jc	00130$
;	jm_w2_status24.c:32: W(0x341c,0);W(0x341d,18);copy(0x4b20,0x3a00,48);
	mov	_jm_xwrite_PARM_2,#0x00
	mov	dptr,#0x341c
	push	ar7
	push	ar6
	push	ar5
	push	ar4
	push	ar3
	push	ar2
	lcall	_jm_xwrite
	mov	_jm_xwrite_PARM_2,#0x12
	mov	dptr,#0x341d
	lcall	_jm_xwrite
	mov	_copy_PARM_2,#0x00
	mov	(_copy_PARM_2 + 1),#0x3a
	mov	_copy_PARM_3,#0x30
	mov	dptr,#0x4b20
	lcall	_copy
;	jm_w2_status24.c:33: hi=R(0x341c);lo=R(0x341d);W(0x4b1e,hi);W(0x4b1f,lo);
	mov	dptr,#0x341c
	lcall	_jm_xread
	mov	r1, dpl
	mov	dptr,#0x341d
	push	ar1
	lcall	_jm_xread
	mov	r0, dpl
	pop	ar1
	mov	_jm_xwrite_PARM_2,r1
	mov	dptr,#0x4b1e
	push	ar0
	lcall	_jm_xwrite
	pop	ar0
	mov	_jm_xwrite_PARM_2,r0
	mov	dptr,#0x4b1f
	lcall	_jm_xwrite
	pop	ar2
	pop	ar3
	pop	ar4
	pop	ar5
	pop	ar6
	pop	ar7
	sjmp	00115$
00114$:
;	jm_w2_status24.c:34: }else{W(0x4b1e,0);W(0x4b1f,0);}
	mov	_jm_xwrite_PARM_2,#0x00
	mov	dptr,#0x4b1e
	push	ar7
	push	ar6
	push	ar5
	push	ar4
	push	ar3
	push	ar2
	lcall	_jm_xwrite
	mov	_jm_xwrite_PARM_2,#0x00
	mov	dptr,#0x4b1f
	lcall	_jm_xwrite
	pop	ar2
	pop	ar3
	pop	ar4
	pop	ar5
	pop	ar6
	pop	ar7
00115$:
;	jm_w2_status24.c:36: (void)R(0x4b1f);(void)R(0x4b1e);n=(uint8_t)(R(0x4b1f)+16);
	mov	dptr,#0x4b1f
	push	ar7
	push	ar6
	push	ar5
	push	ar4
	push	ar3
	push	ar2
	lcall	_jm_xread
	mov	dptr,#0x4b1e
	lcall	_jm_xread
	mov	dptr,#0x4b1f
	lcall	_jm_xread
	mov	r1, dpl
	pop	ar2
	pop	ar3
	pop	ar4
	pop	ar5
	pop	ar6
	pop	ar7
	mov	a,#0x10
	add	a, r1
	mov	r1,a
;	jm_w2_status24.c:37: if(s->flag20&1){
	mov	dpl,r2
	mov	dph,r3
	mov	b,r4
	lcall	__gptrget
	jb	acc.0,00267$
	ljmp	00120$
00267$:
;	jm_w2_status24.c:38: hi=R(0x4b12);lo=R(0x4b13);W(0x5074,lo);W(0x5075,hi);
	mov	dptr,#0x4b12
	push	ar7
	push	ar6
	push	ar5
	push	ar1
	lcall	_jm_xread
	mov	r4, dpl
	pop	ar1
	mov	dptr,#0x4b13
	push	ar4
	push	ar1
	lcall	_jm_xread
	mov	_jm_xwrite_PARM_2,dpl
	mov	dptr,#0x5074
	lcall	_jm_xwrite
	pop	ar1
	pop	ar4
	mov	_jm_xwrite_PARM_2,r4
	mov	dptr,#0x5075
	push	ar1
	lcall	_jm_xwrite
	pop	ar1
;	jm_w2_status24.c:39: W(0x7028,n);W(0x7029,0);W(0x5061,n);W(0x5062,0);W(0x5051,0x17);W(0x7026,2);
	mov	_jm_xwrite_PARM_2,r1
	mov	dptr,#0x7028
	push	ar1
	lcall	_jm_xwrite
	mov	_jm_xwrite_PARM_2,#0x00
	mov	dptr,#0x7029
	lcall	_jm_xwrite
	pop	ar1
	mov	_jm_xwrite_PARM_2,r1
	mov	dptr,#0x5061
	lcall	_jm_xwrite
	mov	_jm_xwrite_PARM_2,#0x00
	mov	dptr,#0x5062
	lcall	_jm_xwrite
	mov	_jm_xwrite_PARM_2,#0x17
	mov	dptr,#0x5051
	lcall	_jm_xwrite
	mov	_jm_xwrite_PARM_2,#0x02
	mov	dptr,#0x7026
	lcall	_jm_xwrite
	pop	ar5
	pop	ar6
	pop	ar7
;	jm_w2_status24.c:40: while(R(0x7026)&1u){} W(0x4c44,0);
00116$:
	mov	dptr,#0x7026
	push	ar7
	push	ar6
	push	ar5
	lcall	_jm_xread
	mov	a, dpl
	pop	ar5
	pop	ar6
	pop	ar7
	jb	acc.0,00116$
	mov	_jm_xwrite_PARM_2,#0x00
	mov	dptr,#0x4c44
	push	ar7
	push	ar6
	push	ar5
	lcall	_jm_xwrite
	pop	ar5
	pop	ar6
	pop	ar7
	sjmp	00121$
00120$:
;	jm_w2_status24.c:41: }else{W(0x0068,n);copy(0x1480,0x4b10,(uint8_t)((n+3u)&0xfcu));W(0x006b,0);}
	mov	_jm_xwrite_PARM_2,r1
	mov	dptr,#0x0068
	push	ar7
	push	ar6
	push	ar5
	push	ar1
	lcall	_jm_xwrite
	pop	ar1
	mov	a,#0x03
	add	a, r1
	anl	a,#0xfc
	mov	_copy_PARM_3,a
	mov	_copy_PARM_2,#0x10
	mov	(_copy_PARM_2 + 1),#0x4b
	mov	dptr,#0x1480
	lcall	_copy
	mov	_jm_xwrite_PARM_2,#0x00
	mov	dptr,#0x006b
	lcall	_jm_xwrite
	pop	ar5
	pop	ar6
	pop	ar7
00121$:
;	jm_w2_status24.c:42: if(s->logical<15)W(0x3488u+s->logical,0);
	mov	dpl,r5
	mov	dph,r6
	mov	b,r7
	lcall	__gptrget
	mov	r7,a
	cjne	r7,#0x0f,00269$
00269$:
	jnc	00123$
	mov	r6,#0x00
	mov	a,#0x88
	add	a, r7
	mov	r7,a
	mov	a,#0x34
	addc	a, r6
	mov	r6,a
	mov	dpl,r7
	mov	dph,r6
	mov	_jm_xwrite_PARM_2,#0x00
	lcall	_jm_xwrite
00123$:
;	jm_w2_status24.c:43: a=R(0x4b0c);W(0x4b0c,a&0xfe);
	mov	dptr,#0x4b0c
	lcall	_jm_xread
	mov	a, dpl
	anl	a,#0xfe
	mov	_jm_xwrite_PARM_2,a
	mov	dptr,#0x4b0c
	lcall	_jm_xwrite
;	jm_w2_status24.c:44: hi=R(0x4b12);lo=R(0x4b13);W(0x780a,lo);W(0x780b,hi);
	mov	dptr,#0x4b12
	lcall	_jm_xread
	mov	r7, dpl
	mov	dptr,#0x4b13
	push	ar7
	lcall	_jm_xread
	mov	_jm_xwrite_PARM_2,dpl
	mov	dptr,#0x780a
	lcall	_jm_xwrite
	pop	ar7
	mov	_jm_xwrite_PARM_2,r7
	mov	dptr,#0x780b
	lcall	_jm_xwrite
;	jm_w2_status24.c:45: a=R(0x781b);if(!(a&0x20)){a=R(0x781b);W(0x7806,a&31);}
	mov	dptr,#0x781b
	lcall	_jm_xread
	mov	a, dpl
	jb	acc.5,00125$
	mov	dptr,#0x781b
	lcall	_jm_xread
	mov	a, dpl
	anl	a,#0x1f
	mov	_jm_xwrite_PARM_2,a
	mov	dptr,#0x7806
	lcall	_jm_xwrite
00125$:
;	jm_w2_status24.c:46: a=R(0x780d)>>5;W(0x78e0,0x80);b=R(0x41e3u+a);W(0x41e3u+a,(uint8_t)(b-1));
	mov	dptr,#0x780d
	lcall	_jm_xread
	mov	a,dpl
	swap	a
	rr	a
	anl	a,#0x07
	mov	r7,a
	mov	_jm_xwrite_PARM_2,#0x80
	mov	dptr,#0x78e0
	push	ar7
	lcall	_jm_xwrite
	pop	ar7
	mov	r6,#0x00
	mov	a,#0xe3
	add	a, r7
	mov	r7,a
	mov	a,#0x41
	addc	a, r6
	mov	r6,a
	mov	dpl, r7
	mov	dph, r6
	push	ar7
	push	ar6
	lcall	_jm_xread
	mov	r5, dpl
	pop	ar6
	pop	ar7
	dec	r5
	mov	_jm_xwrite_PARM_2,r5
	mov	dpl, r7
	mov	dph, r6
	lcall	_jm_xwrite
;	jm_w2_status24.c:47: if(R(0x780c)&2)W(0x78e1,0x80);
	mov	dptr,#0x780c
	lcall	_jm_xread
	mov	a, dpl
	jnb	acc.1,00127$
	mov	_jm_xwrite_PARM_2,#0x80
	mov	dptr,#0x78e1
	lcall	_jm_xwrite
00127$:
;	jm_w2_status24.c:48: W(0x780c,0);W(0x780d,0xff);W(0x780e,0xff);W(0x780f,0xff);W(0x7808,31);
	mov	_jm_xwrite_PARM_2,#0x00
	mov	dptr,#0x780c
	lcall	_jm_xwrite
	mov	_jm_xwrite_PARM_2,#0xff
	mov	dptr,#0x780d
	lcall	_jm_xwrite
	mov	_jm_xwrite_PARM_2,#0xff
	mov	dptr,#0x780e
	lcall	_jm_xwrite
	mov	_jm_xwrite_PARM_2,#0xff
	mov	dptr,#0x780f
	lcall	_jm_xwrite
	mov	_jm_xwrite_PARM_2,#0x1f
	mov	dptr,#0x7808
	lcall	_jm_xwrite
;	jm_w2_status24.c:49: s->foreground=0xb974;return 1;
	mov	r5,_jm_status_prepare_s_10000_14
	mov	r6,(_jm_status_prepare_s_10000_14 + 1)
	mov	r7,(_jm_status_prepare_s_10000_14 + 2)
	mov	dpl,r5
	mov	dph,r6
	mov	b,r7
	mov	a,#0x74
	lcall	__gptrput
	inc	dptr
	mov	a,#0xb9
	lcall	__gptrput
	mov	dpl, #0x01
;	jm_w2_status24.c:50: }
	ret
	.area CSEG    (CODE)
	.area CONST   (CODE)
	.area XINIT   (CODE)
	.area CABS    (ABS,CODE)
