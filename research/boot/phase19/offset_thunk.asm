; Research-only adapter for W2 logical address arithmetic.
; Entry: active R2:R1 base, DPTR offset; returns DPTR modulo 65536.
; Preconditions: EA=0, selector0, sufficient stack, SDCC bank0 ABI,
; _bp allocated separately from original firmware globals.
; Preserves ACC, B, PSW and all four register banks; no device access.
; Not the complete 5A10 ABI (no MOVX, original clobbers/flags differ).
.module jm_offset_thunk
.globl _jm_offset
.globl _jm_offset_thunk
.area CSEG (CODE)
_jm_offset_thunk:
    push 0xd0
    push 0xe0
    push 0xf0
    push 0x00
    push 0x06
    push 0x07
    push 0x82
    push 0x83
    mov dpl,r1
    mov dph,r2
    anl 0xd0,#0xe7
    lcall _jm_offset
    dec sp
    dec sp
    pop 0x07
    pop 0x06
    pop 0x00
    pop 0xf0
    pop 0xe0
    pop 0xd0
    ret
