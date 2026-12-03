; SDCC default MCS51 ABI hypothesis: first uint16_t argument and return in DPTR.
; Compile/link/disassembly probe only; no device I/O.
.module jm_abi_probe
.globl _jm_probe_plus_one
.area CSEG (CODE)
_jm_probe_plus_one:
    inc dptr
    ret
