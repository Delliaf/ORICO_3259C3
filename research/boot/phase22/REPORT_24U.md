# Phase 24U — original direct latch/restore and D4C7 lexical provenance
W01 Issue #1 PR14; generated owner-local W2 assembly `phase15/out/w2_LOCAL.asm` SHA256 `b69f7d5901e09d4483012241de5cf7db90a46d39abc2a44a84cda0ac3cc4a4b9`, checked against verified private original; no original assembly or private code uploaded. This is **ordinary static disassembly only**, not a full CFG or proof of hardware origin.
`w2_latch_static_provenance24.py` reproduces the exact literal caller graph:
| Direct D4B3 LCALL | Nearby D724 site |
|---|---|
|6756|677F LCALL|
|67D8|6801 LCALL|
|B2EA|B30E LJMP|
|C27D|C2A5 LJMP|
|CC8E|CCA9 LJMP|
|D211|D225 LJMP|
|D5ED|D5FD LJMP|
Seven pairs are **lexical candidates**, not proven well-nested on arbitrary execution paths. Actual full primary/secondary dynamic execution is independently verified only for 6756/677F (new24T) and67D8/6801 (prior24Q/R). Other five must be independently qualified, especially exceptional branches and nested interrupts.
Original direct `D4C7` calls/jumps: `B4B7 LCALL`, `BAFD LCALL`, `CB56 LCALL`, `DCCB LJMP`, `DDE9 LCALL` — separate 4-write effect, **not** part of D4B3. Exact direct bit0B writer `D4B6 SETB`; clear `D732 CLR`. Tested ordinary direct-byte IRAM21 write subset is empty. Do **not** conflate bit address `0x21` with byte address `0x21`; they refer to different IRAM locations in 8051.
Source-only static test PASS, two deliberately changed callsite/setter expectations rejected, result SHA256 identical to the local original listing record. Remaining indirect calls, ROM, aliasing through register-indirect writes, XDATA/SFR owners, interrupt priority and hardware admission unqualified. DIAG8X/8Y separately found natural IE enable and a software event-guard clear window; that is **not** a D4B3 physical-latch producer nor an IRQ contract. No hardware/device operation, candidate image or blocker closure.
Reproduce: `python3 research/boot/phase22/w2_latch_static_provenance24.py /owner-local/phase16` (negative flags documented by `--help`).
