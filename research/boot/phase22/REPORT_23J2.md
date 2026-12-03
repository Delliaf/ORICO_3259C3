# Phase 23J.2 — staged ATA IDENTIFY geometry and capacity/provisioning provenance

W01 #1 / PR14; parent 88d157a6f1c3400ed1c8ecb0c45488cb72c94263. Scope phase22 only. Same verified owner ZIP/raw W2 baseline, Phase23I C pin, restored ATL worktree and governance/dependency pins as REPORT_23J1.md. New DIAG extended correction at07f18a5c preserved. No additional hardware work, no use of invalid FA backup or W2 CODE image as runtime RAM. No sibling or sandbox lifecycle changes.

## Original 1992..1BAF (CPU), staged buffer XDATA3600..37FF

Local entry after earlier IDENTIFY parser prefix, not actual ATA fetch or validation of full512-byte response/checksum. Index ctx=XDATA3513, mode=IRAM47; tested ctx0..2, mode0/1/0E. W2 both CODE views equal, DPS0, local SP6F, bank selections as fixture. The input field offsets correspond to ATA IDENTIFY word layout; no independently verified actual disk identity in the bench.

- Clear3EF8+ctx, set1 if (36AF&C0)==40 and36AD.bit2. These offsets are high bytes of words87/86, consistent with valid command-set extension and enabled 48-bit addressing. Actual capacity source when flag set: six bytes36C8..CD (word100 onward; low48), else four bytes3678..7B (words60/61) and two zero bytes. Does not read the extended word230 block for this local selection.
- Destination3E08+6*ctx if mode0E or (mode1 and ctx!=0), else3F98. Thus the bench pattern36C8 and3E08 now has an original CPU producer connection, not proof of actual mode or chronological transfer.
- Clear345D, initialize345E=FF, then if 36B0&7F !=0 writes highest set bit index0..6 to345E and sets345D=1 if36B1&7F !=0. These bytes correspond to word88 supported/active UDMA bits; original mask and priority reproduced for all256 low bytes and four active samples, not SATA link speed proof.
- Clear3F00/08/10+ctx. If (36D5&C0)==40 (word106 high-byte validity), bit4 takes priority: set3F00+ctx=1, map only observed high byte36EB (word117 high byte) values2/4/8 to exponent1/2/3 respectively, other tested values leave0. If bit4 clear and bit5 set, sets3F08+ctx=1. Does not parse a general 32-bit words117/118 value here. Invalid/unsupported field fixtures not proven reachable. This supplies the original 3F10 exponent producer consumed by7868, not physical block alignment.
- At1B7D..1BAF: writes3FA9+ctx=3752&1 if mode0E else0. 3752 corresponds to word169 low byte, bit0 ATA DATA SET MANAGEMENT/TRIM support. 540 nonzero flag fixtures. This is a concrete source for the flag consumed by prior VPD logic; do not conclude SSD or correct UNMAP operation solely from support bit. RC16 local provisioning flags still zero as established23I. Notify W02/W03/W08.

## Original actual caller 1BAF ->1BB4 inline computed index

Three bounded branches ctx0..2 (actual table at1BC7). Context0 selects3E08 in mode0E else3F98; ctx1 copies3E0E only in mode0E/1; ctx2 copies3E14 only in mode0E. Copies six bytes to7A00+8*ctx then from there to4CFE+120*ctx. 7A07+8*ctx bit0 is set/cleared from3EF8+ctx. If3F00+ctx nonzero, exponent1/2/3 ORs22/44/66 respectively into same flag byte (not an unconditional overwrite). Actual LCALL/RET returns to1BB2 with restored local SP. Cases3..7 and surrounding caller/other context modes not implemented. Independent C logical adapter model; not drop-in ABI. 1668 publish cases.

## Composed local geometry -> primary -> RC16

48 same-VM fixtures: original1992 -> actual1BAF call ->4C67 initialization prefix ->48EA RC16, context0..2, legacy/extended, exp0..3, two banks. 24 extended fixtures use bench reported count7814037168; legacy fixture0x12345678. All primary and alternate six-byte records match chosen staged ATA bytes, source exponent from word106/117 fields. Explicit arithmetic sample70C0..5 = blocks-1 supplied after initialization; actual original formatting matches C and assertions. No assumption hardware subtracts one, transfer happened, actual IDENTIFY buffer is fresh, or LUN corresponds to physical port. DIAG selected data did not include complete IDENTIFY payload and installed hash is unverified. Next actual producer of3600 buffer, full caller chain/IRQ and data response5DB6, contextual F01/F03 handoff, no modification of device behavior.

## Validation

2692 geometry fragments (1620 mode/index/field cases +1024 UDMA mask/active +48 composed), 1668 publish,48 init,48 response: 4456 nested compared fragments/turns,64904 ordered XDATA writes; two identical JSON runs, exit0. Two transient negative controls rejected (capability gate and sector mapping); no modified image output. GCC15.2 strict warnings; Python3.13.5. SDCC4.5.0 #15242 -mmcs51 --model-small --std-c11 --opt-code-size -c jm_w2_identify23.c PASS, textual REL11271 bytes, not target code size. Prior capacity/table REL PASS. Local real-stack bounded VM; no full target ABI/scratch registers/read order/interrupt timing/physical computation, target link, native independent replay, full startup or host response. No original/decoded image or binaries committed.

Reproduce with prior private read-only owner ZIP and pinned Phase23I C:
    export PYTHONPATH=tools:research/boot:research/boot/phase10:research/boot/phase22
    python3 research/boot/phase22/w2_identify23_test.py /owner-local/binaries_only.zip /owner-local/identify.json research/boot/phase22/jm_w2_capacity23.c
    cmp /owner-local/identify.json research/boot/phase22/w2_identify23.json

Exact tested Git blobs: jm_w2_identify23.c f2b9970639f88902e7501e6bff5a0e206c6a7b9c; w2_identify23_test.py ceb23e4d7d2bfb20fddd020fef9bd3ac76016d3a; w2_identify23.json 199bb52d06b9705887c32fcc7f4d5a56a42a5323. No new F ID, hardware/patch/merge/release.
