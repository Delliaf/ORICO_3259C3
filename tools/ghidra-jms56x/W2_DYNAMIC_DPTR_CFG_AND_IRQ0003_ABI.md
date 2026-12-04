# GHIDRA — original W2 CFG DPTR expansion, vector0003 status read, epilogue ABI

W07 / GHIDRA Issue #20 / PR #21. This checkpoint expands original machine-code provenance beyond fixed-literal XDATA000F writers to decoded CFG-aware DPTR sources and original vector 0003 / ISR 976A actual execution, then checks the original five-POP epilogue for a conditional dual-DPTR ABI hazard. All original W2 CODE, complete original Ghidra P-code and detailed traces remain only in role-private GHIDRA server scratch. No firmware edit, physical operation, or hardware IRQ claim.

Observed source heads: GHIDRA parent fd66b235a4cf38e2ad8e8c0402bb08410c77f6e4; W01/DIAG 5482b3596e422eb8a8d724661c5faacd80a18b64; EMU 6d72e43f32a6208863150f9d0f86091536621997. W01/DIAG/EMU had previously mapped original vector0003 and 976A prologue; GHIDRA independently reproduces previously omitted 977D/977E effective-DPTR read, original conditional writer 97AC in the same vector-selected native/Ghidra CPU state, and original 97CE restoration to the RETI frontier.

## Original immutable evidence and scope

Original W2 CPU logical CODE window: exactly **57,189 bytes** (0000..DF64), SHA256 2efc016a0ee58c921b0f68f3a957df6b2e45bc2607f24a479aac29b30b6b7e54; **29,363 classified instruction starts**, **343,054 original Ghidra P-code operations**, P-code TSV SHA256 26c6b679c8a9324b2a7d45d05354db1888867d5096b32e6ea7c5b57c5510d05b; full original Ghidra CFG 32,317 edges, SHA256 372f4f528955a3ae7cdea985d9bfdd18f0c04b91960293589680bef6765259b8. This fixed classified GHIDRA window is smaller than the separately reported EMU original archive logical view of **65,520 bytes**; no outside-window negative alias completeness is claimed.

## A. New original decoded CFG constant DPTR investigation

original_w2_cfg_dptr_expansion.py reads every original classified MOV DPTR,#imm (4,169), original 32,317 CFG edge types, and actual Ghidra P-code writes to both DPTR halves and DPS (6,249 distinct P-code instruction starts). The finite-state analysis walks possible branch/fall-through paths (both conditional edges) and conservatively stops before calls, return/computed transfers and non-literal DPTR/DPS writers. One logical selected DPTR constant is tracked across the original INC DPTR A3; max96 steps/max12 conditional forks per source. A CFG path is only a MAY-flow candidate, not an actual runtime/path-satisfiability proof.

**Expanded original source coverage**: 24,011 bounded per-root decoded CFG states, **5,710 root-site-target-operation records** across **974 distinct candidate XDATA target addresses**, reaching **5,560 unique original MOVX sites**. 3,012 original classified MOVX @DPTR,A write instruction starts still cannot all be excluded as dynamic aliases: the method covers selected immediate-constant flows, not unknown register/ROM/interrupt predecessor contexts. Original edge count/type and complete P-code hash pinned and reverified, private path mapping repeated byte-identical.

For XDATA000F, five *possible* write sites remain 714D, 916F, 97AC, CEA1, DB86. Original possible read sites expand from **11 direct-literal** sites to **12**, adding a previously missing effective indirect read at **CPU PC977E**, reached through original 9777 MOV DPTR,#000E → 977A MOVX read000E → 977D INC DPTR → 977E MOVX read000F. Complete private original code-path mappings have exact source pins. Two algorithmic negative controls are rejected: coherently remove 977D INC DPTR with matching abstract P-code register effect (977E is no longer an effective000F read); remove 97AC MOVX store (selected000F write disappears). Only in-memory test mutations, not firmware patch files.

**Limit**: this analysis does not prove that the physical device cannot write XDATA000F elsewhere. Any original CALL/ROM/computed control-flow, DPSEL handoff, direct SFR82/83 write or dynamic-DPTR origin remains outside the fixed-constant source guarantee.

## B. Original vector0003 → 976A → 977E/97AC native/Ghidra evidence

Actual original raw W2 0003: LJMP 976A. The test selects PC0003 and supplies a synthetic saved interrupted caller PC at IRAM A1:A2 with SP=A2; the actual CPU executes original 976A PUSH ACC, PUSH B, PUSH DPH, PUSH DPL, PUSH PSW, 9774 MOV PSW,#08 (bank1), 9777 MOV DPTR,#000E, original 977A read into IRAM32, original A3 INC DPTR, and original **977E read of XDATA000F into IRAM33**.

The original machine follows original synthetic status00/01/10/20/11/FF branches:

- status01 with original bit0 set, bit4/5 clear reaches actual original 97A7 MOV DPTR,#000F; 97AA MOV ACC,#01; **97AC MOVX write000F=01; 97AD CLR software bit72; 97AF MOV R7,#4C**. Stops at **97B1 BEFORE opaque DCE4**.
- status00 stops at **97B4 BEFORE unqualified 97B4 tail** (the separate epilogue fixture below qualifies one specifically chosen zero path).
- status10/11/FF stops at **978A BEFORE helper DE95**, and status20 at **9798 BEFORE helper CE9C**.
- All chosen source status and source XDATA000E bytes are synthetic. No actual original IRQ eligibility, external device status semantics or physical interrupt request shown.

Older original native CPU from EMU commit32d3483d59658f67408b1e9a729ee06882918d6b and latest EMU core CPU Git blob8bd89b80d7070b0d1ba7bcf152de7ce7e80ff596 both execute **192** synthetic cases across four input PSW banks, two DPS settings, six statuses, two backgrounds and two XDATA write hypotheses (RAM mirror and counterfactual W1C). **3,552 actual original machine instruction executions** per native engine; **192/192 actual original dynamic read977E**, **32 actual original 97AC writes** across both models. Independent actual original Ghidra12.2 P-code executes **96 RAM-mirror cases, 1,776 original steps, 96 dynamic reads and 16 original writes** with PC/ACC/B/PSW/SP/both DPTRs/DPS, all256 IRAM bytes and selected XDATA state byte-identical to native: trace SHA256 173c5195ea6b761e8c682caddadb2213b7763e38c941dedf989218cfb53a74bc. Both native versions and repeated old native byte-identical. Two hypothetical XDATA models differ in written XDATA for 16/96 pairs but bounded original CPU state is unchanged, as the external status is not reread after the write in tested suffix.

Two wrong-expected IRAM33 controls rejected by old native and actual Ghidra P-code. Together with two CFG mutants, four intentional failures detected. Actual Ghidra headless and original native tests executed and cross-checked from fresh role-private outputs with source/hash pins.

Reproduce privately:

    sh test_original_w2_cfg_irq0003.sh GHIDRA_ROOT ORIGINAL_PRIVATE_GHIDRA_SCRATCH PINNED_OLDER_EMU_CORE PINNED_CURRENT_EMU_CORE NEW_PRIVATE_OUTPUT

IMPORTANT: use heavy GHIDRA resource class. The light resource class has only 128 MiB memory and cannot run a 768 MiB Ghidra headless JVM. A stalled light-class invocation was stopped without affecting another role or the sandbox; the correctly provisioned heavy-class complete test passed.

## C. Original 97CE five-POP epilogue and dual-DPTR ABI hazard

Under a separately chosen original zero-status condition XDATA000E=00, XDATA000F=00, original W2 0003 → 976A executes actual register PUSH / DPTR000E, 977E read000F, status-zero branch at9781, 97B4, 97B6 bit7 clear, and original **97CE POP PSW; 97D0 POP DPL; 97D2 POP DPH; 97D4 POP B; 97D6 POP ACC**. Execution STOPS at CPU97D8, immediately BEFORE original RETI. A real IRQ controller active-state context has not been constructed, so standalone native CPU execution of RETI was deliberately not claimed. Both original five saved and five restored SFR bytes execute and are checked; original synthetic caller PC bytes remain on stack.

Four PSW banks × two DPS settings × two ACC backgrounds × four additional masks = **64/64 original native old/current and actual Ghidra12.2 P-code cases**, **1,408 original machine instructions per engine**, full PC/ACC/B/PSW/SP/all256 IRAM original push/pop frames byte-identical SHA256 4c4f101475fa7e0a07538c23d810fda6e141ecbaa0b8275ff289ffa1e59f0b30. Repeated old native exact; two intentionally wrong expected saved DPH0 byte controls rejected independently.

**Conditional original ABI observation:** with *synthetically chosen* initial DPS=0 (32 cases), original ISR uses/restores selected DPTR0 via original POP and leaves DPTR1=7654 untouched. With *synthetically chosen* initial DPS=1 (32 cases), 9777/977D operates on selected DPTR1, which remains **DPTR1=000F**, whereas original POP DPL/DPH restores only DPTR0=1234. Both engines independently show this result, including full bank/stack/PSW effects. This is a conditional original instruction path and ABI hazard candidate **if** DPS1 can occur at real ISR ingress; natural admission with DPS1 is not established, so it is NOT evidence that production firmware necessarily corrupts DPTR or storage.

Reproduce privately:

    sh test_original_w2_irq_return_frontier.sh GHIDRA_ROOT ORIGINAL_PRIVATE_GHIDRA_SCRATCH PINNED_OLDER_EMU_CORE PINNED_CURRENT_EMU_CORE NEW_PRIVATE_OUTPUT

## Conclusions, integration guidance and limitations

Across these **separate** original IRQ-entry fixture families: **256 original native cases / 4,960 original machine steps per engine**, plus **160 independent Ghidra P-code mirror/frontier cases / 3,184 original steps**. Not normal autonomous firmware boot or physical interrupt entry.

**For W08 and CLASSIC:** (1) the known original software XDATA000F read inventory was incomplete until register-value propagation through original 977D INC DPTR, (2) actual physical XDATA000F semantics (RAM mirror vs W1C or other MMIO) and natural IRQ producer remain unknown, and (3) the selected-DPTR1 behavior before RETI is a conditional ABI requirement that must be resolved from actual DPS/IE/ISR entry evidence before source-C target replacement. Do not equate any test-selected DPS1 state with a production bug. Previous original 7702/DADF ACC/DPTR/PSW generated-C omission remains.

No C source emitted/compiled to target, firmware build, flash/USB/SATA/disk/power operation, physical IRQ source, real XDATA status clock or safe release has been verified here. Ghidra structural classified instruction review remains **53,799 / 54,544 (98.63%)**, 745 remaining. Formal AUDIT F03/F05 and G0–G6/EQ blockers untouched. Independent test original raw byte images, full P-code and traces retained only in assigned GHIDRA scratch irq0003-cfg-proof.h82rwT/results and irq0003-reti-full.atjTwT/results.

Next: use W01/DIAG/EMU evidence on actual original IE/DPS state transitions and real original IRQ vector provenance to distinguish *possible DPS1* from normal ISR admission. Extend decoded CFG to pair original SFR82/83-derived and R1/R2-derived DPTR values across verified callers (currently stopped before opaque calls and computed JMP) without assuming unknown silicon status or falsely declaring complete 000F writer absence. No physical experiment authorized from this checkpoint.
