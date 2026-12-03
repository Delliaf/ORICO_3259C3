# Phase 23J.3n — final capacity and context publication

W01 #1 / PR14; tested dependency 371c0b3bb8409f4c6c8b8fc2e4d0f349c933f4ab, J3m. Same reviewed dependencies and original SHA256 pins as REPORT_23J3M.md, plus DIAG051f5c2 inline W2 ABI. Local GCC14.2.0/Python3.13.5.

## Reconstructed contracts
- 4C42 reads3450 into IRAM44 and copies3510..12 to4A..4C. Calls7868, AF77, then666A for each index<3450 with repeated bound reads. Sets IRAM34=3, clears bit17, schedules D883. No downstream D883 executed here.
- 7868 mode0E iterates indices, reads4C13+i. Nonzero and i<2 selects98B4; else copy six bytes from3E08+low8(6*i) to4CFE+120*i and byte3F10+i to4C9A+120*i. Other mode reads4C13, nonzero calls98B4(0), zero copies3F98 to4CFE and uses preexisting IRAM35 for geometry destination. In full4C42 this index is3 before7868. Preserve original arithmetic, not speculative normalization.
- 98B4 writes3520=i, copies six bytes from4CFE+120*i to70B0 and source3E08+low8(6*read3520) (mode0E) or3F98 to70B8. Writes70B6=2, reads70C0; only value1 copies70B8..BD back to context capacity slot using reread3520. Readback synthetic; no hardware computation claim. Emulator contexts handoff previously establishes config loading into4C13/14 under explicit fresh events, not physical port mapping.
- AF77 mirrors the two six-byte capacities and geometry bytes to4C5F..6C then4C79..86. 666A accepts indices0..2 only, copies corresponding capacity to7A00+8*i, updates high three bits of7A07+8*i from low three bits of geometry byte, and copies capacity/geometry to4C79+7*i. Indices3..255 return unchanged. Both views match.
- No XDATA4C00..03 accesses in tested publication/engine paths. This narrows RPM search, but does not exclude other paths or dynamic input cases.

## Validation
3552 host C comparisons:960 full4C42,2048 all selector values666A,192 refresh7868,336 engine98B4,16 mirrorAF77. Both banks/all four PSW register-bank selections; selected counts0..4, flags4C13/14, status70C0=0/1/2, synthetic patterned memory. Exact ordered reads/writes, final XDATA, context fields, continuation, SP and IE. 89912 reads,77896 writes,900992 generated reference steps. Two identical runs with matching Flash copies, SHA256 692247d4c07e346668326c7266a173644d4ae50de0f8c3fe008d1113422e48a9. Widened source6*i mutation rejected at98B4 index43 (exit1). Exact blobs cd7d8c89c058d45290e9c7a9df620de00165d6f3, a5c808264a996c96c34b52d7e65ad814eb88776e, fa56d91eca08f517ba94387d7276af8bc4e229b4.
Reproduce: python3 research/boot/phase22/w2_context_publish23_test.py /owner-local/phase16 /owner-local/verified_flash.bin
No ATL/manual CI/new workflow/private export. SDCC/link/native/Ghidra/hardware not run. Logical host reconstruction only; unknown engine semantics, DPS/IRQ timing and whole scheduler remain open. Next composed response chain and integration of original initialization through D883, RPM writer and all-stream target ABI. No hardware/patch/merge/release.
