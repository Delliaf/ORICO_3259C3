# W2 IRQ event paths and nested frame contracts — 2026-12-03

W07 #20 / PR21, parent 58bb8f4f9eda75c717909ccb841d136ef57852ed. Current main af824d57fcc004bfb7fdcfd5e55e2f842b1e840e, AGENTS/WORKSTREAMS/ARTIFACTS/coordination reviewed. W01/DIAG 0bf80097ce2c960a08f6bcd83d7fa19fd4cba31a (J3p and W2 route handoff), W05 cb653ea59233c19a43e9bf1862c21ef8d4356573 (F05 IU staging), W08 9c9116aa13f74c4b4483803c871b9f80022e8edb (EXP05 coherence counterexamples), emulator fdc6f3a17d89188e4182a6d326deedaa5550dc11 (caller reference) reviewed. No assumption of physical event ownership or causal link to F05/EXP05. Original backups and archive verified; W2 views identical. Local Python/GCC only, no ATL, no private Actions upload, no new workflow.

Original-derived archived C lift, four substantive vector entries, 608 explicit status/gate fixtures x4 PSW banks x2 DPS x3 UART readiness conditions. SP6F/AF, IE0/85, seed values distributed across fixtures rather than full Cartesian. Synthetic interrupt frame; no actual interrupt delivery. Independent ordered event/state oracle, seven actual nested helper targets C98E/CE9C/D567/DCD9/DCE4/DE95/DEB4. Every active frame, LCALL and RET/RETI target and SP checked. UART TI supplied immediately or after two unsuccessful polls for each TX; permanent-withheld TI ends at eighth poll boundary with exact expected event prefix and no TX. Bus values are isolated XDATA fixtures, not W1C or hardware semantics. No unseeded reads accepted. Retired visits include final RETI model boundary. Full modeled SFR and nonstack IRAM checked for completed cases, no physical SFR/parity claim.

| vector | cases | completed RETI | TI wait stops | max added stack incl 2-byte injected frame |
|---|---:|---:|---:|---:|
|03|2304|2040|264|11|
|13|6144|6016|128|11|
|3B|3072|2128|944|9|
|43|3072|3072|0|6|

14592 cases,13256 expected RETI completions,1336 deliberately withheld TI wait stops (not completed passes),658224 instruction visits,59408 reads,44640 writes,3392 UART bytes,379 unique instruction sites,76 observed conditional edges. 6628 completed DPS1 cases leave selected DPTR1 changed, DPTR0 restored; 4016 completed cases alter physical modeled IRAM0E/0F (bank1 R6/R7), even when caller uses another register bank. Conditional caller-context clobber, not proven real IRQ delivery during active bank1 use. Nested peak11 is local maximum only; two extra software call frames beyond previous vector-only7. All waiting prefixes keep checked active frames, but can stall after some XDATA writes if TI never arrives in the model. No claim real UART fault, timer bound or hardware hang; actual TI producer/enable and priority remain unknown. Four stub IRQ paths previously qualified separately. No proof all paths/branches covered, all-path CODE or release approval.

Two exact successful local reports; Python syntax and strict host compilation passed. Source SHA256 ae80ef012524136e2c7e1e49c82db9aec950d55999fdfad939054b494de8adb9, result SHA256 c0d10ce041b3a1fcad652fc3c2ca7c6cc0dfadd24e8661bfaa0988ce6d3045c3, trace SHA256 352b888ad3adc096ef9868b8e3db65d1ecdd00b00080c57ae435eb5f0086f020. Only source and aggregate published, no proprietary binaries/listings/raw traces. Independent native/Ghidra replay not run. Next compute exact reachable local branch coverage and integrate fail-closed IRQ contracts; inspect actual guard/ownership and UART TI provenance, not speculative patches.

    python3 w2_irq_events.py PRIVATE_PHASE16.zip PRIVATE_BACKUP.zip
