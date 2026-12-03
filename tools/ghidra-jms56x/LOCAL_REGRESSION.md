# W07 pinned local regression entrypoint — 2026-12-03

Parent 386c1ebc7931f03f57cb6079311ac4e6b4218192, PR21 / #20. Main af824d57fcc004bfb7fdcfd5e55e2f842b1e840e and live dependency heads unchanged since immediately preceding checkpoint (W01/DIAG a04f20e2771801d125dac7d04258f8f32ee13d29, W05 a1f210c429a2e0e5293a9a357fea3be1a623874f, W08 f62edd880cbc55e852e3224b82326a917271af55, emulator 991ea2f0a464f8ee50b95cd734def4ec8795521e). No new dependency behavior consumed. Actual Ghidra still absent locally, Java21 available. Assigned ATL not used or restarted; no workflow changes or new private upload.

New qualify_local.py registers the 16 recent W1/W2 private local regression series and their exact Git blob identities, plus four annotation-related files (36 total). Compared local files against live pinned Git tree. Default is identity check only; no private access and no heavy test. Explicit synthetic mode runs three existing source-only groups; explicit --case selects exactly one of the registered original-dependent series; --annotations selects the existing anchor verifier. Original modes require both exact owner-local ZIP SHA256s and are refused when GITHUB_ACTIONS=true. Verified bytes, rather than re-opening the original caller paths, are passed through a temporary private snapshot; only pinned sources/reports copied to that snapshot. Child exit0 and exact stdout with empty stderr required; failures are not labeled completed. Child logs suppressed to avoid paths/diagnostics in summary. Timeout per child (not a general process-tree or resource sandbox). Environment/toolchain not fully pinned by this runner; exact report mismatch must be investigated, not silently normalized. No network, firmware, hardware or release operations.

Reproduce from tools/ghidra-jms56x (Python3, GCC for compiled original cases, JDK21+ for Java test double). Use exact checkout bytes (no CRLF conversion).

    python3 -B qualify_local.py
    python3 -B qualify_local.py --synthetic
    python3 -B test_qualify_local.py -v

Explicit owner-local only:

    python3 -B qualify_local.py --case w1_nested_frames --archive PRIVATE_PHASE16.zip --backup PRIVATE_BACKUP.zip
    python3 -B qualify_local.py --case w2_irq_frames --archive PRIVATE_PHASE16.zip --backup PRIVATE_BACKUP.zip
    python3 -B qualify_local.py --annotations --archive PRIVATE_PHASE16.zip --backup PRIVATE_BACKUP.zip

Actual local checks: 36/36 identities matched; all three synthetic groups PASS (11+9+19 checks); two chosen private original cases exactly reproduce committed aggregate reports; all23 annotation anchors and four negative controls PASS. New runner unit tests 7/7 twice, including changed source/report, missing file, wrong private input identity, private mode denied before path access on GitHub Actions, default no replay, unexpected child exit/output/stderr and timeout. The remaining14 registered original matrices were identity-checked, NOT rerun in this checkpoint. No Ghidra/native cross-engine or physical validation. Do not count prior historical runs as newly executed. Local source SHA256 624df45a5efd86c8ac8dcf8b947acbb487c48752d659d94588cff83bfb93df3a, test SHA256 5760a0a804b40a7d6dceb32e54e3f88f394537d8a1856e535d1ed3b9d6323a32. Existing CI scope unchanged; ask INFRA to consider source-only checks, do not automatically run private cases. No original archives or derived images committed.

Next actual Ghidra annotation/API and independent native validation, retain explicit unknown hardware/event ownership. Re-pin registry only after validating intentionally changed source and aggregate. This is a reproducibility convenience for current evidence, not a complete W07 qualifier or release gate.
