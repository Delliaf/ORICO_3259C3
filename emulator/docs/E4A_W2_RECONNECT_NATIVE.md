# EMU E4A — new W2 reconnect, reset-tail and timer-prefix native regions

2026-12-04 local; PR16 / issue15. Owner asked expansion of new original firmware areas rather than repetition of power-model matrices. Parent 32d3483d59658f67408b1e9a729ee06882918d6b. Technical commit [3609948](https://github.com/Delliaf/ORICO_3259C3/commit/3609948515ba53cd14686a90462f07782a5ed96d) adds CPU SFR opt-in, native fixture and negative tests. No modified firmware, physical operations, raw original binary publication, device setup or release.

## New evidence and scope

DIAG8o existing original native boundary: [REPORT_DIAG8O.md](https://github.com/Delliaf/ORICO_3259C3/blob/40270c8b00ca8a4c508f120d5a2b884033460e27/research/boot/diag/REPORT_DIAG8O.md) blob9d519e123de95af58b2910247ae32afa30e3a493; fixture `research/boot/diag/native_reconnect.py` blob a3c31ceb2092ca86e20022fbac6cdda1a9b7bd5e. The 1024-case DIAG report had1024 first continuation returns,512 alternate routes, and512 reconnect strict refusals at DD2C or DDCB (SFR 0x8D), with18048 retired instructions and zero completed reconnect. This work reuses its **same synthetic observations and entry/state conditions**; common test oracle, not independent silicon or independent fixture proof.

Native source: `emulator/core/cpu.c` blob8bd89b80d7070b0d1ba7bcf152de7ce7e80ff596, `emulator/core/session.c` blob4be9c7b73cea224716c2e39fcc8bd32361457948, `emulator/runner.py` blob4a8f2666ea3fe2ae0ceab286883eccb4d9344171. New explicitly opted `startup_latches='w2-reconnect'` mode7 inherits prior W2 return/copy/UART site permissions but **only additionally** admits exact original immediate writes:
* DD2C `75 8D F9` (write SFR8D=F9)
* DDCB `75 8D F2` (write SFR8D=F2)
* 0031 `75 E8 03` (write SFR E8=03)

The third site was discovered by actually resuming native execution after the first two sites: BB52 `02 00 2E` jumps to 002E. At 002E `30 00 05` selects 0031 versus0036; 0036 `D2 A8` and 0038 `D2 AF` set architectural IE bits. At 0031 the original immediate vendor SFR E8=03 is retained but its hardware meaning is **not modeled**. Both routes return through the original 8051 RET to the explicit FFFF sentinel. Mode7 introduces no generic SFR8D/E8 reads, background clock, automatic IRQ/ready/event, UART or USB/SATA/power behavior. Earlier profiles retain exact trap behavior, and snapshots are profile-bound. Register identity TH1 or vendor SFR assignment is not a hardware timing or reset assertion.

Source `emulator/tools/w2_reconnect_native.py` blob7a6336d44b5a77b36f58b592da9163e314f26fea (SHA256 69f77ae1b8f9fabbeed88c71396eb3e7c6dabc2a4650e56852c648233dd37840), exact original owner archive SHA256 81c287b77dfb050ee8c3ea184bc5c863466ef1245a30c0f3fc4c08531e87c311, two equal CRC verified originals, raw baseline6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f. Both logical W2 CODE views (bank0/1) match. 4 register banks and binary observed reported/runtime/armed/held/alternate/mode/signal yield1024 cases. First D2DB selection, BB21 reconnect if selected, original 002E/0031/0036/0038 tail, separate reviewed 6A99 timer prefix in retained context. Recorded counts **per complete run**: 1024 cases,512 reconnect,512 alternate,512 timer checks,35456 retired instructions,1536 explicit synthetic UART completion observations; DD2C/DDCB each256; 002E512,0031256,0036256,0038512. 256 runtime-rearmed,256 runtime-disabled;128 cases model reported-disabled yet runtime-enabled. These are fixture state distinctions, not stock power-policy proof or autonomous timer behavior. Previously refused SFR accesses at new sites now covered without further unknown SFR refusal in the tested matrix; beyond that finite path remains unqualified.

Two separately launched full matrices exit0 and byte-identical. Private reports `reconnect-region-2/3.json` in isolated EMU scratch SHA256 938d3d2c66ab8a2a3e8063eecc7f72d2f9a6d3e52fb4351b85a4c61446935f23, matrix 913a7cc5d0478b679112c28dafc75eacd382bf1fae6f2dbd8cd7a3ea47a00966. ABI15 host binary SHA256 62635233a9e9c399aab6aef070616a570168d3a9e5dd9db70136cd909c633f13 after rebuild (not an original firmware image). Source-only new `emulator/tests/test_w2_reconnect_native.py` blob8596c2d3b00e80737258e9e23dfa046ff0a6e9f6; four negative/control groups: old profiles refuse, wrong PC/value/opcode/refused read atomic, cross-profile snapshot mismatch and original 002E bit-branch proof. Whole Python suite216 groups PASS31.736s; native CPU C18 groups/598884 step/trap checks PASS with 256 opcode classifications. No repeated unchanged long original matrices.

## Reproduction

`orico-run --light emulator python3 -B -m emulator.tools.build`

`orico-run --heavy emulator python3 -B -m emulator.tools.w2_reconnect_native <verified-private-original-zip> --out <new-private-report>` twice, compare exact files.

`orico-run --heavy emulator python3 -B -m unittest discover -s emulator/tests -q`; host C CPU regression via `cc -std=c11 -O2 -Wall -Wextra -Werror -pedantic emulator/core/cpu.c emulator/tests/test_cpu.c -o emulator/build/test_cpu && emulator/build/test_cpu`.

See sanitized aggregate `docs/results/E4A_W2_RECONNECT_NATIVE.json`. Exact source and all findings are in existing EMU branch PR16. No original reset-to-reconnect chain, actual interwindow handover, hardware IRQ/timer, physical reconnect/power or G0–G6/EQ admission claims. Four F03/F05 formal blockers unchanged. GHIDRA/DIAG may correlate actual original 002E/0031 site evidence; no artificial alternate route or unknown peripheral defaults.
