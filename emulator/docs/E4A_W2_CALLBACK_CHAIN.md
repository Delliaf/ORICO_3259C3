# E4A — original W2 callback producer → computed dispatcher → reconnect → nested return

2026-12-04; existing EMU PR16, issue15 and coordination issue17. Parent b85765526927ecde7bf4698ca8e705e8b1601b34; owner input private and read-only. This is a new bounded machine-code execution area, not another storage-model matrix. No binary patching, firmware output, device commands, CI input upload or physical bench admission.

## Exact provenance and CPU scope

The original baseline is SHA256 6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f, owner archive SHA256 81c287b77dfb050ee8c3ea184bc5c863466ef1245a30c0f3fc4c08531e87c311, private unchanged copies. Both logical W2 CODE views are tested. Native ABI15 engine SHA256 62635233a9e9c399aab6aef070616a570168d3a9e5dd9db70136cd909c633f13 (prior scoped reconnect profile). Source `emulator/tools/w2_callback_chain.py` blob85c3fb5d1a1e273b741cfcfcf39ecc92033ccfe9 SHA256 2776ecdceb50022754caf55b0d62b60e4a86603abb3b87241a80e62399458c26. Negative-control tests `emulator/tests/test_w2_callback_chain.py` blob9e9eb02a08471f1b5b5448a6825a2d404f4868ad SHA256 ce137c1e2a46693809d8c59e90a62588011cd005f3468a6da84556223f20182c.

Six independently checked original source suffix sites write the same IRAM callback pair 68/69 with high D2/low DB: 4A48, B8C9, C75D, C787, CE04, DD89. Five suffixes end with original RET; C75D uses original R7=6C and tail LJMP DCD9 UART helper. No claim is made that any suffix is reachable under normal event admission merely because original bytes are classified or runnable.

From the same saved native CPU context the selected original 7CCF scheduler suffix copies 68/69 into 66/67, selects R2:R1, LCALLs 5AE6; at 5AEB original JMP @A+DPTR enters D2DB. Original D2DB software-bit15-clear branch writes 68/69=BB21 and returns; **a second separately selected 7CCF scheduler slice** calls BB21 from the same retained CPU/IRAM/SFR/XDATA state. BB21 sets 68/69=6A76 and returns through original code including DD2C or DDCB and low 002E/0031/0036/0038 paths from the previous v7 checkpoint. A third scheduler entry reaches original 6A76, but the unseeded test stops there. The scheduler slices are manually selected at PC7CCF; there is no invented automatic IRQ/host event.

In the additional nested matrix, explicitly invoke the exact **original** DE40 setter first in the same CPU session: clear software bit0C; write IRAM58/59=DF58; return to synthetic FFFF caller. Seed a new explicit original producer call frame and proceed as above. At 6A76 the native original code copies 58/59 to 56/57 and enters nested 5AE6; computed jump reaches original DF58 byte22 RET and returns to 6A83 with stack/IRAM intact. This is the newly connected nested callback. No new hardware bus values or CPU opcode permissions were introduced.

### Strict XDATA and inputs

Only exact original accesses are permitted: read XDATA0000 at BB2E with explicitly selected byte0 or2; write 7203=80 at BB37 only for the corresponding bit0-clear/signal0 path; write 7071=02 at DD34 or 7071=00 at DDD2. No generic XDATA read/write, unsolicited event, implicit DMA or physical reset. The original DCD9 UART path uses a separately noted synthetic TI bit completion (the existing DIAG8o-style observation, not a hardware baud rate). Four register banks, two bit modes, two signal bytes, two preexisting pair states, two W2 views, six original pointer producers, and nested/no-nested alternatives are independently varied. Each case restores a trusted pre-dispatch CPU+bus snapshot and **replays the entire bounded chain exactly**; no physical inter-window route or asynchronous input is claimed.

Two full fresh native processes: 768/768 original scenario cases **per run**, 768 in-process replays, 1,536 completed D2DB/BB21 bodies,384 completed nested DF58 RETs; third computed destination 6A76 observed 768 times. Two complete reports byte-identical SHA256 acb26d75dc3fda147c22ec458e229cd36b1a3ba32ee912118a7e44721520be0c; matrix SHA256 3f826fd71ebbc8ad6a8320a50ffa12c5577bed4aa5e75041688f3953ed64427a. Private raw result files `w2-chain-nested-2/3.json` remain in isolated EMU scratch.

### Normal reset cross-check (separate observation)

To test against false claims of autonomous operation, used unchanged original W2 reset + existing bounded startup observations, not the synthetic producer fixture. Both W2 code views, configs (0,0,0) and (1,3,16), 64 complete foreground turns each: **four** cases,256 total turns. The six target producer PCs and D2DB/BB21/6A76 execute zero times in these **selected** windows. Each view/config still dispatches C6AC64,8618 once and 7F5D63 times (128 computed transitions). Boot/loop counts 47251 or45549 retired instructions per context. Two views byte-agree; cross-case hash 2de65fa530b2f600c46a2fc7ff9cf901baabb12bec8f7f69fdc712cbdc1b3479. This is finite absence-of-observation, not proof that a physical event can never reach reconnect.

### Tests and limits

Seven new source-level groups cover strict site/value/profile rejection, 5+ XDATA contract, mismatched snapshots and exact replay; a source-only nested original opcode dispatcher check verifies DE40→DF58 and rejects a missing source pointer instead of silently constructing a target. All223 Python unittest groups PASS (37.947s); native host CPU18 groups/598884 step/trap checks PASS (256 opcode classifications). No new CPU instruction implementation in this stage. No stock timer encoding, physical power/parking, hardware IRQ or natural W1/W2 handover validated. Follow GHIDRA original callback inventory and DIAG.8p reconnect proof; continue natural producer admission with W01/DIAG/GHIDRA before any device scenario. EQ0 planning and G0–G6/EQ gates, all F03/F05 formal blockers and export holds remain.

### Reproduce

`orico-run --heavy emulator python3 -B -m emulator.tools.w2_callback_chain <verified-private-original-zip> --out <new-private-file>` twice and compare exact results.

`orico-run --heavy emulator python3 -B -m unittest discover -s emulator/tests -q`; host C CPU regression `cc -std=c11 -O2 -Wall -Wextra -Werror -pedantic emulator/core/cpu.c emulator/tests/test_cpu.c -o emulator/build/test_cpu && emulator/build/test_cpu`.

See sanitized aggregate `docs/results/E4A_W2_CALLBACK_CHAIN.json`.
