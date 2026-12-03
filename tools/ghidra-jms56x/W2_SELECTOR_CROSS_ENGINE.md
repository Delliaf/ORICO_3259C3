# W2 selector native and Ghidra cross-engine checkpoint (2026-12-03)

## Native local replay

Parent 4dd9342b01b90df5a4b357ac7afd77bae39beb7f, W07 #20 / PR21. Main af824d57fcc004bfb7fdcfd5e55e2f842b1e840e unchanged, eight governance/architecture files rechecked. Coordinator #17 comment7363106175 / PR34 commit4dc5e66: existing ATL orico-infra-lab Running, W07 assigned worktree clean at parent. No lifecycle action; restored private original ZIP from exact authorized retained resource pin 02e86fadfa8a4565642de6768beb4f3325f31f56 only, verified ZIP SHA256 81c287b77dfb050ee8c3ea184bc5c863466ef1245a30c0f3fc4c08531e87c311, two raw reads/header/raw SHA256 6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f, both W2 views identical SHA256 2efc016a0ee58c921b0f68f3a957df6b2e45bc2607f24a479aac29b30b6b7e54. Scratch w07-local-private is untracked; never stage. Restored ALU profiles using existing installer in assigned W07 Ghidra toolchain; no global installation.

Current W01/DIAG 41016b4018325e13b1a5c738c045b17c0f5c918c Phase23I capacity and selected RAM captures; capture not atomic or producer proof, installed image not confirmed. W05 080d8eae2627e331095773191e85fa384264735b recovery scope reference, no new edits. W08 f86adf21e06a362af97444f90a08f5cf777fd8b3 W08.19/20 recovered gates and independent W1 write-boundary, no new joint spans. Emulator 9610ebef7b4410d986a5e942f87f10ea8f09e67f AB39 reference including alternate 7F/9D/C2 cases; native post-UART continuation not qualified in that handoff.

Pinned native ABI15 source blobs cpu.c 2e889be8ac81c5e39ccd64c0419969c8df880c6d, cpu.h 4bd4e7bcd6e033c8ea8e174bd6c8dc0fc1cea169, w1_cpu.h 6531553378c6b952ba20e4a86b016140fcd49eb8 restored in own scratch. GCC15.2.0 -std=c11 -O2 -Wall -Wextra -Werror -pedantic. New native_w2_selector_replay.c: actual 246A and 48EA (includes MOVX35DF, not only synthetic ACC at48EE), all 256 keys each; four PSW banks, two SP, two IE distributed over key values, not full Cartesian. 32 actual post-PIO local starts2439 covering all13 named startup keys plus three defaults and two SP/IE choices. Synthetic XDATA347A..D and explicit TI readiness delay key%3, no XDATA writes allowed. Stop immediately after 5AAD computed JMP. Independent table oracle, check target, SP, ACC, DPTR, IE and observed counts. Output records all256 IRAM, modeled register/IE/SCON/SBUF state, ordered CODE/MOVX/UART events. No generated trace in Git.

Initial native attempt with experimental dual-DPTR profile trapped at DCD9/SFR98 (profile explicitly disables startup_latches unless EMU_FLAT); corrected harness to EMU_FLAT for known DPS0, no native core change or relaxed permission. UART fixture mode4, no automatic readiness, no actual IRQ or physical semantics. This is a local DPS0 contract only, not a proof of DPS1/2 or reset reachability.

Two exact successful native runs: W2_SELECTOR_NATIVE_PASS cases=544 steps=136072 code=23250 xdata=416 uart=832. Trace TSV SHA256 0465fd7a22dce1db1dae8d690b5b90eabcec0babe0c94a9902ca4faea4fa722f; cmp exit0. Tested source SHA256 6a1bb4356daaf492f834a9142d7673a763f1decb58fe293d61f8396d2807dbcf. Ghidra replay in progress at checkpoint; NOT yet compared. No global CODE safety, no firmware, hardware, sibling branch, CI, merge or release changes.

    gcc -std=c11 -O2 -Wall -Wextra -Werror -pedantic -I PRIVATE_NATIVE PRIVATE_NATIVE/cpu.c native_w2_selector_replay.c -o PRIVATE_NATIVE_RUN
    PRIVATE_NATIVE_RUN PRIVATE_W2.bin PRIVATE_TRACE.tsv

Next qualify exact same cases in Ghidra and compare complete emitted state/ordered traces, then assess further selector/ABI provenance.

## Independent Ghidra result

Ghidra 12.2 / JDK25.0.5.1 restored ALU profile, actual original W2 P-code. Same 544 local caller cases as pinned native checkpoint: W2_SELECTOR_GHIDRA_PASS cases=544 steps=136072 code=23250 xdata=416 uart=832 checks=184496. Headless exit0, import succeeded, independent cmp exit0. All emitted rows byte-identical across engines (including 139264 compared IRAM bytes, ACC/B/PSW/SP/DPTR0/DPTR1/DPS/IE/SCON/SBUF, branch target, step count, ordered observed CODE/MOVX/UART events). SHA256 0465fd7a22dce1db1dae8d690b5b90eabcec0babe0c94a9902ca4faea4fa722f. Both engines match their table oracle. One actual Ghidra run, two native runs. This compares only captured relevant state; no full SFR/XRAM dump, IRQ, bus timing, physical UART or reset proof. 512 direct cases vary bank/SP/IE over keys, not Cartesian. 32 post-PIO starts use all13 named keys plus three defaults and two SP/IE choices. No assertion about actual target branch effects after computed jump. Native flat mode4 DPS0, Ghidra dynamic ALU DPS0, no claim of dual-DPTR UART equivalence outside DPS0.

Tested Java SHA256 6735bc310ba12aaa20fb14ff974b0296958f472e7e1949240f4e1a4f749b23ec. Reproduction wrapper test_w2_selector_cross_engine.sh SHA256 4518f3d4b5fda953a54ad9fa5ace5d0949c7051897bd2afac88bffb612cd983c; shell syntax checked, equivalent component commands and final cmp actually executed; unified wrapper not separately rerun. Set JAVA_HOME to assigned JDK and install ALU profiles in own toolchain before invocation.

    sh test_w2_selector_cross_engine.sh GHIDRA PRIVATE_W2.bin PINNED_NATIVE_CORE NEW_PRIVATE_OUT

Next independent pointer producer/consumer prefix tests and W1 shared tails; all-path CODE-as-data domains remain TOP. No firmware, hardware, lifecycle, sibling, merge or release operations.
