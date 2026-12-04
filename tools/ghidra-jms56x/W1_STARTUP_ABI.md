# W07 W1b0 startup-call and root dispatcher contracts — 2026-12-03

PR #21 / Issue #20; parent f13113e9ca74f12d13241d08e303411b3825095b. Read main AGENTS 8bf6af52db5fbd6db86fe2fd512f356d37aad1de, ARTIFACTS fd50dd7b591af24c2d36035196b1064f5dc05f66, WORKSTREAMS ab2e756ad8f23440892f12a266def687b9cb636e, README/STATUS/ROADMAP/findings/architecture/workflow. Live W01 A6n/23A + DIAG2g/7b 76e33807683de8219a457360f03911e0db0188dc, handoff blobs c4312008d3c8f5a808f734d86b8a43150a507c0a and 3d4a2fa180f469214a5fa212da6874ecf484a9b9; emulator E4A STARTUP 9a2e11989e153f89d28786cb4c50614d361ae97a, report blob d6c0f180c76493f6e56e07691dd5341d3f1b58a0; W08.13 e735fda3c852d148d35bf0e31c448bc1adb5b891. Prior practical ABI full wrapper recovered final PRACTICAL_ABI_FULL_PASS with negative-control rejection. Scope only tools/ghidra-jms56x.

## Inputs and method

Existing own isolated /workspace/w07-practical-86e50be in running orico-w01-phase21 ATL. No restart, package install or sibling path changes. Reused previously verified owner-local archive and pinned E0 parser; extracted W1b0 using code_context.py, context manifest SHA256 02d8cc88cb29eb0755025b4e3719534a000bb7448025a6c4f9434de7be93c19a. Original logical CODE 44540 bytes, SHA256 1e29ef5e40ed9fb3a5573454978fed3a0f27862c315c8320b6b75d8a765f1dac. No physical mapping assumed. Ghidra12.2, Temurin25.0.5.1+2, Python3.13.5, GCC15.2.0. Native core pinned to E4A STARTUP above, exact cpu.c 869e3277aa83a5784eafd71ac6482cec049865c9, cpu.h 7b5c698ab8d9ae2db1d7fd9789f89308b749de8a, w1_cpu.h 6531553378c6b952ba20e4a86b016140fcd49eb8. Strict flat DPTR with explicit IE latch (emu_step_mapped_ie), no other SFR permission or startup latches required for these fragments. Ghidra W1 ALU profile used dynamically, no fixed register bank.

Five actual startup LCALL sites executed independently with synthetic initial states, stopping at exact original continuation. No intervening other startup functions executed. Sixth mode executes actual A5D4 call, then explicitly enters CPU93C3 with that root-only ring and allows original dispatcher to push its own return frame, load predecessor/callback, jump through DPTR to original ADA0 RET and return to 93C3. This is deliberately not continuous reset/startup or actual EC1A/AD44 two-node startup state. IRQ delivery disabled; explicit modeled IE only. No timing, physical I/O or injected callback return.

## A — exact bounded effects

Each mode 128 scenarios = all four PSW register banks x four nonoverlapping initial SP values 3F/5F/7F/EF x eight seed bytes. Entire IRAM seeded; fourteen logical XDATA cells seeded. Initial IE05/85, ACC/B/PSW and DPTR initialized explicitly. All initializers preserve B, PSW except ordinary parity, IE, and SP after original RET. Only two bytes of stack consumed at peak (actual LCALL frame), popped bytes retained. No explicit semantic return established; known exit ACC/DPTR are architectural effects, not automatically return parameters.

| Original caller / target | Steps including CALL | Exit ACC / DPTR | Ordered logical XDATA effects |
|---|---:|---|---|
| 93A5 / A5D4 |24| A0 / E7DA | E7DD:E7, E7DE:D9, E7DB:E7, E7DC:D9, E7D9:AD, E7DA:A0 |
| 93AB / ACD0 |8| F1 / E793 | E792:AB, E793:F1 |
| 93AE / A999 |14| 8D / E7C3 | F69D:32, F69F:FA, E7C2:AA, E7C3:8D |
| 93B1 / AD85 |5| 0F / F800 | F800:0F |
| 93B4 / AD8C |5| 07 / F900 | F900:07 |

A5D4 also sets entry-bank R6:R7=E7:D9 and IRAM2C:2D=E7:D9. Other four initializers change no IRAM beyond popped frame. Root-only mode 50 steps total (24 init incl CALL +26 actual dispatcher/RET); four ordered reads E7DB/E7DC/E7D9/E7DA, no additional XDATA write, PC93C3, ACC00, DPTR ADA0, IE85, entry-bank R6:R7=AD:D9, cursor E7D9, final SP unchanged, self-pushed frame contains C3:93. B and PSW except parity preserved. IE bit7 ends set, not necessarily equal to entry. Actual callback return via synthetic root state only; no universal stack/IRQ budget and no physical interrupt mapping.

## Validation

Native replay checks actual ordered XDATA reads/writes against independent expected strings and disallows all other XDATA addresses; Ghidra logs executed MOVX DPTR read/write events, checks fixture addresses and original opcode, rejects paged MOVX. Both compare exact TSV including PC, retired steps, ACC/B/PSW/SP, DPTR, IE, peak SP, all 256 IRAM bytes, all 14 fixture XDATA cells and ordered bus events. Not a complete 64KiB XDATA or all SFR/IRQ/physical-state equivalence proof.

- Actual native 768 cases, 13568 steps, exit0.
- Ghidra W1_STARTUP_GHIDRA_PASS cases=768 steps=13568 checks=32644, import success.
- Full output comparison byte-identical SHA256 b9061de2b9ac88163169ca2e348ff85cd8ec4657b6e22cc416801dc5ee9ae234.
- verify_w1_startup.py independently checks every field, full IRAM expected state, final fixture XDATA, exact ordered events, original call/JMP/RET bytes and complete scenario inventory. Emits private machine-readable contracts.json. W1_STARTUP_CONTRACT_PASS cases=768 initializers=5 root_turns=128 full_iram=true ordered_bus=true.
- Unified wrapper executed exit0 W1_STARTUP_FULL_PASS; native repeated exactly, Ghidra and independent oracle repeated, original CODE hash and source pins checked.

With exact original W1b0 logical CODE, native core and isolated JAVA_HOME/PATH/JAVA_TOOL_OPTIONS:
    sh test_w1_startup.sh "$G" "$W1B0_CODE" "$PINNED_NATIVE_CORE" "$NEW_PRIVATE_OUT"

Source blobs checked against local ATL:
- native_w1_startup_replay.c 0349c77e9c8155076bd06648f3ed0b8ad38c08da
- W1StartupReplay.java 566d155fbf64621c797f52ed0e9da2f59b3ae65b
- verify_w1_startup.py 1ba0367d0e2f9b036d413e3438cb2f6f70de0a3d
- test_w1_startup.sh fd5b3b0ee89bc585b51f099fb133e0faceb2d5e5

## Limits and next step

No W1 universal ABI/cspec change, no additional parameter or semantic return declarations. No continuous W1 reset replay, EC1A/AD44 callback chain, 7857/72C6 contract or broader W1 graph/54,544 instruction reconciliation performed here. W01 already reports continuous startup and target-oriented C modules; E4A independently reports booted service, but current W07 tests use only the described original isolated fragments. No uCsim/SDCC/W01 C equivalence rerun, no physical peripheral meanings, firmware image change, hardware, CI, resource branch, shared registry, merge or release. Next extend to actual 7857/72C6 caller context and EC1A callback with explicit register/stack and bus boundaries; then apply individually verified ABI to W1 pseudocode, not arbitrary fragments. Preserve private generated outputs outside Git.
