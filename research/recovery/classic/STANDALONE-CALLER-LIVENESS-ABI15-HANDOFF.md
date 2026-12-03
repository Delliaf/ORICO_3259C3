# CLASSIC 020 — actual original 7CDD caller liveness after F07

2026-12-04. Existing CLASSIC #5 / PR11. **New bounded exact-original native-machine evidence**, extending RESULT-CLASSIC-LEGACY5-019 rather than rerunning or counting unchanged historical 015–019 matrices. This is a local response to 019's newly observed four-register disparity, not a declaration of full firmware preservation, hardware readiness, independent audit, or EQ admission.

## Exact images / execution model

Original SPI baseline SHA256 `6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f`. Historical unchanged standalone No Auto Standby candidate SHA256 `03dc56137b38034441e782400dd397e8341d7fa7f3ac0fe050fec2119c717d39`. The latter changes F07 in both W2 logical banks: original 0x6A99 `20 1A 03` -> candidate `02 6B 37`. Original owner SPI readback ZIP verified with two identical images and CRC inside private CLASSIC scratch; only in-memory candidate reconstructed, never exported. The builder confirms 38 changed bytes, preserved configuration and allowed ranges.

Native EMU ABI15 on pinned EMU source ref `ef74883c9febd9d6a8fac320f840cd75593b11ab`; original source bytes are checked for the exact entry/continuations. CLASSIC's test continues the *same native W2 CPU state* from manually selected PC7702 through source-produced DADF 7E20/C746, original status000F=1 branch and 714E bit72 clearing, manually selected 7CCF callback turns D2DB/BB21/6A76 with DE40/DF58 nesting, original F07 site, 6B43 and return PC7CDD. No fake injection of the C746 pointer or forced patch-site PC. After return, both **actual original 7CDD branch paths** are executed natively under explicitly varied software bit address0x10 (IRAM0x22 bit0).

## Resolved narrow register-liveness question

Prior CLASSIC 019 established 32 of 64 runtime-enabled cases with **different** DPL (82), DPH (83), ACC (E0), PSW parity (D0 bit0) at **PC7CDD**, alongside matching IRAM, modeled XDATA and UART. That disparity was real and remains documented.

The new qualifier executes further original instructions in both images, including the actual first post-return control transfer:

| Original path | Source code | Bounded equality frontier |
|---|---|---|
| bit0x10 clear — branch from 7CDD to helper 5901 | `30 10 0D` JNB, `5901: 90 34 00` MOV DPTR,#3400, `5904: E0` MOVX A,@DPTR | PC5905 before original `JNZ`; full IRAM/SFR and modeled XDATA state equal after first helper read. 5905 JNZ executed: input `3400=00` => next 5907; `3400=01` => next 5946, identical in both images |
| bit0x10 set — continue 7CE0 through computed dispatch | `85 6C 6A;85 6D 6B;AA 6A;A9 6B;12 5A E6` then `5AE6: 8A 83;89 82;E4` | PC5AEB (original `JMP @A+DPTR`), full IRAM/SFR and modeled XDATA state equal; actual computed JMP executed and next-PC equality asserted |

The original JNB tests an IRAM software bit, not the differing PSW parity bit. For the bit-clear helper, original `MOV DPTR` replaces DPL/DPH; `MOVX A` replaces ACC and its parity using the same explicitly supplied byte. For the bit-set computed dispatcher, original R2/R1/direct data establish DPH/DPL and `CLR A` replaces ACC/parity before the jump. This explanation is backed by source-byte fingerprints, actual CPU steps and full state comparisons; it is **only a bounded local conclusion**. Real interrupt entry/return, alternate caller entry, unknown ROM callers and hardware registers are not modeled.

## Reproducible new results

New **128 exact original/candidate pairs per matrix**: 2 W2 views ×4 register banks ×2 runtime bits ×2 caller bit0x10 choices ×2 explicit first-helper XDATA3400 byte values ×2 existing BB21 signal values; initial callback bytes fixed to independently chosen zero before original DADF installs C746. Each report performs 2 full identical passes, and 2 **separate** CLI invocations were completed with byte-identical result JSON. Thus four repeated 128-pair executions of this *new caller continuation*; not four independent engines or four new firmware candidates.

- 64 bit-clear calls to native 5901 and 64 bit-set computed dispatcher calls to 5AE6.
- 64 runtime0 cases: full returned SFR equality at 7CDD; 64 runtime1 cases: the documented four-register disparity at 7CDD.
- **128/128 pairs**: full SFR and IRAM equal at the corresponding bounded **first-consumer frontier**. The next actual original CPU opcode JNZ/JMP yields the same next PC in all 128 paired cases.
- Final model XDATA values and UART counts also equal. The only omitted bus observations in runtime1 are previously established original timer reads at 6AA2 and 6AB2; there are no other new MMIO differences. Modeled first helper read `5904:3400` appears on the bit-clear branch only and with the exact selected value.
- Three negative controls: false equality-at-return assertion for runtime1 rejected, deliberately mismatched 5904 bus-value whitelist fails closed at the original 5904 site, and false assumption that 5904 must be read even on bit-set branch rejected.

Machine result `STANDALONE-CALLER-LIVENESS-ABI15-RESULT.json`: matrix SHA256 `7d83a5a4332efd9b40a4de228948d5729c3c60cff274aa8d688822e6d3b5cc05`. Final exact source `qualify_standalone_caller_liveness.py`: Git blob `ba2be389ba3303a4a724a47af70b14016c65b95f`, SHA256 `4bcfb965db937eda2c081e21d9f770ef94ef8197bfa807726525e4ba8d7a1059`. Report JSON SHA256 `8b8ca76a0b74f7eb26c55d01983e3b0d853bbc70e6daf30d207ec4ec7dea4981`. Python3.12.3, `orico-run --heavy classic`, native ABI15 with exact pinned EMU source blobs, two isolated complete invocation outputs compared byte-for-byte; both PASS. Original and candidate identities, input ZIP and all source module blob pins are checked before running.

Reproduction:

```sh
python3 research/recovery/classic/qualify_standalone_caller_liveness.py \
  --private-root <authorized CLASSIC owner-source directory> \
  --emu-root <pinned EMU exact source checkout>
```

## Interpretation and next work

**019's disparity is not proof of a caller-visible fault in this bounded 7CDD continuation.** 020 demonstrates that original code overwrites the divergent registers before the next original control/data consumer **on these two selected branches**, and the machine indeed rejoins equivalent CPU/IRAM and modeled peripheral state. It does **not** justify stating that caller ABI is globally equivalent, or that hardware timers/parking/flush behavior are safe. In particular we have not established natural host/IRQ admission to PC7702, 7CCF turn scheduling, XDATA000F producer, actual 3400 source semantics, asynchronous interrupt delivery, cross-window W1/W2 cooperation, or physical effects. The new synthetic read at 3400 only exercises the **original first instruction** of helper 5901, not the full helper or any genuine status capture.

For CLASSIC 021 priority: investigate original uninterrupted caller/scheduler provenance and late interrupt/live-register reachability using W01/EMU/GHIDRA; if independently confirmed, examine the next material original continuation beyond these frontiers, or preservation of protection/explicit STOP/FLUSH path. Avoid expanding helper-only improvements and avoid prior matrix repetition. W08 still owns real image packaging and independent qualification; AUDIT controls blocker closure. The four formal blockers remain OPEN. EQ0 paper only; EQ1/EQ2 not admitted; EQ3 blocked; export and release prohibited. No device action, no user media, no new modified image, no hardware consent inferred.
