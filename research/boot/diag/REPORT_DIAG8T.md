# DIAG.8t — owner 0.2.1 physical MMIO bit4 witness + original W2 native control-flow reconciliation

2026-12-04; DIAG workstream PR14 issues #1/#6/#17. Prior DIAG.8r/8s treated the **exact trial byte 0x14 as hypothetical**, correctly so, but neglected a pre-existing, verified owner **0.2.1 non-atomic physical USB diagnostic sample 0x54** at XDATA 0x7058. The 0x54 observation has bit4 `0x10` set. This materially updates provenance: the bit4=1 *value* was previously observed from the actual enclosure in a diagnostic-command context. **It does not prove a USB disconnect event, ordinary firmware root-to-gate state, co-occurring XDATA0002/bit07 conditions, physical ownership of the bit, or its timing/origin.** No new device command, flash, bench or host I/O performed in DIAG.8t.

## Evidence pins, scope and exact historical correction

- Owner one-expendable-disk 0.2.1 isolated diagnostic trial on 2026-12-03: `research/boot/diag/USB_BENCH_CPU_TRACE.md`, `USB_BENCH_MMIO_021.json` (blob `70d96b9b881823e01ad2404a2739203575f81baa`, SHA256 `227d7b8fd24fb8d5171e6842af1546555ab22b019693bf95c7621cf0e8f6cc3e`). Reported 589/589 SCSI GOOD and four other steps OK. Ten fixed MMIO requests, five fixed ranges across two passes, all GOOD, two passes reported identical. `values_hex["7058"]="54"`, `values_hex["7059"]="00"`. Original owner report source hash `bf1256779e338b0072ce867053536372f764d4e6e3b803793eb5eb13328cd290`; sanitized JSON explicitly `atomic=false`, `observer_effect=true`, `reset_default=false`, `side_effects="not independently characterized"`.
- Thus `0x54 & 0x10 == 0x10`. **This hardware-returned byte existed before DIAG.8r and DIAG.8s**; its absence from those narrow conclusions was an evidence reconciliation omission, not new measurement in 8t. The earlier exact synthetic byte `0x14` was *not* physically returned; its bit4 value is the same as actual historical `0x54`. Do not replace historical sample with 0x14 nor extrapolate the raw byte outside the exact dated vendor-command context.
- Same 0.2.1 trial verified two full original 524288-byte Flash backups, matching immutable stock baseline SHA256 `6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f`. Owner archive `resources/owner_backups/binaries_only.zip`, resource commit `02e86fadfa8a4565642de6768beb4f3325f31f56`, SHA256 `81c287b77dfb050ee8c3ea184bc5c863466ef1245a30c0f3fc4c08531e87c311`; original binary remains private/read-only in DIAG scratch. Verified original both W2 CODE views. Reused compiled native ABI15 CPU from pinned EMU revision `3fcd1e8d4da4daad0c1bfa87b4e370147840bf2d`, compiled `liborico_cpu.so` SHA256 `62635233a9e9c399aab6aef070616a570168d3a9e5dd9db70136cd909c633f13`, Python3.12.3/GCC13.3.0. CPU firmware sources unmodified.
- Private original image and USB source report/identifiers were **not** republished in this work. Only existing sanitized selected hardware JSON read as a pinned input. The physically observed 7058 value and virtual 0002/bit07 fields have **no simultaneous time marker**, so any combined fixture setting xdata2 and flag07 is explicitly a conditional scenario, not a physical event observation.

## A — owner-byte original 7C7B gate + saved callback chain and CB23/C86E writer

`historical_bit4_8t.py` validates exact sanitized 0.2.1 schema/source hash/Flash hashes/two-pass/non-atomic/observer flags and uses the original unchanged DIAG.8r `foreground_chain_8r.case` and DIAG.8s `x7058_writer_8s.one`, **not** a newly invented CPU emulator or permissive MMIO. Three explicitly labeled independent `XDATA7058` conditions:

| XDATA7058 input | Provenance | Original gate paths | Saved/restored callback | BB21 selected | C86E writer |
| --- | --- | ---: | ---: | ---: | --- |
| `0x54` | Historical USB MMIO returned byte | 64 | 16 | 48 | `0x54 |= 04 -> 0x54` |
| `0x14` | DIAG8r/8s old hypothetical *exact byte* | 64 | 16 | 48 | `0x14 -> 0x14` |
| `0x44` | Counterfactual of 0x54 with ONLY bit4 cleared | 64 | 0 | 64 | `0x44 -> 0x44` |

For each group, 2 original W2 CODE views ×4 register banks ×2 explicitly seeded `XDATA0002` bit4 inputs (00,10) ×2 software-bit07 inputs ×2 prior callbacks (C6AC,7F5D). 64/64 original gated chains each, including explicit later original 4A48 setter, 7CCF/5AE6/D2DB and next callback target; **these later entry points remain separately staged**. The 64 paired 0x54/0x14 outcomes are exactly identical for PC-path-derived tuple/steps/UART/site trace (except explicitly supplied x7058 input); 16/16 bit4-sensitive counterfactual distinctions 0x54 vs0x44. Total **192 gated +72 original C86E writer cases =264, 12,552 retired original native instructions**, 72 writer bit4-preservation checks. Direct comparison result SHA256 `86d98b2a34aa876ae091203798e18da9e757af8de8845b7d3527fd9c7210cefa`, exact repeat. Two negative deliberately false assumptions (historical byte bit4 clear; 0x54/0x44 equivalent for save branch) rejected with exit1.

## B — distinct original bit4 consumer at 8628 → 8650

`x7058_selector_8t.py` executes unchanged stock W2 original instructions `8628: MOV DPTR,#7058; MOVX A,@DPTR; JNB ACC.4`, exact site-limited bus:
- bit4 set (0x54 historic or0x14 hypothetical) -> original selector `XDATA4FF8=0`;
- bit4 clear (0x44 counterfactual) -> original selector `XDATA4FF8=1`.
- Subsequently original `4FF9` read and nibble combination `((4FF9 & 0x0F) << 4) | 4FF8` are written unchanged to `XDATA3463` and `XDATA7CD8` at original instruction sites. **4FF9 seed values 00,03,A5,F0,FF are explicit hypothetical values; no physical 4FF9 byte established**.
- 3 input values ×2 views ×4 register banks ×5 explicitly supplied 4FF9 values = **120 cases, 2,240 retired original instructions**, owner-byte:40/40 selector0, counterfactual:40/40 selector1. Native result SHA256 `66fb88bdacf3ad33cd51de8c8cca3aa1e121c3599090b8c1f688e57202430e6e`, exact repeat. False-selector oracle rejected exit1. Normal automatic execution of `8628` is not established by this isolated selected-PC slice.

## C — exact literal XDATA7058 reference inventory, restricted scope

`x7058_literal_refs_8t.py`: strict verified original both W2 CODE views; exact raw pattern `90 70 58 E0` occurs at **7 positions per view**: `0D7C, 7C8F, 8628, 9210, 9226, 9243` (six direct literal reads), and `C88A` (only *exact-literal-form* read-modify-write `E0 44 04 F0`). 2 identical code views. Result SHA256 `b41e1511f19dd2efa9433c6813e37a3db89c22ed66177ec4f0a2c1637fa3d022`, repeat exact; deliberately false second literal direct writer assumption rejected exit1. **This is not a full CFG/DPTR alias, MOVX @R0, paged access, DMA, hardware update or ROM-interface proof**. Do not assert no other firmware path can set bit4.

## Reproduce

Use a fresh private DIAG scratch export of pinned EMU `emulator/`, native build `python3 -B -m emulator.tools.build`, and the verified original owner-local ZIP. Copy **existing** DIAG8r `foreground_chain_8r.py`, DIAG8s `x7058_writer_8s.py`, and these three DIAG8t scripts into that disposable scratch. Export the already tracked sanitized `research/boot/diag/USB_BENCH_MMIO_021.json` at the pinned blob into a local file; **no raw/private owner payload** required except the locally verified original ZIP.
```sh
python3 -B historical_bit4_8t.py OWNER_ORIGINAL_ZIP historical_bench_021.json > bit4.json
python3 -B x7058_selector_8t.py OWNER_ORIGINAL_ZIP historical_bench_021.json > selector.json
python3 -B x7058_literal_refs_8t.py OWNER_ORIGINAL_ZIP > refs.json
# Rerun each; cmp byte for byte; SHA256 digests listed above.
python3 -B historical_bit4_8t.py OWNER_ORIGINAL_ZIP historical_bench_021.json --wrong-source-bit-oracle       # expected exit1
python3 -B historical_bit4_8t.py OWNER_ORIGINAL_ZIP historical_bench_021.json --wrong-counterfactual-oracle  # expected exit1
python3 -B x7058_selector_8t.py OWNER_ORIGINAL_ZIP historical_bench_021.json --wrong-selector-oracle         # expected exit1
python3 -B x7058_literal_refs_8t.py OWNER_ORIGINAL_ZIP --wrong-double-writer-oracle                         # expected exit1
```

All three positive reports exactly repeated, all **four** independent intentionally false-oracle controls rejected, compiled CPU and original image unchanged. This is a material hardware-evidence cross-reference, **not** new hardware testing. Previous DIAG.8r/8s mathematical/branch findings remain correct for explicit bytes; only their apparent lack of any real bit4-high MMIO witness is revised.

## Consumer actions and still-missing evidence

**INT/AUDIT/LEAD:** upgrade evidence taxonomy from "bit4=1 entirely hypothetical" to "**historical physical diagnostic-command MMIO value had bit4=1; not atomic with XDATA0002/soft flag and unknown if same context as main-loop gate**". Do not promote 0x54 to reset default, physical event origin or claim F03/F05 resolved. **W01/GHIDRA:** seek alias-complete semantic writers or peripheral owner of XDATA7058 bit4; six reads + one literal RMW form alone cannot exclude indirect writes. **EMU:** current original logical boot x7058=04 under prior input/clock contract and owner's later command-context x7058=54 can both be true; they have **different conditions and timing**, not contradictory experiments. No assumption of external transition at any tick. Do not insert this host snapshot as a reset value. **CLASSIC/W08:** source-only protective shadow behavior remains conditional and unknown physically; no candidate flash, hardware operation or EQ/export authorization from 8t.

No proof of real link drop/reconnect, autonomous ordinary controller event, real ATA completion/parking, hardware MMIO read side effects, time-resolved XDATA2, callback bit07, register ownership, XDATA shadow survival or firmware release. F03/F05 and G0–G6/EQ admission remain open.
