# DIAG.8q — original W2 callback target provenance and scheduler dispatch

Date 2026-12-04. Workstream DIAG, PR14 and Issues #1/#6/#17. Extends DIAG.8p without repeating its reconnect test. Actual unchanged original 8051 firmware code, independent native EMU ABI15 executor; bounded explicit entry and external observations only. **Not** an actual ordinary reset/IRQ/USB event chain or hardware/rail/reconnect proof.

## Pinned inputs and scope
- Owner retained original archive: `resources/owner_backups/binaries_only.zip`, resource commit `02e86fadfa8a4565642de6768beb4f3325f31f56`, archive SHA256 `81c287b77dfb050ee8c3ea184bc5c863466ef1245a30c0f3fc4c08531e87c311`, ZIP CRC checked. Two byte-identical 524288-byte images match baseline `6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f`. No original archive bytes newly committed.
- EMU pinned revision `b85765526927ecde7bf4698ca8e705e8b1601b34` (already includes reviewed explicit W2-reconnect profile and otherwise strict SFR). Native ABI15 library freshly built in DIAG private scratch; SHA256 `62635233a9e9c399aab6aef070616a570168d3a9e5dd9db70136cd909c633f13`; Python3.12.3, host compiler GCC13.3.0. No local or upstream EMU source edits.
- Windows/USB logs not accessed; only exact firmware instructions and a bounded synthetic XDATA observation. No device I/O, no generated firmware, no public dump transfer.

## Literal writers and indirect dispatcher (actual original bytes)
`indirect_inventory_8q.py` performs a 65536-byte exact pattern scan of both unchanged W2 views, not whole-CFG semantic proof.
- Six exact `MOV 0x68,#0xD2; MOV 0x69,#0xDB` writers, CPU W2 at `4A48, B8C9, C75D, C787, CE04, DD89`; selected **all six** were independently executed as original instructions in the native matrix.
- `MOV 0x68,#0xBB; MOV 0x69,#0x21` at `C7ED, D2E5`; C7ED selected as alternate fixture, D2E5 reached through D2DB and proved to replace pointer. No raw exact LCALL/LJMP D2DB sequences (`12 D2 DB` or `02 D2 DB`) anywhere in reviewed W2 views. This is **only exact-pattern absence**, not proof of no other callers or alternate addressing/ROM routes.
- Original scheduler suffix `7C7B`: `MOV DPTR,#0002; MOVX A,@DPTR; JB ACC.4` jumps to `7CC0`, `JNB bit0x13` reaches dispatcher `7CD0` for explicitly seeded XDATA[0x0002]=0x10 and bit0x13 clear. This is an external synthetic observation, **not** known physical link state or actual startup reachability.
- At `7CD0`, original `MOV 0x66,0x68; MOV 0x67,0x69; MOV R2,0x66; MOV R1,0x67; LCALL 0x5AE6`. At `5AE6` original `MOV DPH,R2; MOV DPL,R1; CLR A; JMP @A+DPTR` routes to the exact pointer. Call-return ownership is actual native CPU stack behavior; no hand-authored jump from dispatcher to D2DB.
- Original entry `D2DB` (when explicitly seeded bit0x15 clear) takes the tested branch at `D2E5`, changes callback pointer to BB21 and performs the bounded original UART output path before returning to `7CDD`. TI readiness was explicitly modeled in eight cases requiring re-arming because earlier original C75D path consumed TI; not real baud/serial timing. The second dispatcher invocation is **explicitly staged after the first callback returns**, not claimed to be a naturally scheduled next foreground iteration.

## Executed evidence
`indirect_lifecycle_8q.py` first independently tested original setter -> exact 7CD0 dispatcher -> 5AE6 indirect JMP -> original D2DB, its bounded return, and explicitly re-entered dispatcher -> BB21. 56/56 cases, 48/48 D2DB returns, 48/48 second-stage dispatches; 1680 retired original instructions. Both unchanged logical W2 views and four register banks, seven selected original setter sites. Source/replay SHA256 `d9eee8d2b7f72fb30fe281d8ed0c7ad81941f1049799eb72bcbc9eeb0fee9c12`.

`indirect_foreground_8q.py` extends the same cases upstream to the **original 7C7B scheduler suffix**, with a strict finite XDATA bus containing only address 0x0002. Positive XDATA2 bit4=1, bit0x13=0 observations:
- 56/56 pointer-controlled dispatches: six D2DB setter sources each across two W2 views and four register banks (48) plus one C7ED BB21 setter (8).
- 48/48 original D2DB callback returns (PC7CDD, original stack unwind); each changes IRAM0x68/0x69 to BB21.
- 48/48 **separately invoked** second 7C7B suffixes reach BB21 through original 7CD0/5AE6 dynamic helper without manual target-PC injection.
- 2096 positive retired original instructions. Eight explicit UART TI readiness observations in C75D history class. Both W2 views agree.
- Eight *negative* bit4=0 observations (two W2 views, four register banks) take the alternate foreground branch, with strict bus refusal at PC7C85, XDATA0x7054 after four retired prefix instructions each; the tested paths did not reach 7CD0/D2DB. **No fabricated value assigned to 0x7054**. This only bounds the sampled branch, not physical connectivity or all possible event paths.
- Intentionally wrong oracle forcing C7ED to select D2DB rejected with exit1 (expected trap); the observed exact original bytes encode BB21.
- Two full identical runs of 56 positive + eight negative cases byte-identical; final report SHA256 `564cc4c0c446ba52b251672d2a99593a8d7f8016e6514908e6cec4ddb47d2b92`, script source Git hash `d54284a58d35103408d5c579952ce24cd38d09a0`.
- Raw inventory two identical runs SHA256 `28d8867d1b41201e852e7b2c7d09acc869792d58451581b24a9195367724303e`.

## Reproduction and limitations
Inside private disposable scratch, export *only the trusted source* `emulator/` from pinned EMU revision. Build native host CPU with `python3 -B -m emulator.tools.build`, then from the same directory run:
```sh
PYTHONPATH=. python3 -B research/boot/diag/indirect_inventory_8q.py OWNER_LOCAL/original.zip
PYTHONPATH=. python3 -B research/boot/diag/indirect_lifecycle_8q.py OWNER_LOCAL/original.zip
PYTHONPATH=. python3 -B research/boot/diag/indirect_foreground_8q.py OWNER_LOCAL/original.zip
PYTHONPATH=. python3 -B research/boot/diag/indirect_foreground_8q.py OWNER_LOCAL/original.zip --wrong-dispatch-oracle # expected fail
```
For a source-tree export without DIAG paths, copy **only** these three small DIAG Python files to scratch, run from that root; never copy original dumps or generated firmware into public Git. Neither profile nor CI is broadened. Original firmware checksum guard is mandatory.

These results establish **original code-local callback pointer writers, conditional suffix, real 8051 indirect transfer, original handler return, and next callback target update**. They **do not** establish ordinary reachability from reset to any setter, real event producer/IRQ, actual physical USB reconnect, hardware SFR0xE8 effects, clock/timer frequency, spindle/rail/head parking, persistence, full W1/W2 or SATA response integration. Do not equate recorded XDATA[2] bit4 observation with proven hardware signal, nor infer 48 independent hardware runs. Strict refusals remain a desired property. No F03/F05 formal blocker or staged EQ admission gate closure.

Recommended next DIAG/W01/EMU/GHIDRA work: identify actual original paths **into** seven setter entries and original data/control provenance for bit0x13, XDATA0x0002 and bit0x15; distinguish reset/IRQ ingress from selected software continuation. Reuse this bounded proof; avoid repeating unrelated EMU matrices. No physical operations or readiness promotion.
