# DIAG.8x — original W2 natural IE enable and reset-origin CPU state IRQ fork

2026-12-04; source-only original stock 105.1.0.7, two W2 logical views, original baseline 524288B SHA256 `6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f`. Verified owner private original ZIP sha256 `81c287b77dfb050ee8c3ea184bc5c863466ef1245a30c0f3fc4c08531e87c311`; archived owner binaries remain private read-only. Same pinned EMU source/ABI15 native 8051 core `3fcd1e8d4da4daad0c1bfa87b4e370147840bf2d` (library sha256 `62635233a9e9c399aab6aef070616a570168d3a9e5dd9db70136cd909c633f13`, Python3.12.3, GCC13.3.0). 3 new DIAG scripts; source firmware, other branches, original images and physical target unchanged. This work advances DIAG8w and reuses EMU original native LoopBus/UartBoot model, not W01's newly pinned 24Q/R C-lift IRQ latch/command tests.

## A — original continuous reset to naturally enabled IE, bit10 and third callback

`natural_ie_gate_8x.py` executes stock W2 native CPU from original reset PC0000 without externally editing PC, SP, IRAM, SFR, IE, callback pointer or original CODE; only **previously pinned EMU LoopBus/BootUart fixture inputs** (not physical reads) are used. Two original logical W2 views × two previously validated startup tuples `(config,status,XDATA0002)=(0,0,0),(1,3,0x10)` = **4/4 contexts**, **64 full native foreground turns each**, **256 turns / 185600 retired instructions**, 260 foreground-root IE observations. PC7CDD third callback gate was visited 256 times; PC7CEA original JMP @A+DPTR dispatch was reached 256 times.

**Original new in-context causal finding**: on first third callback before code 0x8663, original PSW IE byte is **0x04**, software bit10=1, and IRAM6C6D points to **0x8618**; original stock PC **0x8663 bytes D2 AF = SETB EA** changes IE **0x04→0x84** at original PC0x8665; exactly once per context, without CPU/harness seeding of EA. For later third-callback entrances at 0x7CDD, IE=**0x84**, bit10 stays1 and callback pointer IRAM6C6D is **0x7F5D**, all 63 following third-callback entries per context. Each context root IE counts `{04:1,84:64}` (65 root checks including terminal) and third IE counts `{04:1,84:63}`. Across both views and two original model statuses these patterns are identical. In this **unmodified natural model** there was **no real IRQ request or 0x8721 ISR**: this establishes *software readiness to accept a suitably enabled synthetic source* after initial EA enable, **NOT** proof actual silicon IRQ interrupt or XDATA7CE0 hardware status.

This modifies the DIAG8w scope: the chosen IE=84, bit10=1, callback7F5D combination is **not purely arbitrary**; actual original W2 startup code produces it in selected model contexts. The W2 interrupt-source eligibility mapping `IE bit2→vector43` remains a hypothesis, and physical 7CE0/7CD0 inputs remain unmeasured.

Native result SHA256 `2dddab43ba7ee8dc323c82eaa439d151de7a554caa938d4ecf317f54f9fc4fdf`; second complete run byte-identical; wrong assumption first third-callback IE is already 84 rejects exit1.

## B — exact original natural CPU PC/IRAM/SFR state handed to separate IRQ-capable original CPU

`natural_irq_fork_8x.py` first captures **4 original native reset runs × two original PC7CDD states**. At the first state, IE=0x04/IRAM6C6D=0x8618/bit10=1; at second state, IE=0x84/IRAM6C6D=0x7F5D/bit10=1. The existing LoopBus **already knew** state bytes XDATA2,35B2,35B3,35B8,35BC,7CFF from prior original boot/init contracts, all exact bytes preserved in a new constrained Bus. No other XDATA values are treated as observed: explicit **synthetic** input values XDATA7CE0 status00,01,10,11, XDATA7CD0 payload00/05, XDATA7CD4 data00/03, and XDATA7CFC=00; unobserved callback *write-only* destinations 7034 and7CFD start dummy zero but are never read before being written in these selected branches. Every CPU PC in the new session matches the captured actual original **PC7CDD**, and **all 256 IRAM bytes and128 SFR bytes are copied byte-exact** from the original native state. No manual edit to IE, callback IRAM 6C/6D, bit10, PC or SP, before or after injection.

**Architectural limit**: a new `CpuSession` with an **explicit simulated IE bit2 vector43 binding** must be constructed for IRQ testing because the pinned boot profile `w2-return` forbids IRQ in the same model session and the original Boot bus lacks those unqualified registers. This is a **state handoff between native sessions**, NOT a single uninterrupted original-reset execution or a physical event. The handoff does not carry any unmodeled W2 startup native latch internals, only observed PC, IRAM, SFR and known selected XDATA bytes. The event request and new MMIO statuses are synthetic. Do not silently call it a real reset→IRQ or real interrupt admission.

Matrix: two W2 views ×two prior startup tuples ×two original naturally produced third callback states ×four synthetic IRQ status bytes ×two payload bytes ×two bit4 data bytes = **128/128 bounded cases**. Under **natural IE=0x04**, model refuses the pending synthetic vector43 request in **64/64** cases and executes original 7CDD JNB; under **natural IE=0x84** model admits in **64/64**, the original vector43->ISR8721->native RETI occurs and returns to PC7CDD, followed by natural original bit10/pointer selecting native 7F5D; ISR conditionally writes XDATA35B2=1 in **16** of these, and the original 7F5D/D903 path executes in **16**. Original x35B2=0 before the injected event is already within inherited **bounded startup/zero-loop input contracts**; not a measured physical RAM value. The original boot path ran for **164776 retired native steps** across four distinct reset captures; fork tests contain **3176 additional retired original steps** across replicated handoff states. Do not treat parent boot work as 128 independent physical or full native reset repetitions.

No PC/IRAM/SFR edits after IRQ admission in the fork. Three deliberately incorrect claims rejected: IRQ admission already at first IE04; D903 with nonzero x7CD0 payload; bit4 instead of bit0 determining ISR 35B2 producer. Repeated entire fork output byte-identical SHA256 `7e7e085bed32a35e5b20c2ee872d7776a8c0c94c0d454760fdf917ee27fcb553`.

## C — precise original literal register-source inventory, not global alias dataflow

`original_irq_literal_inventory_8x.py` verifies two W2 CODE logical views exactly against the immutable original. Exact raw `MOV DPTR,#addr` (bytes `90 HH LL`) substrings:

| XDATA literal target | Stock W2 PC sites | Strict scope |
|---|---|---|
| `7CE0` | `8729,8748,8779` | all inside vector43 original ISR, read/conditional literal writes |
| `7CD0` | `8736` | inside ISR, literal read only |
| `7CD4` | `8752` | inside ISR, literal read only |
| `35B2` | `7F5D,8741,DD23` | callback consumer, ISR producer, clearing helper |

Also original vector `0043 = 02 87 21`; original IE-enable `8663 = D2 AF`, confirmed by **executed native trace** above. Two W2 original CODE views agree exactly; exact inventory SHA256 `a6b198e1330e4f4eec1df0790546b8f117a4c9cbc15d0b3c1264d15c7fdfc488`, repeat identical; false second DPTR7CD0 literal-site oracle rejected exit1. **This is not a full decoded CFG, indirect MOVX/DPTR/paged/ROM/DMA/hardware status-source scan.** It does not prove that the host-facing status addresses are exclusively external or cannot be written via other code paths, and no W1 physical status semantics are inferred.

## Reproduce / negative controls

In isolated private DIAG scratch: export original EMU snapshot 3fcd1e8 `emulator/`, native `python3 -B -m emulator.tools.build`, include this checkpoint's scripts and sibling stock original DIAG8w `original_irq_event_8w.py` and `original_dispatch_d903_8w.py`. Use locally verified owner original ZIP:
```sh
python3 -B natural_ie_gate_8x.py OWNER_ORIGINAL_ZIP > natural.json
python3 -B natural_irq_fork_8x.py OWNER_ORIGINAL_ZIP > fork.json
python3 -B original_irq_literal_inventory_8x.py OWNER_ORIGINAL_ZIP > inventory.json
# Rerun each and compare byte-for-byte; three sha256 hashes above.
python3 -B natural_ie_gate_8x.py OWNER_ORIGINAL_ZIP --wrong-EA-oracle # expected exit1
python3 -B natural_irq_fork_8x.py OWNER_ORIGINAL_ZIP --wrong-early-IRQ-oracle # expected exit1
python3 -B natural_irq_fork_8x.py OWNER_ORIGINAL_ZIP --wrong-payload-oracle # expected exit1
python3 -B natural_irq_fork_8x.py OWNER_ORIGINAL_ZIP --wrong-bit4-oracle # expected exit1
python3 -B original_irq_literal_inventory_8x.py OWNER_ORIGINAL_ZIP --wrong-second-status-writer-oracle # expected exit1
```
All three independent file replays byte-identical, five wrong-oracle controls exit1 (NOT real negative hardware tests). No new hardware input, SCSI command, flash, PSU/disk manipulation, external trace, voltage measurement or experimental image created. The upper-level original firmware causal graph remains conditional on software-harness IRQ admission; no real chip status contract or proof of USB detach, ATA write safety, standby or storage integrity.

**Next original DIAG goal**: establish actual IRQ vector binding/priority or 7CE0/7CD0/7CD4 live hardware meaning by independent validated evidence and normal arrival; verify original normal-reset event admission without IE-map supposition. Compare with W01 recent Phase24Q/R *separate* D4B3/DC55/D724 latch restore and EMU existing bit4 shadow source; do not merge unlike byte registers or infer hardware. EQ1 stock recovery paper remains NOT ADMITTED, EQ2 NOT ADMITTED, EQ3 BLOCKED, G0/G3/F03/F05 and export holds unchanged.
