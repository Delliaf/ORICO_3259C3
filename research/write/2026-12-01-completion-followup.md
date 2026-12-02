# W04 follow-up — expanded control flow, status IU and WCE

Date: 2026-12-01. Issue #4 / draft PR #9. Baseline 105.1.0.7 SHA-256 6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f. Previous branch head 7192993466db80e9a137829bb0a2dcce5bbfd89e. All addresses below CPU unless marked XRAM/IRAM; bank 0 Flash = CPU+0x10000, bank 1 = CPU+0x30000. Both code copies match through 0xFFFB inclusive. Evidence A exact code/local fragment, B protocol interpretation, C unverified physical behavior.

## W07 handoff: omitted callback pair

Baseline audit considered immediate callback pairs 54/55, 58/59, 60/61, 64/65, 68/69, 6C/6D but omitted 5C/5D. Known decoded instructions 870F, 8A9E, AD32, D606 contain 75 5C 55 75 5D 1C (target 551C). From 551C, 5522 sets C7B7, 5611 sets 7710. At 7710–771A the 54/55 function pointer is copied to 52/53 and invoked through 5AE6, then bounded state dispatch at 7729–7742 indexes thirteen LJMP instructions at 7743–7767 inclusive. State 41=3 selects 77AB; remaining entries depend on state. The extension adds candidates from known decoded assignment pairs and the verified table to a fixed point. Original analyzer unchanged; supplemental probe uses its trace function.

| Metric | Baseline | Follow-up |
|---|---:|---:|
| Candidate decoded instructions | 26556 | 28562 |
| Covered byte addresses | 50151 | 53829 |
| Fraction of CPU span 0..DF64 | 87.69% | 94.12% |
| Overlapping decoded bytes reported | 0 | 0 |

This is static candidate coverage, **not dynamic reachability or decompilation completeness**. The unexplained 3352 bytes include data and potentially code. W07 should independently verify the new seeds, table and scheduler invocation before integrating into shared tooling. No patch cave inferred.

## F05 — status preservation and USB status path

D16B E5 42 70 04 FF 12 CC AC: only if IRAM42==0 does it call CCAC with zero result. Otherwise existing per-LUN result is untouched. DC01 then clears IRAM46 and XRAM3456/3508. D176–D17A clear bits 14/11/16; D17C sets callback DF5E. Bounded execution of original D16B, CCAC and DC01 (no call stubs in this fragment) tested 16 LUN indices x 256 error flag values: 4096 cases. For LUN<15 and flag==0, only XRAM[3488+LUN] cleared; else no result byte changed. Error flag unchanged. This proves local error preservation at this routine, not that every ATA failure is recorded before reaching it.

BOT candidate: 9DD4 E5 42 B4 01 08 90 35 FC 74 01 F0: flag==1 maps to byte 1 at XRAM35FC; other values map to 0 at 9DE2. ADD4 copies four bytes 7904→35F4, 9DB4–9DD3 reverses 3498..349B to 35FB..35F8. Layout consistent with CSW tag, residue, status; actual USB transmission of this buffer not traced end to end. C9E2 writes 2 to 35FC in separate path.

UASP candidate: newly decoded 5618–570F constructs an IU at XRAM3522 (byte0=03, 3524/25 tag from indirect descriptor XRAM3FE0+2/+3, 3528=02, 3530/31=00 12, 3532=XRAM3FD0, 3539=0A). This is consistent with SCSI CHECK CONDITION status IU with 18-byte sense. 5632..5641 copies the result from XRAM3488+IRAM40 into 3521. 5682..56C2 indexes 3-byte table at CPU5BEB into sense key/ASC/ASCQ positions 3534/353E/353F. Example entry 04 = 05 24 00 (invalid field in CDB). 56D0 writes tag bytes to 5074/5075, 56E7 calls AB00 to copy 34 bytes to XRAM5400, then 56EA writes 80 to 5037; other branch writes length to 0068 and copies to 1480. Calls 459B and 9A80 reach 5618. This is stronger evidence of a separate host error response path, not proof of ordering of actual USB/SATA transactions. Need trace both success IU and routing from B8D0→CBAD to CCAC/host sender, and investigate reset races. No demonstrated FLUSH failure requiring a rewrite.

## F04 — WCE logical state confirmed

6A09/6A22/6A3B read XRAM4C75 or 4E04. If zero, 6A41–6A51 OR 04 into byte 2 of the caching page; otherwise skip. In 768 local cases (3 starting sites x 256 bytes), prepopulated page byte 2=10 becomes 14 iff selected state byte is zero. At MODE SELECT parser 0A0F..0A1C, 20 E2 04 branches to R5=0 when page bit2 set; otherwise R5=1. Stores inverse in XRAM4C5B. 512 local cases (all input bytes x two synthetic bit0F values), stop before acceptance/rejection. Downstream 0A1D..0A29: if bit0F set, goes 0C2D; if not, 4C5B!=0 also goes 0C2D, otherwise 0C62. This needs independent path analysis. WCE can be software-generated, and changing EF02 alone is inadequate until initialization and hardware synchronization verified. No proof of a real mismatch on the owner device. Do not equate synthetic setting with actual ATA WCE.

## F06 — direct flag use survey

Full raw CPU span 0..DF64 searched for all standard 8051 direct bit operand opcodes (including complemented carry operands). Only two matches on operand 19: 94B5 D2 19 (SETB) and C088 C2 19 (CLR). Both in expanded candidate decode. C06E..C09A initializes per-command state (41=03, 42=0), clears bit19 and bit02, clears residue and other flags; caller 560B in newly decoded command path. Prior pass already showed conditional SETB from CDB byte1 bit3. **No direct bit read in this Window 2 span.** This does not exclude byte-wide access IRAM23, indirect RAM access, hardware/ROM, or direct CDB inspection by command engine. No conclusion that FUA is ignored. Need trace raw CDB→hardware queue descriptors, bitfield byte accesses and relevant MMIO. No change to FUA flags.

## Tests

Python 3.13 (local container). Run from repo root:
```sh
python research/write/next_probe.py local/input/binaries_only.zip
```
Baseline SHA and two code copies checked; 5376 bounded cases: 768 WCE report + 512 parser + 4096 D16B/error preservation. Actual source instruction fragments, subset emulator, synthetic memory, no interrupts/MMIO/hardware, no physical USB or SATA operations. Exit 0. First run from /tmp failed due to relative import layout, fixed by running in correct repository directory structure. Tests not a full firmware simulation. No external sources or new binaries. No changes to production disks. Release gates unchanged. W04 stays open; continue with USB success/error dispatch and write engine; notify W07 of coverage extension.
