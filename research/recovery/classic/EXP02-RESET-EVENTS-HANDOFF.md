# W05 EXP02 — shared-reset caller gates and original IRQ event producer

Issue #5 / PR #11; parent ffd598b49e9a726ac531f6fde65af50de19064f1, tested source e50c79ba4002ba1cc166e041f40aa32eed8c5ea4. test_reset_events_abi9.c blob da688f1fd37f753bec7e51a6da60ab08d842d3ba and qualify_reset_events.py blob 2d483359c0b069f48d51272a64c4142895624397 both read back and matched tested local bytes. No new firmware edits or release approval.

## Dependencies and execution

Current main AGENTS / WORKSTREAMS / ARTIFACTS read (unchanged blobs 8bf6af52db5fbd6db86fe2fd512f356d37aad1de / ab2e756ad8f23440892f12a266def687b9cb636e / fd50dd7b591af24c2d36035196b1064f5dc05f66). W08.8 PR10 b8bb2d2a9e29bf098c8fa4fffc2466a7049ff8de handoff reviewed; W01 PR14 2846fb71e9a893a94aa8120e40ce756b2fffb8ba DIAG3a coordination and Phase22A.6a handoff read; W02 f96adee94ecadf98b7c0583657082099d9b72eba; Ghidra PR21 f553e3ce6f9f85df4264b4ed3602fa99621b5d73 context propagation handoff reviewed, not run. Emulator starting pin fc689dda5c1cd5aed792ffe8a16d839095659054 (ABI9) already verified in prior checkpoint. During test PR16 advanced to ec7a7e63477229ab1269054cfe20d07877579c3f ABI10 E4B-COMPLETION. Read new changelog, E4B_COMPLETION.md and fetched exact native core, checked blobs cpu.c 644857e05b9f4de19baa30c3e4c9e7067a3e01bd, cpu.h 050c0b70ae1b070820f5f8c2cc1039dda281e6a9, w1_cpu.h 6531553378c6b952ba20e4a86b016140fcd49eb8. New positive test compiled/run separately on ABI10, exact same result. Full qualifier and four negative controls pinned ABI9, no full prior suite or new ABI10 service-dispatch matrix rerun in W05. Existing W08 builder pin 7805e305a3bab3e14348d3484688572f5a25137f. Original archive in prior own isolated scratch, no other worktree or sandbox restart; verified baseline SHA256 6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f and rebuilt EXP02 59ce311be3970c4bd88a217ad13b94cb25a6c3b8f2828f7e4d8ec0c0095b8d47, 42 changed bytes, config and W1 unchanged. First oversized command rejected before execution; source transferred via workspace file. No hardware I/O or image publication.

## A: direct common-reset callers and descriptor effects

Raw absolute LCALL/LJMP signature scan across W2 logical 0..DF64, both copies, gives exactly six sites (not a complete indirect CFG):
- 7C5C -> DB95: boot path CF55 ->7C56, after RAM initialization and A963/7913.
- 9647 -> DB95: 9616 retry branch, 7E10=0, XRAM0002.bit4 clear, increment 7034 and new value exactly 5. Clears 346C, sets bit17/7F and 68:69=917E. Otherwise sets 7E10=3, callback AA01. With 7E10 nonzero, no reset.
- 9665 -> DB95: 9616 when 7E10=0 and signal bit4 set; if 346C=0 pulse D0F2 and install C6AC, else CDF2.
- 72C8 -> DBA1: 721D when 35B3 bits0/1 clear, 346C nonzero, 9104 returns with bit72 clear. Exact interior gate examined statically; not separately executed in native matrix this checkpoint.
- 9186 -> DBA1: 917E calls D903; bit4 set -> common reset, DC97, D0F2, C6AC; absent signal uses mode 7CFF low2, 34A0 count, 7CFC bits5/6 and bit7F to schedule AA50 or retain current callback.
- C781 -> DBA1: C76C bit72 clear -> D0F2, common reset, DC97, D2DB; set ->70A1 instead.
Five nonboot sites first call 003E -> AF33. Actual AF33 writes 6920=1 then 0, sets/clears 6387 via DEC9/DF15, pulses 632C/632F, clears 7019.bit7, sets both descriptor header blocks 6370/6378 to 94 70 00 00, 637C=00 11 00 00, 6380=FF 03 00 00, 632B=80. Then DB95/DBA1 -> AD44 clears queue and all three local state entries. These are exact shared register/descriptor writes, not proof of physical reset, port identity, rail loss or a path from ordinary ATA timeout. CBAD does not directly call these routines. Host reset as an indirect consequence of a stalled command remains a hypothesis, consistent with earlier incident ordering but not proven.

## A: event producer and bounded consumer chain

Vector 0043 jumps 8721, original ISR saves/restores ACC/DPTR/PSW and returns RETI at 87A3. Reads 7CE0. If bit0 set, writes 1 there, copies 7CD0 to 35B8, sets 35B2=1 only if payload zero. Otherwise if bit4 set writes 10, copies 7CD4 to 35BC and ORs 35B3 with 1 or 2 based on payload bit0, also ORs 4 when payload bit1 clear. If initial 7CE0 nonzero finally writes zero. 7CFC.bit0 + IRAM34=3 and 47=0E sets bits7C/75 and clears 7D. This is a real software event producer; bus fixtures are flat bytes, not physical W1C or actual interrupt routing.
721D prioritizes 35B3.bit0 -> AA01, bit1 -> 917E if 346C=0 or C76C if nonzero. Executed original 0043 ISR, then explicit scheduler call to 721D and selected callback with same CPU/bus state. No fabricated IRQ delivery or hardware command; actual reset descriptor/state writes observed when gates allow. Physical event meaning still unknown; preserve USB removal and explicit parking. Do not equate 35B3 flags with individual SATA failure.

## Qualification results

19,072 original/candidate pairs (38,144 variants), 2,139,200 retired instructions per run:
- 16,384 IRQ event pairs, all 256 7CE0 status bytes, four payload low-bit values, two previous states, both W2 views and four register banks; actual RETI with explicit IRQ context.
- 384 9616 retry pairs, 112 common-reset outcomes, counts 0/3/4/5/254/255, signal and wait/marker flags.
- 2,048 917E ready pairs, 1,024 common-reset outcomes; both signal states, four mode/count/status selections, flag7F.
- 256 ISR-to-callback pairs, 64 common-reset outcomes. Covers the bit0/bit1 producer cases and marker/signal/held fixtures.
All positive cases match actual CPU, full synthetic XRAM and ordered bus/serial traces original vs EXP02. Explicit serial byte output stub DCD9, optional A8 latch, strict other SFR/XDATA access. Four valid-CRC deliberately incorrect controls rejected: wrong retry limit, reversed IRQ event, reversed signal gate, reversed held gate. ABI9 qualifier repeated positive output identically, rebuilt candidate from verified baseline. ABI10 positive test separately passed with identical summary, no change to test source. No full prior suite rerun in this checkpoint; earlier ABI9 qualification stands separately. Unknown E8, physical completion, physical parking and G3–G6 remain open.

```sh
python3 research/recovery/classic/qualify_reset_events.py /owner-local/binaries_only.zip --builder-root /path/to/W08-pinned --emulator-root /path/to/emulator-fc689dd
```
For ABI10 positive replay use exact three blobs above, compile same C test with gcc -std=c11 -O2 -Wall -Wextra -Werror -pedantic and include ABI10 core, invoke with locally verified original and EXP02; do not export images.

## Next
Trace W1 per-port error origin and completion markers (new ABI10 A7AA/A430 and 73F4/76A6), W2 event producers before hardware IRQ, physical port/mask mapping and actual transition from timeout to host reset. Check W1 9A62/9CB1 selective cleanup and whether shared controller reset is triggered externally. 721D direct 72C8 gate needs native coverage of 9104 status combinations. Do not remove AF33 or AD44 globally: boot, real reconnect and shutdown depend on them. No safe recovery patch yet. Preserve previous parking/FLUSH gates, no hardware or merge.
