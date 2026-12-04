# W05 Classic EXP02-R2 — fixed automatic standby policy

Issue #5 / PR #11. Parent 044addad556aec4a70271c8a50a7dd7f12588474; tested source 1632870ecd6b2a8efb67e4f0fede915d4be9a528. Optional experiment, not release approval. No full firmware reconstruction or hardware I/O.

## Inputs and synchronization
Read current main AGENTS / ARTIFACTS / WORKSTREAMS (8bf6af52db5fbd6db86fe2fd512f356d37aad1de / fd50dd7b591af24c2d36035196b1064f5dc05f66 / ab2e756ad8f23440892f12a266def687b9cb636e), W08.10 cbaf74c80da6a0d6da8b4fa55b9d8c64d8448624, W01 b3274898468abeb7d930ac4d724b321e19950512 A6e, W07 189ad1ae4b9ab048197ffb49c6b6b912c9396dc5 W1 handoff, W02 f96adee94ecadf98b7c0583657082099d9b72eba and W05 R1 handoff. Emulator at start cb7bab712ab8d417c03e152bc8d91f47b4be0707, initial local tests used previous ABI11 core 03b1a03, full qualifier reran on new pinned core: cpu.c 3f72e6a3f99d428dc077ab2c4ee156ab568dcf0a / cpu.h 3b17256d75be7c9d72193c666b9a9514af5c088a / w1_cpu.h 6531553378c6b952ba20e4a86b016140fcd49eb8. Midtask new HEAD 01c7e5d41153013a25b06fe4321601e693a99256 has identical three blobs. No full upstream suite or Ghidra rerun. Existing W08 builder from 7805e305a3bab3e14348d3484688572f5a25137f, owner-local input in existing isolated W05 private scratch, SHA256 6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f. No sibling workspace changes or proprietary binary publication.

## Actual minimal patch
MODE SENSE parser 29BD masks CDB page-control byte with C0, stores 3520, 2A86/2AC4 call 3DCA. PC00 reads current 4C6D flag, PC40 uses inline FFFFFFFF timer-changeability mask, PC80 default inline 00004650, both PC40/80 share 3E34..3E3D and set page+3=1. PCC0 reads saved 4E06 flag and 4E0A..0D threshold. R1 masked current only. R2 adds three one-byte differences per copy:
- 0A9F 540E->540F: MODE SELECT power page parser originally rejects set bits1..3 of page+3, now also bit0. Existing invalid parameter path 0C62->CCAC stores local code06 in 3488+logical LUN and IRAM41/42=03/01, sets carry; no fabricated status delivery. Successful requests with bit0 clear retain original threshold parsing and compare hardware block accesses. No write to staging fields or arithmetic block on newly rejected input.
- 3E3B 7401->7400: changeable/default enable field now zero, timer field unchanged.
- 3E63 5401->5400: saved enable report now zero. This is a fixed-policy representation, not necessarily literal stored EEPROM bit. Actual saved configuration and original boot/arm paths remain unchanged; this is a deliberate optional policy choice requiring review, not a fully standards-validated saved-value implementation. MODE SELECT interval remains configurable even though timer bypass prevents auto stop; vendor configuration writes not blocked, no proof all host compatibility.
No explicit stop/flush, reset, watchdog, W1, rail, or physical park changes. Raw opcode search finds E0/E1 in other contexts, including data/descriptor/register writes; do not globally replace these or assert all automatic power paths excluded. D375/D0A7 shared explicit ATA preparation unchanged. No F08 recovery fix.

## Packed image
R2 SHA256 b7848fadc4d1620a6ff61d0ad816d602d3cd7c078b6b996825b4a5b0c9b59dcf; 524288 B; 18 code +32 dependent CRC/header/mirror bytes (50 total). R1 hash 015f006652e1de8135850acb1113c5889b7ae01477aabd80386ffa0decab7491. Only new code offsets vs R1 0AA0/3E3C/3E64 in each W2. Both W1 decoded unchanged, 10 outer CRC+2 inner verified, original config and outside allowed spans unchanged. Reference byte-identical; two R2 builds/reports identical. No image export or physical restore tested. Separate candidate, not W08 EXP04 UNMAP; no automatic composition.

## Qualification
Actual packed images, strict existing native CPU, explicit dual DPTR/IE and synthetic arithmetic response bytes 70C0. MODE SELECT 0995 parser: 245760 R1/R2 pairs (both banks, all four PSW banks, two LUNs, 256 flag bytes, five timer values, three arithmetic status fixtures, four validity fixtures). 238080 original invalid cases unchanged, 3840 originally valid disabled requests unchanged, 3840 originally accepted enable requests now rejected with existing local error; 39425280 instructions. No actual host sense transmission, mode-select commit/flash write, or hardware calculation modeled. Actual MODE SENSE 147456 original/R1/R2 triples, 98304 standard page-control triples (73728 corrected flag values), 49152 other inputs unchanged, 167362560 instructions; sole allowed output differences at +3, final CPU and other XRAM/bus traces equal. Recompiled old identity (82944 executions), timer (204800+64+64), parking (28816 pairs) exact old summaries. Five suites repeated identically with newer core, qualifier exit0, three valid-CRC deliberately omitted-edit controls rejected. Aggregate 214439296 successful instructions per logical pass (not counting negatives/repeats). Original unchanged; no full recovery/ABI replay or upstream suite. No physical parking proof.

Verified remote blobs:
- classic-exp02-power-policy-r2.json 84bdb8a0974e9d8a0250f850d5f64192ede07306
- test_power_select_abi11.c 367050d8f510bcbab022ad2a1fad0a19d74226f0
- test_power_policy_pages_abi11.c 8e9be500c49359ea4d354b750b8dd2eb85ff8b01
- qualify_power_policy_r2.py 88c9a10b33bb4a2b674ad31fcebdd5d35b314d64

```sh
python3 research/recovery/classic/qualify_power_policy_r2.py /owner-local/binaries_only.zip --builder-root /path/to/W08-pinned --emulator-root /path/to/emulator-cb7bab7
```

## Next
Prefer narrow, evidence-based actual behavior changes rather than additional cosmetic reporting. Ask W08 independent review of R2 policy vs R1 compatibility (strict rejection and saved-page override); do not merge by default. Need actual physical port/RPM mapping and detach-to-park; preserve original recovery until A6/96 semantics and a specific safe replacement proven. No new firmware redesign, release, hardware or merge. G2 incomplete, G3–G6 open.
