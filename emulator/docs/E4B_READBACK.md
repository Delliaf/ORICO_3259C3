# E4B-READBACK — original response and transfer descriptor — 2026-12-02

Issue #15 / PR #16. Parent 96df12adba042b1cb579f0e81dd64cf8a190858b; source checkpoint cb64d4659ccf38b504fec5d64272adf61df440da. Target project 0565 / 105.1.0.7. Read main AGENTS 8bf6af52db5fbd6db86fe2fd512f356d37aad1de, ARTIFACTS fd50dd7b591af24c2d36035196b1064f5dc05f66, WORKSTREAMS ab2e756ad8f23440892f12a266def687b9cb636e; W01 PR14 pin f9d85a4270d060ab3caf6c6e34d04dc062fa7ac5 HANDOFF, REPORT_22A6a and independent jm_deferred22.c/deferred22_test.py; PR21 pin 351aea9d8b727289fdcc4b080a59721eda00faef HANDOFF; issue #1/#15/#20 recent handoffs. W01 A6a establishes bounded readback/descriptor setup, not physical DMA or completion token provenance.

## Recovery and input
First original experiment succeeded in isolated /workspace/orico-e4b-readback in orico-w01-phase21 (GCC 15.2.0, Python 3.13.5): 960 readback and 288 payload cases, 192 accepted, 576 failed-result rejections. That disposable sandbox stopped before final regression/source upload. The sole running slot subsequently belonged to orico-w07-ghidra; no restart, stop or modification of sibling workspaces. Reconstructed the source changes in our own mode-0700 /workspace/orico-e4b-readback-recovery, restored 75 parent Git blobs by exact hash, re-fetched existing owner backup from resource pin 02e86fadfa8a4565642de6768beb4f3325f31f56 blob 1a4efce913ea346d96d29435efbfe340fd262339. ZIP SHA256 81c287b77dfb050ee8c3ea184bc5c863466ef1245a30c0f3fc4c08531e87c311, read-only verified original SHA256 6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f via existing parser. Final GCC 14.2.0 / Python 3.13.5. Final original experiments independently repeated twice; their reports match byte-for-byte, not a byte comparison to the unavailable initial report. No original binaries, decoded listings or private artifacts committed.

## Native readback profile (ABI8)
Explicit CpuSession(service_readback=0xAB or 0xBB): selected final response SFR is read-only byte latch; FC..FF are ordinary pointer byte latches, enabled only in this experimental profile. Unselected SFRs, writes/RMW to selected read-only SFR, legacy strict access remain traps. Snapshot identity includes profile. No automatic transfer or device effect. Rebuild native library; ABI7 binary incompatible. All old entry APIs continue strict behavior unless explicitly enabled.

Original W1b0:
| Readback entry CPU | Status XDATA | Nine field bytes XDATA | Final SFR | Mode XDATA | End CPU |
|---|---|---|---|---|---|
| 7431 | F761 | F764..F76C | BB | EB29 | 74D5 |
| 76D4 | FD21 | FD24..FD2C | AB | EC83 | 7778 |

Original code copies status to packet+11, fields to +14..1C, final byte to +1F. Strict controls stop after 140 instructions at CPU 74C1/BB or 7764/AB read. With explicit readback profile, 146 successful instructions reach bounded endpoint for mode 0,1,3,255; mode 2 executes 200 instructions including original pointer setup. FD:FC little-endian source = D600 (F7) or D800 (FD) + 2*(packet+0E); FF:FE destination = packet+20h; XDATA FC84/85 length = 2*(packet+0F). No physical pointer, register side effects or transfer completion inferred. Stop before original cleanup at 74D5/7778.

## Readback differential
Independent W01 C jm_ata_readback, source blob 9888749d0a22fc1b902566b7c05017f8a4a923c1, verified and compiled unchanged. 960 cases (two paths, two packet bases D200/D400, five modes, four seeded samples, four lengths and three indices); compare full 512 bytes, ordered writes, exact mode2 pointers/length, all replayed with matching snapshots. 150528 successful original instructions excluding replay. Four strict controls. C projection does not include physical DMA, source status generation, cleanup or full firmware.

## Actual virtual ATA payload
288 bounded chains: W1 original copy prefix, virtual scheduler executes decoded command, original W2 ISR returns through RETI, explicit readback fixture using actual successful ATA status and selected captured fields, original W1 readback produces descriptor, bounded harness copies data. Separate W1/W2 execution sessions, no original bank switch or token generation. Both W2 banks, both W1 copy/readback routes, both packet bases, both explicit virtual ports, IDENTIFY/SMART READ DATA/READ DMA EXT, six index/length combinations. Packet header and returned bytes verified. Other virtual disk sentinel unchanged. All W1 command captures replayed; accepted transfer repeated from readback endpoint snapshot. Rejected transfers leave snapshot unchanged. Actual returned taskfile fields remain unknown; fixture echoes selected request bytes and injects final SFR=0. ATA result is successful for all 288 command cases; 96 rejection cases concern descriptor bounds, not ATA errors.

| Index (words) | Length (words) | Cases | Outcome |
|---:|---:|---:|---|
| 0 | 0 | 48 | accepted; stage sector, zero packet data |
| 0 | 240 | 48 | 480 bytes copied |
| 16 | 240 | 48 | 480 bytes copied, source ends at sector boundary |
| 255 | 1 | 48 | last 2 bytes copied |
| 0 | 241 | 48 | reject packet overflow |
| 255 | 2 | 48 | reject sector overflow |

192 accepted descriptors (144 nonzero, 48 zero-length), 96 bounds rejections, plus 576 rejection checks of deliberately substituted UNC/no-status results (two per chain, not 576 device failures). Copy only accepts a successful 512-byte ATA Result, original endpoint, matching descriptor/pointer/mode/status and packet-derived values. Explicit mapped writable nonoverlapping staging/destination required. Bus.inject is atomic; no implicit MMIO success or actual DMA trigger. The 480-byte packet payload bound is conservative laboratory policy, not hardware maximum. Full report twice byte-identical SHA256 f56d97cc7c1934fe35296468c19616f9b5881b770a9add031ed1127c1775c1c0. Compact summary in docs/results/.

## Post-command continuation (12 original traces)
After taskfile opcode retirement, both packet bases tested; 0/2/3 explicit candidate byte latches, no device semantics, all replayed. First unknown operations:
| W1 route | Candidate mapped byte count | Successful subsequent instructions | CPU PC | Blocker |
|---|---:|---:|---|---|
| F7 | 0 | 10 | 6FFA | XDATA EB6F write |
| F7 | 2 (EB6F/EB29) | 25 | A12F | XDATA F7AC write |
| F7 | 3 (+F7AC) | 27 | A133 | XDATA EAAB write |
| FD | 0 | 2 | 7581 | XDATA EC26 write |
| FD | 2 (EC26/EC83) | 17 | A56B | XDATA FDA5 write |
| FD | 3 (+FDA5) | 19 | A56F | SFR 96 read |

No proof of physical trigger or queue ownership. Next investigate A12B/A567 and associated queue/selector state, actual completion token generation IRAM41:42 / 54:55, readback cleanup A9F5/A9C7 and source of returned status/fields. Keep E8, W1 reset stores, SPI 716D and hardware IRQ mapping open. Actual USB BOT/UASP/SATA FIS, autonomous DMA, full cold boot, full S01–S18 and E6 still incomplete.

## Reproduction and tests
```sh
python3 -m emulator.tools.build --test
python3 -m emulator.tools.readback_probe /owner-local/binaries_only.zip --reference /owner-local/jm_deferred22.c --out /owner-local/readback.json
gcc -std=c11 -O1 -g -fsanitize=address,undefined -fno-omit-frame-pointer -Wall -Wextra -Werror -pedantic emulator/core/cpu.c emulator/tests/test_cpu.c -o emulator/build/test_cpu_san
emulator/build/test_cpu_san
```
Final build exit0: 94/94 Python (12.481s); 582497 C checks across 12 groups (+5632 native readback checks); C standalone ASan/UBSan PASS. Final original matrix twice PASS as above. Three new Python test groups (strict read-only/pointer policy, snapshot identity, transfer/replay, no mutation on error/out-of-range/stale descriptor). Prior separate Ghidra/uCsim, full W01 generated machine-C and hardware tests NOT RUN this checkpoint. No independent physical validation.

Verified eight Git blob SHA1 values from final tested workspace: core/cpu.c 60830778a32bdeb7368387d92b5532641892bedd; core/cpu.h 82d3400772773d639bcba967683fb16eb3098139; core/session.c 6cfc94c5b38dc1c617e54cfdae219981088c88eb; runner.py 97f15aeb35b7cbe8ec415acb29f607ad47945df7; tests/test_cpu.c 7a34f4fdf2cd1a1118862896cfa520f6fa10a38c; storage/readback.py 4a14b0986666ec6dfd6276358e107298cd97a3ff; tests/test_readback.py 19436421fdb7b7ae792c20d372ee95b9f8e1b53b; tools/readback_probe.py 0895082f0255b36b3ceaca74a47a03a26d733c79. Atomic source commit. Rollback by reverting bounded source/docs commits to restore ABI7. No firmware, hardware, archive, CI, root governance, other workstream or release changes.
