# E4B-EVENTS / ATA payload — 2026-12-02

Issue #15 / PR #16. Parent 65b08872614064d2c7afb3714243f69d423e98c4, source 4660bbde0bc84882d529ef636e7a2c75af867ca6. Target project 0565 / 105.1.0.7. Read main AGENTS 8bf6af52db5fbd6db86fe2fd512f356d37aad1de, ARTIFACTS fd50dd7b591af24c2d36035196b1064f5dc05f66, WORKSTREAMS ab2e756ad8f23440892f12a266def687b9cb636e, main README/STATUS/ROADMAP/findings/architecture/workflow. W01 PR14 Phase22B.2 896851c8f3026b7f0f274aaab6e12cfb49d36879, HANDOFF and REPORT_22B2; Ghidra PR21 614325120add112cf0ce41d920b90eee6e42e017 and issue handoffs #1/#15/#20. W01 new SMART checksums and W1 context event selection are useful software evidence, not physical port/IRQ mapping. Ghidra banked register/IE audit not completed at consumed pin. No change to firmware workstreams.

## Lab
Existing orico-w01-phase21 tenant sandbox; temporal-dev-server stopped and one slot occupied. Separate /workspace/orico-e4b-events and /workspace/orico-e4b-events-results, copied prior emulator and read-only input from our own E4A-ISR lab, no sibling worktree changes or sandbox restart. Baseline parser verifies original SHA256 6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f. Archive pin 02e86fadfa8a4565642de6768beb4f3325f31f56. GCC 15.2.0 / Python 3.13.5 from prior lab. No proprietary inputs or generated overlays committed.

## Event bridge contract
- Bus.inject atomically publishes explicit external byte values at current instruction boundary, including read-only CPU registers, rejects duplicates, unmapped targets and conflicting scheduled events before mutation. No implicit W1C or hardware semantics.
- PeripheralLab exclusively owns CPU, Bus, IRQ and Scheduler. Two immutable explicit port routes, each with a distinct configured IRQ source, disjoint mapped status addresses and distinct success vs failure fixtures. Route selects status payload using actual ATA Result; no rewriting result or interpreting ISR return as ATA success. One outstanding notification per source; later completions wait, status remains stable until RETI. A completed command/tag stays reserved until explicit take after IRQ return. Faulted ISR retains completion and active IRQ. No automatic discard, no fabricated recovery.
- Successful CPU instructions can advance scheduler by configured abstract ticks_per_instruction (default 1); entry transitions and traps do not advance. Explicit advance permits peripheral progress while CPU stopped. No timing equivalence to 8051 cycles, seconds or real hardware. Pending IRQ respects IE gates and priorities; no automatic IRQ injection other than explicit completion routes. No firmware-generated ATA requests yet. DMA not attached to this bridge. No physical register semantics, SATA FIS or USB completion inferred.
- In-memory joint snapshot CPU/bus/IRQ + scheduler/media + notification ownership, retired set and event log. Checks joint invariants and rolls back if component restore rejects; trusted in-process state only, FileMedia joint restore refused. Exclusive ownership required; direct mutations of components outside lab not supported.

## Original W2 event experiments
Both original W2 bank views (flat mapping). Explicit fixture assignment p0 -> vector 0013 / XDATA 7000 and IE bit2; p1 -> vector 003B / XDATA 5004..5006 and IE bit3; not discovered physical routing. Original interrupted PC begins CF3E, synthetic SP=6F, IE=8C. CPU executes original instruction before automatic notification; all ATA commands submitted by harness. All status bytes read-only to CPU. Eight cases (four per bank), identical across banks, replayed from joint snapshot.

| Case (per bank) | CPU transitions | Actual RETI | Result |
|---|---:|---:|---|
| parallel-success | 74 | 3 | p0 FUA write + FLUSH, p1 read, correct data; two same-source notifications delivered separately; actual RETI PCs 7447,7447,6F1E |
| ata-error | 18 | 0 | real virtual UNC preserved, original ISR stops CPU 73B7 / XDATA 7018 read |
| timeout | 18 | 0 | no ATA status, no write, original ISR stops CPU DEB9 / XDATA 7008 write |
| port1-error | 24 | 0 | UNC preserved, original ISR stops CPU 6E83 / XDATA 5006 write (denied) |

Failure fixtures retain original active IRQ and result, take rejected. Explicit peripheral advance after CPU trap allows the other port's FUA write to finish, leaves its notification pending; this is model-level isolation, not proof original firmware completes recovery or serves the second port. No skipped instructions or fake acknowledgment. First test harness gave healthy latency=timeout=100, so deadline correctly won; fixed healthy timeout=200, not scheduler. Full repeated result SHA256 245532171cfe436e27f6c96ec3f3c0466719da8b3ebe997219266e50cf4bdff2.

## Original W1 data processing
W01 Phase22B.2 independent reference jm_smart22.c blob 16241efeaaec7b51afd9311a4117b85dc34392d3 fetched separately and hash verified, compiled GCC host C unmodified. Virtual AtaDevice returns synthetic IDENTIFY or SMART READ DATA; harness copies the 512-byte result into explicitly mapped candidate XDATA D000..D1FF, deliberately corrupts checksum byte. No actual firmware DMA producer or full SMART dispatch. Original W1 bank0 entry 34F3 (IDENTIFY, writes A5 to D1FE) and 3522 (SMART checksum), breakpoint 354A. 16 device configurations (HDD/SSD, 16 or 2^32 sectors, cache on/off, TRIM on/off) x 2 entry points = 32 comparisons. Exact 511 sequential reads D000..D1FE, exact result writes D1FF (plus IDENTIFY signature), full output bytes and independent C checksum agree, all sums zero modulo 256. 302992 original instructions excluding replay; all cases replayed from snapshot. This is data processing by original firmware, not proof of actual payload provenance or SMART health. Full repeated result SHA256 6acd59addb1cc7d553c8b6dfb16ec54c2bda35d781b320f9caf24d8968181194.

## Reproduction
```sh
python3 -m emulator.tools.build --test
python3 -m emulator.tools.event_probe /owner-local/binaries_only.zip --out /owner-local/events.json
python3 -m emulator.tools.ata_checksum_probe /owner-local/binaries_only.zip --reference /owner-local/jm_smart22.c --out /owner-local/checksum.json
```
Reference is pinned PR14 path research/boot/phase22/jm_smart22.c at 896851c8f3026b7f0f274aaab6e12cfb49d36879. Probe verifies exact blob before compiling. Full build exit0, 87/87 Python (90.786s) and 574301 C checks. Six new synthetic tests: atomic injection, IE gating, notification order and non-overwrite, failure status preserved even when synthetic ISR returns, timeout independent other port, joint snapshot/active IRQ replay and route validation. Both original probes exit0 and repeat byte-identical; final shell hash command used unsupported brace expansion, separately verified SHA256 and repeat equality with Python. No C changes, sanitizer/Ghidra/uCsim not rerun. No full boot, complete S01-S18 or physical tests.

Tested blobs: hardware/bus.py e1e9f93932b5af30e65e65329d8999accd6a0be9; hardware/events.py 08ce1877fb9bc38487d6ad71a27e8d91cf4bd8d1; tests/test_events.py c50e7917adb72db06e371ebd91626bcb99acb5b4; tools/event_probe.py a7ad615d4ff74605232e0f38be70acd7a0f87b8f; tools/ata_checksum_probe.py 020f922e3c113bf298cdeb4e26e75c9ecbd6409f. Exact Git tree verified. Outputs contain only synthetic event/data summaries, PC/address evidence, and hashes, no raw original binaries/listings.

## Next
E4B: SATA taskfile/FIS boundary and actual command producer, DMA linkage, evidence-bound event/ack registers; consider W1 174F/88BE/30F5 actual SMART dispatch and D000 payload provenance, without pretending C-projection tails are complete. E4A E8/W1 first stores and physical reset/ROM still open. Need W01/Ghidra provenance for 7018,7008,5006 and source mapping. No release, merge, CI, root governance, archive, hardware or firmware changes. Revert bounded E4B commits to roll back.
