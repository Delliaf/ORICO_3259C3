# Phase 24P — original D4B3 first-entry interrupt state gate after 67D8

W01 Issue #1 PR14; previous O technical625e247bdcf441b258a025c5f84a107610def964 and metadata a03988a1ffd5399787e5fec006d058fcc8221525. Current branch parent a03988a1ffd5399787e5fec006d058fcc8221525 includes both N/O, all DIAG-only intervening changes preserved. Verified both original owner-local 512KiB baseline copies SHA256 6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f and generated reference W2 lift SHA256449ae6201bf410cf23d4a6ededb790dd42b226457834a3faf4ad3f478364a463. No original/private archive transferred.

## Exact disambiguation of D4B3

After same-CPU original 673B->67B5->67D8 command-staging sequence (previous 24N/O), 67D8 CALL D4B3 pushes return 67DB. The original D4B3 routine tests IRAM bit0x0B (IRAM21 bit3):
- If the latch is already set, it branches directly to **D4C6 RET** and returns to code67DB. **No XDATA read/write** occurs within this invocation, and the previous command-staging state remains.
- If the latch is clear, sets bit0x0B, copies IE bit0 into IRAM bit0x0A (IRAM21 bit2), IE bit7/EA into IRAM bit0x09 (IRAM21 bit1), saves direct SFR E8 to IRAM6F, and **calls DC55** at D4C3. This witness stops immediately at the entry PC DC55 before executing its body. Two stacked return PCs are observed; no IRQ or actual reset semantics inferred.

**Important correction to code reading:** D4C7..D4DA repeated XDATA632C/632F writes constitute a separate subsequent routine, not the D4B3 call at67D8. Neither bounded D4B3 path writes XDATA; incorrectly appending those writes to a unified D4B3 semantic model would be wrong.

The current test explicitly injects latch bit0x0B at the 67D8 boundary to cover both cases; it does not demonstrate which case naturally occurs after real reset, command reception or IRQ. All tests are original-reference synthetic-state qualification, not independent original native engine or hardware behavior.

## Validation

New isolated semantic C `jm_w2_d4b3_gate24.c` and connected original-reference test `w2_d4b3_gate24_test.py` (reuse exact source-only 24N/O dependencies). 256 connected sessions:128 already-latched returns to67DB,128 first-entry stops at DC55; both W2 views, four register banks, all four IE values0/01/80/81, two port branches and two descriptor source seeds. 29056 translated instruction steps including preceding673B/67B5. New D4B3 prefix has 0 ordered XDATA reads/writes. Both matching backups exact JSON SHA256 cceaf48bef39da534885368d8a0e0aff2c49bd2a3b4fbc29cfa40740d9f038eb. Negative inversion of saved EA bit rejected exit1; canonical source restored exact blob before publication. Test also checks stack (first-entry +4 bytes, latched unchanged), IRAM latch and saved interrupt flags/E8, PC boundary, no missing observations.

Pinned SDCC4.5.0 #15242 on assigned persistent `orico-run --light w01` actual exact source individual compile PASS: small textual REL2500 bytes SHA256637c2b93c39544433fa379e9a27950d457ed2daaaab918b1bf7983da935df022, large textual REL2482 SHA25668036077187d8c30755b76a65cdf37a7d27a077720cdd771566905c288567938. No linked execution, real target ABI/IRQ/DMA/hardware, firmware or release.

Reproduce owner-local:
```sh
python3 research/boot/phase22/w2_d4b3_gate24_test.py /owner-local/phase16 /owner-local/verified_flash.bin
```
Adjacent semantic sources jm_w2_nested_descriptor24.c and jm_w2_long_submit24.c (24N/O), original generated lift local only. Next follow DC55 on first-entry path under bounded explicit observations, trace actual code D4C7 caller separately, validate natural origin of bit0x0B and actual ownership/IRQ/settlement. F03/F05 and full release gates remain open.
