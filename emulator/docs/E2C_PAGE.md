# E2c paged MOVX differential — 2026-12-02

Issue #15, PR #16. Parent 68e7f66e12bf948431906601d06f33ab6fe70897; source checkpoint 383d3cfff43c8f5fdcb28ff05c1b861c8a0b5c7a. PR base db5264c15f0b27717d10fb68461862c2f5b2a668; baseline 105.1.0.7 SHA256 6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f. Current main AGENTS blob 619c9bf636c4dd3d06ae2ca2b6f1546baf87fb0b, WORKSTREAMS blob 394a280d790e486bbf1863985281138f84828276. Live W01 PR14 19dd2127c3690e1190c6ceb2d91250a35987278f, Phase17 handoff read; isolated native SDCC mapper and host ABI probe do not prove physical page source. Ghidra PR21 2d52a8a358b285b3ab11bc1b98b138f23e17a5ec; EXTENDED.md blob b24bb9801a2a9d056f1acafa3b042ac4966279da, EXTENDED_TESTS.md blob 82b9618d6b3eab36755604f4e57fa8fb3543de19. Prior ATL workspace missing after toolchain restoration; restored all 33 emulator paths from pinned Git tree and verified blobs into /workspace/orico-lab/e3b-emulator. No shared toolchain changes or restart.

## Implementation
ABI 5; default flat and dual-dptr-experimental still trap E2/E3/F2/F3 as unknown-movx-page. Two explicit opt-in profiles page-a0-hypothesis and page-96-hypothesis use (candidate SFR << 8)|Ri, including selected PSW bank. Only selected candidate SFR newly mapped; no implicit MMIO. Both inherit experimental fixed DPTR pair. Unknown XDATA still traps with actual computed address and direction, CPU/tick unchanged; snapshots cannot cross profiles. Invalid selector remains strict. Candidate page selection is evidence C; synthetic cross-model equivalence is evidence A for tested software, not silicon. Sites W2 5A07/5A30 from PR21 remain untraced without owner-local original.

## Validation
GCC 14.2.0, Python 3.13.5, uCsim 0.8.15, installed Ghidra 12.2 opt-in profiles. 
- python3 -m emulator.tools.build --test: 44/44 Python tests (14.240s), 567644 C checks in 9 groups, exit 0.
- python3 -m emulator.tools.differential: 264/264 PC/A/PSW cases, exit 0.
- python3 -m emulator.tools.ghidra_compare /workspace/orico-lab/toolchains/ghidra_12.2_PUBLIC: 4096 rows per hypothesis, 8192 total PASS, actual executed P-code register and memory results compared to native CPU (PC, A, selected Ri, target and alternate byte). Four pages 00,01,5A,FF, all 256 low offsets, both Ri, both read/write; no firmware bytes. Separate temporary project, 768 MiB heap, one CPU; no installation changes. Test only register bank 0 in P-code; native test also checks bank 3 and unknown address fault. Both models derive from same hypothesis, not independent evidence of silicon.
- C standalone ASan/UBSan command as E2B_CODE, 567644 checks PASS; Python ABI callbacks not sanitizer-instrumented.
- No real-image execution, no real hardware observations, no full ISA or P-code comparison of non-paged instructions in this checkpoint.

Tested blobs: core/cpu.c 7263ca33c415487bb6a9c1593de0e60b853377fc; core/cpu.h bd06e06c389ffe028285e89f74ca04b465cba4ff; core/session.c 7af12c040216cafe18a826d0a542e70530001b9e; runner.py 0953f729f4366b3b96060619ea181111eefddb94; tests/test_page.py e9f7a0f76cdd7cb347c37048e0a21711f840dfe0; tools/PageCompare.java d4fddcc42dc8c267578b38c5d7335103d78ad353; tools/ghidra_compare.py f9f301f8de9f13d6a6404c451de07a4468cb30c8. All verified in atomic Git tree.

Next continue E3 persistent virtual medium and ATA transport; actual page source, ROM and controller mapping remain open. No firmware changes, hardware I/O or merge/release authorization. Revert bounded commit to restore ABI4.
