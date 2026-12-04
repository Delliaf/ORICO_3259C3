# Phase 24O — original W2 secondary descriptor into port-specific command staging

W01 Issue #1 PR14; previous technical commit fb495881e391e7ed44d695e0c961a043727674fb (24N). Tested exact original two matching 512-KiB owner-local backups, SHA256 6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f; exact generated W2 lift SHA256 449ae6201bf410cf23d4a6ededb790dd42b226457834a3faf4ad3f478364a463. No original/ROM images or generated original C uploaded. Existing branch and DIAG ownership preserved.

## Findings: CODE 0x673B -> 0x67B5 -> 0x67D8

Prior 24N original 673B IRAM20 bit2 selects a two-copy XDATA descriptor path, moving four bytes from XDATA4C07..4C0A to XDATA638C..638F first and XDATA6318..631B second. Continue in the SAME original CPU state at 67B5, without re-seeding IRAM/SFR or XDATA. Original bit0 of IRAM20 determines:
- port0 branch to D930: stage XDATA637C..637F = 00 11 00 00, write XDATA007A = 80, write XDATA6387 = 01;
- port1 branch to D93F: stage XDATA637C..637F = 00 58 00 00, write XDATA5051 = 75, write XDATA6387 = 03.
Stop at original PC 0x67D8, immediately BEFORE the following call to D4B3. These are command-staging writes and controller activation requests under synthetic observations. They are NOT evidence of DMA completion, firmware queue acceptance, actual data transfer, external acknowledgment, physical ownership or valid descriptor content.

New separate semantic C `jm_w2_long_submit24.c` exactly models only seven ordered XDATA writes on each path. The original 673B prefix/AB00 copies are preserved in previous 24N source. New `w2_long_submit24_test.py` compares a continuous original 673B->67B5->67D8 path against 24N prefix C and this new C, including both copies, no reset, both views, all four PSW register-bank selections and independent varied source/IE fixtures. 192 connected scenarios (96 port0,96 port1), 20640 actual generated-reference steps,1536 ordered reads/2688 writes; exact order and values, selected IRAM/SFR/stack and PC assertions. Both matching Flash backups produce identical JSON SHA256 bb8565beee567b35a08f6770a7a42e644632af385f5c8300e5a8229131b654cf. Changed port values of XDATA6387 in scratch-only semantic C rejected exit1, then canonical source restored and hash reverified. Local GCC/Python original-reference differential, not independently executing native original machine-code engine.

## Actual target source-only compilation

On permitted persistent Termalin host using lowercase `orico-run --light w01`, exact C blob identity verified. Pinned SDCC 4.5.0 #15242 `-mmcs51 --model-small/large --std-c11 --opt-code-size --nostdinc` with pinned headers, `-c`: both PASS, no diagnostics. Small textual REL2100 bytes SHA256 d7de7f0a62fadc3c7aafd88a99a6937793176f1d6d197848347b9b9692f8c19c; large textual REL2177 bytes SHA256 e6f292966bb937e9917faac9c894d378af7514e77c3136eea0e2dd20d8984bc7. REL text length is not target CODE footprint. No new joint linked runtime, real placement/ABI, IRQ/DMA, hardware or modified firmware.

## Reproduction and follow-up

```sh
python3 research/boot/phase22/w2_long_submit24_test.py /owner-local/phase16 /owner-local/verified_flash.bin
```
Adjacent exact `jm_w2_nested_descriptor24.c` (24N) needed. Exact source SHA 144f8437758ef9e06df6f9565ab9238bd683f95f, test SHA 56a6fc8213ef4e70a212c7468fe1a291e5ea749d, result SHA ed583bd33e187dbc5c86273cf6d777b8431f89a8. Source-only role scratch contains verified tested copy and target RELs. Next trace original 0x67D8 / 0xD4B3 actual request and returned status paths, plus actual owner/IRQ/DMA producer, and source-only joint C composition once new coherent blocks are available. No F03/F05 gate closure, physical operations, image production or release approval.
