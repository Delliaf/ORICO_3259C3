# DIAG.2d — firmware-only gate provenance and E8/interrupt-context audit

2026-12-02; parent 2846fb71e9a893a94aa8120e40ce756b2fffb8ba; existing PR14/Issue1, DIAG paths only. Main AGENTS 8bf6af52db5fbd6db86fe2fd512f356d37aad1de, ARTIFACTS fd50dd7b591af24c2d36035196b1064f5dc05f66, WORKSTREAMS ab2e756ad8f23440892f12a266def687b9cb636e read; DIAG handoff and relevant issue comments reviewed. Live PR16 fc689dda5c1cd5aed792ffe8a16d839095659054, PR21 f553e3ce6f9f85df4264b4ed3602fa99621b5d73, PR10 b8bb2d2a9e29bf098c8fa4fffc2466a7049ff8de, PR11 ffd598b49e9a726ac531f6fde65af50de19064f1. No new implementation from those branches consumed; independent Ghidra/E4 replay NOT RUN. Firmware-only; no hardware, ROM commands, TESTEN, patching or board work. Original and other workstreams unchanged.

## A — exact W1 initial gate value

Re-executed original zeroing loops W1b0 A1D1..A1DF and W1b1 22CD..22DB with all four PSW register-bank selectors and four initial gate values. 32 cases, each exactly 8192 ordered zero writes D000..EFFF inclusive (not just final gate), CFFF/F000 unchanged. This establishes E7E4 and D265 zero on these startup paths under ordinary synthetic XDATA and DPTR0, with no interrupts injected. No guarantee about later writers or alternate entry/reset paths.

## A — whole-byte interrupt register and E8 accesses

Revalidated 54,544 instruction boundaries from original W1/W2. Direct-byte A8 writes at W1b0 93C0 = 05, W1b1 1E0C = 05, W2 A964 = A after CLR A at A963. No direct-byte B8 read/write or explicit bitAC/BC operand in the accepted boundaries; combined DIAG2C RX evidence supports output-only software design, not absence of undocumented hardware. Standard IE/IP interpretation is B; byte A8 and bit A8 are distinct (bit A8 is IE.0, not whole-byte write). Under standard interpretation direct initialization does not enable serial interrupt IE.4. No MFG whole-byte scan or unknown ROM claim in this checkpoint.

W2 SFR E8 direct writes: 0031=03; A968=02; D4DF=02; D71E=IRAM6E; D72F=IRAM6F; DC55=02. Reads ADAD (subsequent hex output), D4AC -> IRAM6E and D4C0 -> IRAM6F. No direct E8 operands in recovered W1 rows. Original local W2 002E..003A: if IRAM bit00=1, E8=03 then sets bitAF; if bit00=0, sets bitA8 then bitAF, leaves E8 unchanged. 4096 original fragment cases across all E8 values, both mode bits, eight IE patterns (all combinations bits0/7, other bits all0/all1). No IRQ injection or physical register semantics established.

W2 D49F/D713 and D4B3/D724 are paired save/restore guards. Prior Phase16A independently tested D4B3/D724 in FIS projection; this checkpoint expands to both direct guard pairs, exact E8 range, repeat entry and repeat release. Enter with guard clear: set bit08/0B; save bitA8/AF into bits05/04 or 0A/09, E8 into IRAM6E/6F; call DC55 (E8=02, clear bitA8/AF). Enter with guard set: no new snapshot or state change. Release with guard set: restore bitA8/AF and E8, preserve unrelated IE bits from release time, clear guard. Release again: no change. 4096 scenarios with four original fragment invocations each; no MOVX writes. E8 is not merely a static UART setup value: software uses it as part of transport context save/restore, along with interrupt state. Hardware meaning (interrupt routing, clock, or another selector) remains open; do not modify it as a presumed baud divider. Nested guard ordering and actual IRQ scheduling not modeled.

## A/B — audit of conditional gate and FC03 address domains

Pinned Phase16 all_movx_LOCAL.csv SHA256 2a0e39cd67cfc09ae2671556e8cc9292741280bdcb7c9108ccbd22c5e06a9c1e. All 4318 rows exactly match recovered W1 DPTR MOVX instruction sites (3575 b0, 743 b1; no paged R0/R1 MOVX in this inventory). Reuse conservative DPL/DPH product-domain membership, not new global dataflow or proof that pairs are correlated. No singleton write to either gate or FC03 in these domains. Startup loops themselves appear unresolved in prior domains; separately proven above. Counts:

| View / XDATA | singleton reads | bounded candidate reads | unresolved reads | bounded candidate writes | unresolved writes |
|---|---:|---:|---:|---:|---:|
| b0 E7E4 | 6 | 1 | 147 | 0 | 164 |
| b1 D265 | 6 | 2 | 22 | 9 | 29 |
| b0 FC03 | 8 | 0 | 147 | 2 | 164 |
| b1 FC03 | 2 | 1 | 22 | 0 | 29 |

Unresolved entries overlap across addresses, are upper-bound candidates, not actual observed writes. Prior flow assumptions (DPS and unknown returns) retained; rederivation of Phase16 global model NOT RUN. FC03 bounded candidates b0 184D/5207 require multiple-entry analysis: 51E4 directly calls 184D (also end of local computed-address sequence), 51EC jumps to 5207. A single preceding linear decode is insufficient.

For b1 D265, five of nine bounded write candidates independently excluded on their tested normal loop entries: 0BE8,0CF6,1CB3 write D249..D24E; 189F writes D237..D23A (helper 235C stubbed, assumes ordinary return preserving local loop state); 2555 writes D200..D202. 1280 original loop scenarios, varied incoming selector/counter/value 0..255, all ordered destination addresses checked. Alternate entry and interrupts not excluded. Four remaining bounded candidates 13D6,1915,209A,21DE use helper 140C: actual original code computes DPTR=D200+SFR96, all 256 selector values tested. If selector were 65, DPTR would equal D265. This is a conditional alias, not evidence that 65 occurs in a real context. Local values written at four sites 00,02,00,80 respectively. Need establish selector producer domains and IRQ interleavings before ruling out those writers or naming a runtime logger-disable mechanism. No firmware patch proposed.

## Reproduction and limitations

Owner-local verified Phase16 unified archive SHA256 1858c9636a20f107a8313d41a0ef2d89d6679f7aa39408e93c6211ecd02a3998; baseline ZIP 81c287b77dfb050ee8c3ea184bc5c863466ef1245a30c0f3fc4c08531e87c311, raw 524288-byte SPI 6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f; original W1 inner checks and codec roundtrip, W2 copies equal. Python 3.13.5, original Phase10 VM SHA256 814ff9bf97790a4d59a6b0d961480fb1e86f9b7c89acb8a20df93ce772f94c3e unchanged. From isolated extracted archive:

    python diag2d.py /path/phase16 /path/binaries_only.zip run1_LOCAL.json
    python diag2d.py /path/phase16 /path/binaries_only.zip run2_LOCAL.json
    cmp run1_LOCAL.json run2_LOCAL.json

Two actual runs exit0, byte-identical, 9760 scenarios (32 startup, 4096 guard restore, 4096 mode enable, 256 selector, 1280 loop). Source SHA256 fd6775476bf307bc07b399cec03ba7b172de989e1834cec7ae45962aae9c7c6c, Git blob 9a0766dcd906f30367b7e242a00c15ce8ff70720 verified. Full local result SHA256 3a53e13d4fdcd65e83af55250f714178e38beb771b751f95c28efedb7590895d; local Git hash-object e6d53bc2becfc4504882fa16000a96181ecda95b. RESULTS_DIAG2D.json is sanitized compact summary, not the full generated list. Case counts do not represent program coverage. No physical clock, IRQ timing, full mux, MFG address map, or physical UART proof. Next: context selector provenance, multiple-entry FC03 candidates, W2 7071/mode/clock relation and DIAG.3b argument provenance; firmware-only.
