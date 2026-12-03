# E4A — Original W2 XDATA 000F write-source inventory and counterfactual register models

2026-12-04; EMU PR #16 / issue #15, coordinated on issue #17. This report covers a **new original-code region** in the JMicron JMS561U ORICO 3259C3 owner image. The original SPI backup, private Ghidra export and full native execution reports remain on the authorized private EMU server. **No firmware modification, hardware operation, deployment, EQ admission or physical status inference.**

## Why the branch matters

The previous original W2 `7702 → DADF → C746 → 70A1 → B7F2 → DB7B` lab was forced to supply **synthetic** `XDATA 000F.bit4=1` so that original `70A1` could save the callback and select `B7F2`. DIAG.8t independently reported an older hardware read `XDATA 7058=54`, which is a **different register**, sampled in a separate non-atomic context. Neither observation establishes how the physical controller generates `000F.bit4`.

This stage inventories original firmware references to literal `DPTR=000F`, executes all identified **literal constant writers** plus the original sequential `DB7B` writer, and tests two explicitly opposing XDATA register semantics.

## Exact original CODE inventory (both W2 views)

- The exact owner original W2 CODE stream length is 65,520 bytes. The byte-sequence `90 00 0F` (`MOV DPTR,#000F`) occurs at **13** original offsets: `4AFA, 4B0A, 712C, 7144, 7155, 9153, 9166, 97A7, B369, B375, B7F2, B7FC, CE9C`.
- All 13 are **independently marked as instruction starts** in the owner-private Ghidra export, SHA256 `26c6b679c8a9324b2a7d45d05354db1888867d5096b32e6ea7c5b57c5510d05b`, which classifies 29,363 original W2 instruction starts. Native CODE anchors are separately checked for both original logical views.
- Literal target `000F` has 11 original `MOVX` read sites in these immediate sequences: `4AFD, 4B0D, 712F, 7147, 7158, 9156, 9169, B36C, B378, B7F5, B7FF`. Two literal-load sequences start with a write rather than a read: `97A7` and `CE9C`.
- Exact original constant `XDATA000F` **write** instructions (including writes following conditional reads) are:

| Original PC | Source | Exact written byte |
|---|---|---|
| `714D` | `7144` reads `000F` and tests bit0; writes only when set | `01` |
| `916F` | `9166` reads `000F` and tests bit0; writes only when set | `01` |
| `97AC` | `97A7 MOV DPTR,#000F; MOV A,#01; MOVX @DPTR,A` | `01` |
| `CEA1` | `CE9C MOV DPTR,#000F; MOV A,#20; MOVX @DPTR,A` | `20` |
| `DB86` | Original `DB7B` starts with `DPTR=000C`, writes `FF` at `DB80/000C`, `DB82/000D`, `DB84/000E`, then `DB86/000F` | `FF` |

There is **no literal constant write of `10` to XDATA000F among these five examined write paths**. This **is not proof** that the complete firmware, an indirect-DPTR alias, an interrupt, or the physical controller cannot set bit4. The exhaustive statement applies only to the 13 occurrences of the specified literal DPTR-load bytes and the separately pinned `DB7B` incremented-address writer.

## Original 8051 execution under two explicit peripheral hypotheses

New CLI `emulator/tools/w2_status000f_inventory.py` executes the five source sequences on the native ABI15 CPU. The model admits exactly the observed **(original PC, read/write, XDATA address, value)** combinations and rejects all others. The two tested semantics are:

- `ram-mirror`: write at `000F` replaces its previous byte.
- `w1c-counterfactual`: write-one-to-clear, replacing its previous byte with `previous & ~written`.

**Neither model is established as the hardware interpretation.** For example, an original `CEA1` write of `20` starting from synthetic status `11` leaves `20` under RAM-mirror but `11` under the W1C counterfactual. An original `DB86` write of `FF` leaves `FF` under RAM-mirror, but `00` under W1C. This is a demonstrated **model sensitivity**, not a device measurement.

Across both unchanged W2 CODE views, four register banks, four *explicitly chosen* initial status bytes `00,10,11,FF`, five source slices, and the two hypotheses: **320 original-code cases per process**, 320 exact in-process CPU+XDATA replays, **1,536 native retired instructions**, 256 cases with a status write, 64 conditional no-write cases, and 448 distinct original `MOVX` write operations including `DB7B`'s multi-byte writes. Two independent full runs gave byte-identical complete JSON, SHA256 `1dc306b0f90e4eb6e4b26c1a86febd0c265c85a14441f1d90fb0384b333780d5`; normalized case matrix SHA256 `4d1476e6a8b4e41da8ed621d4521b713d87243bf95c8424b7648068f27cc66e5`.

The module's Ghidra verification is optional at execution time for investigators without the owner-private export; when provided, its entire SHA256 and all key original instruction-start markers **must** match the pinned independent export. Without `--pcode`, the result must not claim independent Ghidra instruction-boundary verification.

## Fail-closed validation

Seven new **source-only** Python unittest groups test: original CODE anchor integrity and missing Ghidra instruction boundaries; exact site/address/value gates; native original-format 8051 writes with divergent explicit status semantics; replay of the exact old and new bus states; rejection of forged snapshot history/overlay; cross-profile/initial-status rejection; and no automatic host event injection.

Full existing emulator suite plus new tests: **243/243 Python tests PASS (33.532s)** and unchanged original host CPU **18 C groups / 598,884 step/trap checks PASS**, including 256 opcode classifications. The native CPU ABI15 remains unchanged (host library SHA256 `62635233a9e9c399aab6aef070616a570168d3a9e5dd9db70136cd909c633f13`).

## Reproduce

On an authorized private machine with owner-original ZIP and optionally the independently pinned private Ghidra export:

```sh
python3 -B -m emulator.tools.w2_status000f_inventory <owner-private-original-zip> --pcode <owner-private-W2-pcode.tsv> --out <new-private-file-a>
python3 -B -m emulator.tools.w2_status000f_inventory <owner-private-original-zip> --pcode <owner-private-W2-pcode.tsv> --out <new-private-file-b>
cmp <new-private-file-a> <new-private-file-b>
python3 -B -m unittest discover -s emulator/tests -q
cc -std=c11 -O2 -Wall -Wextra -Werror -pedantic emulator/core/cpu.c emulator/tests/test_cpu.c -o emulator/build/test_cpu && emulator/build/test_cpu
```

The reproducible aggregate is in `docs/results/E4A_W2_STATUS000F_SOURCES.json`; complete original reports are privately stored, not checked into GitHub.

## Next evidence and explicit exclusions

DIAG / W01 / GHIDRA should establish whether physical `XDATA000F` is read-only status, W1C, or another peripheral register model, and identify any **actual hardware bit4 producer**, Ghidra-backed non-literal aliases, as well as natural original reset/ISR/foreground ingress to `7702`, `7CCF`, `4A48` and the provenance of the saved callback storage `3422/3423`. The current original-machine-code cases explicitly choose entries and initial status bytes; they are **not** autonomous W1/W2, USB/UASP, SATA, UART or power-state interactions. Previous AUDIT/INT and F03/F05/G0–G6/EQ physical/release blockers stay open.
