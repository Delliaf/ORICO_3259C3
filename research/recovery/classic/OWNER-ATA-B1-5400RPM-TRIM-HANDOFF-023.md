# CLASSIC 023 — physical TRIM-capable HDD: ATA 5400RPM vs SCSI false SSD

Date: 2026-12-04; scope: first minimal HDD identity-only firmware experiment; stock ORICO 3259C3, one occupied bay (PD1), other bay empty. Source is the owner's **actual** Windows `smartctl 7.5 -i -d sat /dev/pd1` stdout and earlier owner actual `sg_raw --readonly --request=36 PD1 12 01 B1 00 24 00` stdout. No serial number, WWN, unique ID or full private disk inquiry was copied into this repository.

## New real-hardware finding

The owner-provided smartctl record reads, exactly for the connected selected device:

- Device model: **WDC WD40EFAX-68JH4N1**, Western Digital Red SMR.
- Capacity: **4,000,787,030,016 bytes** (4TB), matching earlier ORICO `PD1` Windows USB capture.
- **Rotation Rate: 5400 rpm**.
- **TRIM Command: Available, deterministic, zeroed**.
- SAT pass-through `smartctl -i -d sat` returned a valid normal report. This demonstrates that the same USB bridge exposes information consistent with an ATA IDENTIFY-derived rotating-media speed. The raw 512-byte ATA IDENTIFY block and exact original word217 bytes were **not** separately captured; don't claim actual Windows/bridge runtime XDATA Word217 producer is proven.

The same owner's prior direct raw stock SCSI INQUIRY EVPD B1 reports `00 B1 00 3C 00 01 00 02` (SCSI GOOD, 36 bytes returned of advertised64; bytes4–5 = **0001**, incorrectly nonrotating / SSD), and Windows `Get-PhysicalDisk.MediaType = SSD` had also been observed on the ORICO disk. Distinct real-world observations, not an atomic capture. Device serial and WWN deliberately omitted.

**Concrete conflict:** actual RPM **5400 decimal = `0x1518`**, hence a correct SCSI B1 nominal-rotation field for this **specific** HDD is **big-endian bytes `15 18`**. Original actual B1 field is **`00 01`**. This disk also has **TRIM=Available**. Therefore the inference `TRIM-capable => SSD/nonrotating` is materially false on an owner-supplied physical device, not merely a synthetic adversarial test case. This is strong evidence for the design flaw in stock F01. It does **not** by itself prove stock code's internal exact branch state was the producer of the live 0001 output; alternate sources could contribute.

## Verification against exact original W2 CODE

New [source-only original + expectation qualifier](qualify_owner_ata_b1_contract.py) loaded the immutable owner source ZIP in private CLASSIC lab via W08 builder and checked original SHA256 `6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f`. Both W2 payloads retain exact CODE anchors:

| W2 PC | Original bytes | Scoped meaning |
|---|---|---|
| 20AD | `60 08` | Original conditional transition after TRIM-related state |
| 20B7 | `E5 40` | Original per-command logical-index read |
| 20D2 | `90 4C 02` | Reads second RPM-cache pair |
| 20DA | `90 4C 00` | Reads first RPM-cache pair |

**8/8 original CODE anchor checks PASS** across both W2 banks. Independently checked **18/18 specification-only** combinations of nine ATA rotation values (0,1,2,0x0400,0x0401,5400,7200,0xFFFE,0xFFFF) and both TRIM booleans. Semantics: 0 not reported, 1 nonrotating, 0x401..0xFFFE nominal RPM; never treat reserved values as valid speed. For 5400, target B1 bytes `1518` irrespective of TRIM availability. This is a **pure semantic fixture**, not a new patched original firmware replay and not a proof of a real RPM cache producer.

Source SHA256 `247517111a408b28ae81d9c24d5fe864f4efd5dc0ef1b7104c87dd8c5b52ca58`, output JSON SHA256 `ded7a4a39e6452bc83be52b959789dfca8c90edd277b99f52b1f1a7a11a8dfa6`, original anchors SHA256 `4c913a7bbb9f476f8966b8547cdc33cd5a9b65adfb1ba05f618d985a13b4d0a6`.

## Impact on experimental flash scope

**F01/F02 identity-only** manifest is exactly reproducible, SHA256 `e46835f9dbc0776f5f86a9dc5b039014429ac87c1c6c9bdc891a36f799a43bf9`, but previous bounded replay on selected zero original RPM cache predicts B1 `0000` (*rotation not reported*) rather than positive owner HDD `1518`. Neither actual modified B1 nor Windows HDD classification has been measured. Therefore EXP01 is NOT a complete acceptance solution for owner's explicit **"Windows must report HDD, not SSD"** requirement.

**Needed bounded new functionality**, not merely more test cycles: at the accepted **per-physical-port** ATA IDENTIFY completion, safely map *fresh* word217/validity context to RPM metadata consumed by the B1 preparation path; preserve ATA encoding and convert correctly to SCSI big-endian output. Prove initialization / absent second bay / bay reversal / SSD Word217=1 / unknown and reserved values / hot-unplug or retry / no retained stale RPM; don't override Word217 with a constant 5400 for all disks; don't conflate TRIM with spindle type or alter UNMAP capabilities. Reuse F01/F02 only as independently reviewed minimal identity scope, **not** No Auto Standby, R1/R2 or unrelated recovery edits. Actual producer location and valid CODE placement remain open.

A future **separately qualified** device trial, if admitted, can test the same original owner baseline read-only SCSI B1 `sg_raw --readonly --request=36 PD1 12 01 B1 00 24 00` and Windows `Get-PhysicalDisk | Select FriendlyName,BusType,MediaType,Size` (recheck physical PDn after reconnection). Successful criterion: real 5400RPM HDD's VPD B1 `15 18` and Windows MediaType `HDD`. F01/F02 yielding `00 00` alone is not full user acceptance.

**No physical operations, no additional USB requests, no binary export, no modified image built in this checkpoint**, no claim external stock recoverability. ADR-0004 EQ0 paper READY; stock EQ1/EQ2 NOT ADMITTED; modified EQ3 BLOCKED; W08 modified export hold and four AUDIT F03/F05 formal blockers still OPEN. Owner asks not to revisit SPI backup questions: honor that preference. LEAD/DIAG/AUDIT handle independently scoped stage decisions; W01/GHIDRA/EMU and builder W08 can consume the concrete physical RPM/TRIM counterexample.
