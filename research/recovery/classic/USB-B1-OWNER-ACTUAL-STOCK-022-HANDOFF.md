# CLASSIC 022 — actual stock ORICO USB VPD B1 confirms false SSD reporting

**Date:** 2026-12-04. **Owner's one populated bay:** Windows PD1, 4TB rotating HDD; second bay empty, not a failed LUN. No live hardware, USB command, firmware modification, or flash execution by CLASSIC in this session. The owner personally ran the read-only command on his Windows 11 ORICO bridge, supplying the exact output.

## New real-hardware evidence

Owner executed:

```powershell
./sg_raw --readonly --request=36 PD1 12 01 B1 00 24 00
```

Actual returned **SCSI Status: Good**, **Received 36 bytes**, first 8 bytes **`00 B1 00 3C 00 01 00 02`**, remaining received bytes zero. This original-hardware capture authenticates the **response supplied by the stock USB bridge** under this exact **36-byte standard SCSI INQUIRY EVPD B1** command.

Byte-level parse, no model conjecture:

| Byte offsets | Hex | Established meaning |
|---|---|---|
| 0 | 00 | Peripheral device type = direct-access disk |
| 1 | B1 | Block Device Characteristics VPD page |
| 2–3 | 00 3C | 60-byte page data; full page 64 bytes with 4-byte header |
| **4–5** | **00 01** | **Nominal medium rotation rate = nonrotating / SSD** |
| 6–7 | 00 02 | Raw following descriptor bytes; not used as RPM or HDD evidence |

Only 36 bytes were requested/returned. The header advertises 64 bytes total, so **the complete page was NOT captured**, and its tail is not attested by this request. The **RPM field is fully captured** and needs no additional bytes. No physical ATA IDENTIFY word217 or two-bay map is proven by this response.

This closes the narrow uncertainty from previous owner `before.zip`: `sg_vpd --page=bdc PD1` exited97 with `invalid VPD response; probably a STANDARD INQUIRY response`, but raw direct B1 INQUIRY with allocation36 **works and returns page-code B1**. Thus it was **incorrect** to assert stock firmware categorically cannot serve VPD B1. The error likely depends on command framing, requested allocation size, tool path or response handling; **its exact origin remains unproven**. In the sg3_utils historical source the "probably STANDARD INQUIRY" diagnostic is a guard if returned byte1 does not match the requested page. That is a diagnostic hint, not proof the first four returned bytes were literally standard INQUIRY for all lengths.

The `before.zip` Windows snapshot already showed **Get-PhysicalDisk.MediaType=SSD**, and the owner confirms the actual PD1 attached device is rotating HDD. **For the currently tested physical state, the USB bridge's real B1 0001 is directly wrong.** We still must not assert Windows uses only B1 rather than other data; direct end-user Windows classification remains a **separate** acceptance condition.

## Independent offline code and negative checks

A new pure-text parser `parse_usb_b1_sgraw.py` extracts and validates raw sg_raw bytes. Its explicit gates require SCSI Good, exact received length, contiguous hex offsets, direct-access B1 page ID, and a valid page-length/rotation field. It **does not call USB or issue commands**. Test input is only the owner-shared 36-byte text, not entire personal disk metadata.

- **Owner real hardware baseline: PASS:** prefix `00b1003c00010002`, full page64, partial received36, rotation `0x0001=non_rotating_ssd`.
- **Negative malformed oracles 4/4 rejected:** non-GOOD SCSI status, wrong page code, inconsistent received length, broken hex offset.
- **Value mutants 3/3 accepted with expected distinct interpretations:** 0000 not reported; 1518 5400RPM; 1C20 7200RPM (these latter two are *hypothetical test values*, **not owner hardware RPM**).
- Source SHA256 `d05d9a8acb3a5323fc79a906e5984381b38b7b0cd13e87364460d7d082605475`; sanitized JSON SHA256 `a28bf8c958be7da7701baa6ef2a59ece4b94e0bcaf30235b43e3e8f57badda5c`. Do not mistake parser tests or VPD mutation tests for actual modified firmware behavior.

## How this affects the first minimal identity-only candidate

Historical exact F01/F02-only experimental profile (not flashed) is built deterministically from the owner stock original with image SHA256 `e46835f9dbc0776f5f86a9dc5b039014429ac87c1c6c9bdc891a36f799a43bf9`. **Current real firmware hardware response conclusively reports B1=0001.** Historical W05/DIAG virtual F01/F02 trace with observed zero RPM cache predicts B1=0000 rotation **not reported** after skipping a false SSD-inference branch; this **does not prove** either the B1 bytes on actual modified silicon or Windows will show `HDD`. Do not advertise current dry-run image as an effective HDD-type fix; host behavior and per-device accepted ATA IDENTIFY word217 producer remain missing.

**Minimal meaningful no-write empirical comparison** is now straightforward *after any independently admitted flash experiment*: the same exact `sg_raw --readonly --request=36 PD1 12 01 B1 00 24 00` and `Get-PhysicalDisk ... MediaType` on a disposable disk; distinguish B1 `0001` (still falsely SSD) vs `0000` (no asserted type) vs correct actual RPM value (proper HDD descriptor) and separate Windows HDD classification. If asked, a full length64 read-only probe `sg_raw --readonly --request=64 PD1 12 01 B1 00 40 00` could assess whether this stock VPD handler accepts full-page allocation; it is **not required to prove byte4–5 of the already acquired page** and does not change flash admission gates.

**Hardware stage status unchanged:** EQ0 paper READY; stock EQ1/EQ2 NOT ADMITTED, modified EQ3 BLOCKED, EQ4 not admitted, EQ5 not run. Four formal F03/F05 AUDIT blockers OPEN, W08 modified export hold OPEN. Owner explicitly asked to stop SPI-backup questions; respect, without claiming verified external programmer restore based only on the owner assertion. No physical/USB work performed by assistant and no flashed firmware binary or new candidate released.

## Exact artifacts

- `research/recovery/classic/parse_usb_b1_sgraw.py`: strict offline decoder, Git blob to be recorded in branch.
- `research/recovery/classic/USB-B1-OWNER-RAW36-RESULT.json`: sanitized owner hardware evidence and bounded offline parser tests.
- This report is the CLASSIC task handoff for W01/W02/GHIDRA/DIAG/LEAD/AUDIT/W08, without transferring path ownership.
