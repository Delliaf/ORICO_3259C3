# CLASSIC 025 — FW Update Utility 1.19.17.6 rejects valid ORICO SPI image as CLONE firmware

**2026-12-04**. User attempted to flash privately assembled EXP01 identity-only 512KiB firmware and reported exact Windows GUI failure:

```
Firmware Error
Error: The selected firmware file appears to be CLONE product
firmware. Please check the firmware file.
```

**Outcome of exact vendor tool static investigation: ROOT CAUSE FOR THIS ERROR IS NOW VERIFIED.**

## Original owner-supplied updater EXE/DLL

From authenticated GitHub `resources/intake-20261202` owner retained third-party archive (not main branch) the **exact** `FwUpdateTool_v1_19_17_6.zip` was fetched into CLASSIC private scratch and verified SHA256 `000d8bc3d8299a3a9569e6b1f25a16d632494646680819492ece6e09d3227c4b`. ZIP test PASS, no executables run.

- GUI `FwUpdateTool_v1_19_17_6.exe`, SHA256 `1b35ac4362b83debc7892702ca3183264811248a04d774d21c0680de7e51bfd6`.
- `JMFWUpdateDll.dll`, SHA256 `667b4c24788f397b354bfc6b51dd78a65b39033f3003392962cbdf9e4f3f40d3`.
- `FwUpdateTool.ini` includes **`[Clone Product Setting]` and `CloneProduct=0`**. The GUI binary directly names/imports `JM_SetCloneProduct`, `JM_FWUpdateProgramming`, and `JM_56x_Clone_FWUpdateProgramming`.
- DLL export `JM_SetCloneProduct` at VA `10004740` writes its 8-bit argument to `0x1009A912`; several host-control helper paths read this global byte and branch on zero/nonzero. This is a **host updater** mode setting, not changing device project ID or a disk sector.
- DLL export standard `JM_FWUpdateProgramming` at VA `10014440`, special `JM_56x_Clone_FWUpdateProgramming` at VA `10015280`, latter calls clone worker `10013D00`.
- **Standard updater guard** at VA `10011E68..10011EDB` constructs big-endian uint32 from file buffer offsets `0x1FFFC..1FFFF` and `0x3FFFC..3FFFF`, then VA `10011EBE: CMP ECX,EDX; VA10011EC0 JE 10011EDB`. If unequal, pushes *EXACT* user's error string at `0x1003A7A0` and title `Firmware Error`, then returns via failure path. This is the **normal path**; inequality is rejected as CLONE format.
- **CLONE updater guard** at VA `100140A4..10014148` compares the same two big-endian uint32 words; `VA100140D4: CMP EAX,ECX; VA100140D6 JNE 10014148`. If equal, shows the opposite string `Error: The selected firmware file doesn't appear to be CLONE product firmware. Please check the firmware file.` at `0x1003AC00` and fails. Thus for **this exact gate**, inequality is the CLONE-accepted condition.
- PE raw file-to-VA mapping: DLL `.text` VA `0x10001000`, file offset `0x400`, and read-only verifier checks opcode signatures at both guard branches and both original error strings. DLL is an analyzed Windows PE binary; the actual user's running process and version's settings were **not** traced, so external on-device acceptance and correct chip/flash operation are not established.

## Original vs our experimental binary: deterministic classifier

| Firmware | Size | BE32 @0x1FFFC | BE32 @0x3FFFC | Ordinary reject guard | CLONE reject guard |
|---|---:|---|---|---|---|
| Owner original ORICO | 524288 B | `28E8D2E7` | `D4CF9AB1` | **rejected** | **not rejected by this one check** |
| EXP01 F01/F02 | 524288 B | `D80833C3` | `242F7B95` | **rejected** | **not rejected by this one check** |

Project header first `0x200` bytes unchanged, including internal identity `0565/JMS565`, across owner original and candidate. The original source itself has *unequal* footer CRC words and thus ordinary updater rejects **even the unmodified stock SPI content**. This categorically disproves "the F01/F02 edit broke the file and caused this particular CLONE error." The two CRC words **must not be equalized by hand**: they are genuine independent integrity data, each validated by our packer; fake equality would invalidate image and may brick the bridge.

A source-only exact read-only verifier `qualify_fwupdate_clone_gate.py` pins EXE, DLL, owner full SPI and EXP01 hashes, checks INI, both error strings, bytecode signatures and two complete images. Verification report `FWUPDATE-119176-CLONE-GATE-RESULT.json`; source only and JSON contain no vendor binary and no user serial.

## Correct host-side direction; NOT a flashing authorization

`FwUpdateTool.ini` in the same folder as EXE can be backed up and only `[Clone Product Setting]/CloneProduct=0` changed to `CloneProduct=1`; exit/restart GUI to load INI. The new value selects CLONE-specific software behavior in the exact tool family (conditional host routines use the flag) and is appropriate to **investigate compatibility**, not permission to start hardware write. The original `FwUpdateTool.ini` may have other owner-specific changes; only flip that one line. The user's file **must not be modified**, and all identical-CRC "conversion" ideas are invalid.

Even if the CLONE guard passes, **later host validations, image container size/format, project ID, active bank and configuration preservation, and actual physical update/rollback are UNPROVEN**. Our 512KiB file is an exact **full SPI image**, not proven suitable for this vendor updater's runtime flashing protocol. The backend may use only the first 0x40000 or preserve customized setting; do not make unsupported promises that CloneProduct=1 will safely flash. Switching mode in INI does not itself write USB; **clicking Run/Update may immediately erase/write**. Under ADR0004 owner physical qualification EQ1/EQ2 not admitted and modified EQ3 blocked; four formal AUDIT F03/F05 findings and W08 modified export hold OPEN. Owner explicitly asked not to be re-questioned about SPI backup; respect. No user hardware commands or hardware flashing happened in the CLASSIC investigation.

## Pending high-priority vendor host contract

W01 (FW tool static lineage) and W08 (output/format) should reproduce pinned exact guard and separately validate `CloneProduct=1` GUI dispatch, **whether 512KiB full SPI image vs expected firmware package is correct**, preservation of board identity/config and stage requirements; distinguish format gate acceptance from physical operational qualification. No broad blocker waiver. The user's actual HDD target still needs positive B1 RPM 0x1518 and Win11 HDD; EXP01 may only change false SSD to unknown.

Relevant external background (corroborating why CLONE means offline disk-copy device mode, not counterfeit): official JMicron JMS561U product description https://www.jmicron.com/products/list and independently documented 1.19.17.6 JMS561U internal project ID mismatch risk https://integer13.wordpress.com/2026/01/27/ ; external cases are not evidence of this exact binary behavior, which is independently proven above.
