# W04 — FLUSH gating, cache reporting, and FUA flag (F04–F06)

Date 2026-12-01. Issue #4. Baseline 105.1.0.7 SHA-256 6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f. Base commit db5264c15f0b27717d10fb68461862c2f5b2a668. Evidence A = exact bytes / bounded execution, B = interpretation. No hardware run. No patch generated.

## F05 — correction to audit 0.1 and completion gate

The original report §6 says DDA4 selects DF45 when bit 10 is active. The actual condition is the inverse. CPU 0xDDA4 (Flash bank0 0x1DDA4, bank1 0x3DDA4):
```
DDA4 20 10 06 JB 0x10,0xDDAD
DDA7 75 54 DF MOV 0x54,#0xDF
DDAA 75 55 45 MOV 0x55,#0x45
DDAD 22       RET
```
With bit 10 set, callback 54:55 remains DDA4. With bit 10 clear, it becomes DF45. Both cases executed against baseline bytes. The SCSI dispatcher 48EE routes 35/91 to 49AA/49AF, then C8B6/C8DA. Both set bit 10, copy IRAM[43] into XRAM[3513], set callback 6C:6D=D349 and state 46=0B. D349 forms ATA EA, then DD9A/C27D. C27D copies taskfile to 6300, sets port from 3513 and 6313=27, then D724. DD9A assigns B8D0. State 0B goes 5DED→5E79→DDA4. D883→DE37 clears bit 10 only when queue count IRAM[45] is zero; otherwise BE70 dispatches next queued callback. Error handler CBAD also clears bit 10, records flags and changes callback. This is an explicit software wait gate, not evidence that the controller ignores FLUSH.

B8D0 exact bytes at key sites: B8D4 30 E0 1C; B8DE 54 E1; B8E1 BF 40 07; B8E4 75 6C D8 75 6D 83; B8F7 70 0D; B900 75 6C CB 75 6D AD. CPU 0xB8D0–0xB906 (Flash 0x1B8D0/0x3B8D0) reads XRAM[7098] bit 0; when set invokes CC8E, then tests status at 343A. If (status & E1)==40, schedules D883. Other statuses schedule CBAD and OR 40 into 3414. If 7098 bit 0 clear, 7E2D nonzero leaves callback waiting, zero ORs 20 into 3414 and schedules CBAD. CC8E copies 16 bytes 6300→342C, copies 6312→343C, calls D3CD/D724. These are software operations; meaning of event latch 7098, counter 7E2D, and physical FIS ordering still needs hardware evidence. In bounded tests CC8E is deliberately stubbed; status is injected.

DF45 jumps to D16B. D16B reads IRAM[42]; if zero, calls CCAC with R7=0; otherwise skips it. CCAC writes R7 to per-LUN XRAM[3488+40] for LUN<15, and when R7 != 0 sets IRAM[41]=3, [42]=1. D16B then DC01 resets 46/3456/3508 and clears bits 14/11/16. This is a candidate completion/status path, not yet proof that USB GOOD cannot be emitted early or an error cannot be overwritten by a reset. Trace actual BOT CSW/UASP response and callback scheduler next. Do not patch FLUSH based on previous conjecture.

## F04 — cache enable alone is insufficient to fix policy

D042–D05B forms EF/02 at D048/D04C and schedules DD9A. Exact operand D04D is 02 (Flash 0x1D04D/0x3D04D). Initialization queue callers 5D17/5DA8 explicitly load D042 into R6:R7 and call BE41, next to IDENTIFY C452 and SMART C922. A blanket replacement 02→82 may affect all drives and is only a candidate, not an accepted patch.

Additional path: SCSI 1A/5A dispatch to 292F, 15/55 to 31D5. 292F branches at 29CD using XRAM[3457] == LUN IRAM[40]. For page 08, special branch 29CF reaches 2B87 (error); other branch 2A2D reaches 2A52, calls DC0D (LUN<IRAM[44] and bit0F), then 69A8 if carry. The all-pages path can also call 69A8. Verified direct page-08 dispatch for all four PC bits in both branches, stopping before gate or error. Do not conclude page 08 is globally unsupported.

Caching mode-page template CPU C3EA: `88 12 10 00 ff ff 00 00 ff ff ff ff 00 ff 00 00 00 00 00 00`. 69A8 copies from this template through AB1C; 6A09 reads XRAM[4C75] for one branch, 6A22/6A3B read 4E04 for others; 6A41–6A51 OR 04 into byte 2 of emitted page. These are consistent with WCE being a software-reported bit, not a direct query to ATA. MODE SELECT parsing 09D9–0A29 checks length, reads page byte 2 bit 2 at 0A0F and stores inverted bit at 4C5B (0A18–0A1C). 3A50–3A57 copies 4C5B→4C75; 3A8B–3A94 copies 4C5B→4E04/4E05, conditional on surrounding path. 8B4D–8B54 copies 4E04→4C75. Need trace full persistence, real cache feature command and per-LUN mapping. No proof that WCE is presently false when ATA cache is disabled, or that OS writes through correctly in every mode. A patch must keep advertised WCE coherent with successful ATA SET FEATURES and not silently enable cache after reset. Check both direct ATA passthrough and MODE SELECT. Test against HDD and SSD, unsupported feature and timeout.

## F06 — FUA candidate flag

CPU 944A called at 79ED and 7B18; 79E0–79EA copies two bytes from 790F into 35DF, giving contextual evidence 35DF/35E0 contain opcode/CDB byte 1. 9487–9492 special-case opcodes 08/0A; 94A7–94BC inspects IRAM[48] bit6. If set, clears bit02, reads XRAM[35E0], sets bit19 only if CDB byte1 bit3 is set. Otherwise sets bit02. Exact bytes at 94AE–94B6: 90 35 E0 E0 30 E3 06 D2 19. Four bounded cases with initially clear flags confirm bit19 set iff mode bit6 and byte1 bit3. This is consistent with recognizing FUA for relevant commands; it is **not proof** of conversion to ATA FUA or equivalent FLUSH. Need locate consumers of bit19, including byte-level bitfield access and hardware descriptor copy, initialization/clear across commands, NCQ and error handling. Do not change flags or advertise FUA on this basis.

## Reproduction

`python research/write/probe.py /path/to/binaries_only.zip` (Python 3.13.5). Uses two matching dumps and exact baseline SHA. 1044 cases passed locally, exit 0: 6 cross-bank code spans, 1024 combinations of ready flag, timer class and status byte, 2 gate cases, 8 mode-page dispatch cases, 4 flag cases. Test harness executes a bounded subset of original machine instructions using synthetic RAM; CC8E stubbed, no interrupt, SATA, USB, power, actual storage or time model. No claim of 1044 hardware tests. First exploratory assertion about page-08 dispatch failed because the ordinary-LUN branch reaches 2A52 rather than rejection; corrected after inspecting the actual code. No firmware change.

## Readiness

Offline candidate for F01 remains possible; for F04 a one-byte candidate exists but WCE/init/reset behavior unresolved. F05 has a wait gate, so no established FLUSH bug to fix. F06 recognition candidate but end-to-end durability unresolved. No changes proposed to working hardware. Production release gates G1–G6 not met; external programmer backup, isolated sacrificial disks and hardware validation still required. W05 can use bit10/callback gate as starting point, not established physical reset behavior.
