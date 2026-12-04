# W01-DIAG.2a handoff

Continue PR #14 / research/W01-mptool-deep, only research/boot/diag. DIAG.1 preserved at bc3a891a8524bd00ceba35ab2dc2c815bc871f17. See REPORT_DIAG2A.md, diag2a.py, RESULTS_DIAG2A.json. Owner-local inputs recovered; exact original SPI SHA256 and Phase16 archive hash checked, both W1 checks/roundtrip and equal W2; 54,544 instruction boundaries inspected, 18,712 local CPU-fragment cases PASS twice. Source/result verified exact Git blobs. W2 BB21 switch condition bit00, 7071 and optional 7203 write, ASCII2/3 reproduced; MFG ROM0 E8=0 vs ROM1 E8=2, MFG IE=0 vs W2 IE=4. W1 TL1 preserved. No RX direct-byte SFR99 read in validated target code rows; 93AF is interior of LCALL A999, W2 0023->DF52 RETI. No exhaustive ROM/MFG receiver conclusion. Physical baud/clock, FC03, pinmux, gate nonliteral writers and actual mode bit provenance unresolved.

DIAG.2b recovery completed: unmodified diag_uart.py replayed twice, 7,891 cases PASS and byte-identical to original DIAG.1 result, SHA256 9a418459ff39e2146a0b8262dcb57e637e94a5f5111f7d5552fc7767e8970f71, Git blob 31b07e9b551c6514ee62bfdccd2e7999af60f270. See RESULTS_DIAG1_RECOVERED.json and RECOVERY_DIAG1.md. Old summary retained. Next DIAG.2c: separate corrected logger root/caller index. Trace FC03 and W2 E8/7071 through donor boot and mode transitions, indirect gate producers, serial IRQ whole IE/IP writes and MFG mapping/receive. Use independent emulator/Ghidra handoff; do not stop their sandboxes. Follow DIAG.3–8 thereafter. No hardware experiments, proprietary uploads, other paths, forced updates, or Classic patch. No change to main reconstruction handoff or phase22 files.

## DIAG.2c — completed offline RX and pad checkpoint

See REPORT_DIAG2C.md, diag2c.py and RESULTS_DIAG2C.json. 505181 offsets across nine views; 65536 synthetic operand checks and 1024 original pad fragment executions PASS twice, identical outputs. All 19 raw SFR99 read candidates plus three RI/ES/PS bit candidates in original target are instruction interiors. All six MFG blobs have zero such candidates at any offset. AD93/279D clear the same FA0F/FA0E configured by 0006, no direct callers in recovered instruction rows; runtime deconfiguration and actual pin mapping not established. Official JMS561U QFN76 pin diagram verified (UAO pin1/UAI pin3/TESTEN pin67), target board and IO levels unknown. No interactive UART debug/step/halt capability proven. Next DIAG.2d: clock, mux, deconfiguration and whole IE/IP provenance; corrected logger graph pending. No hardware experiments or changes to other paths. Preserve existing safety boundaries.

## DIAG.3a — offline log decoder

See REPORT_DIAG3A.md, uart_catalog.py, test_uart_catalog.py and RESULTS_DIAG3A.json. Verified original SPI/Phase16 input, 765 direct transfers, 243 conservative adjacent literal sites, 202 distinct strings, 1217 offline tests PASS twice. Source/result Git blobs matched local. Full catalog regenerated locally; do not commit it or raw captures. Decoder retains multiple candidates and byte intervals; no electrical decoding, COM access, timing/causal or dynamic-argument proof. Shared passive bench contract proposed, actual UART access requires board identification, IO voltage, measured timing and separate owner-approved isolated test. DIAG.2d clock/mux unresolved and remains next alongside DIAG.3b dynamic pointer/context recovery. No hardware operations or Classic patch.

## DIAG.2d — firmware-only gate and context checkpoint

See REPORT_DIAG2D.md, diag2d.py, RESULTS_DIAG2D.json. 9760 original-fragment scenarios PASS twice, full local JSON SHA256 3a53e13d4fdcd65e83af55250f714178e38beb771b751f95c28efedb7590895d. Startup loops exactly clear D000..EFFF; E8 part of W2 guarded interrupt-context save/restore (D49F/D713 and D4B3/D724) and mode 002E; not proven baud divider. Reused conditional Phase16 DPTR domains: gate E7E4 164 unresolved writes incl startup, D265 29 unresolved + nine bounded, five excluded on tested normal loop entries; four depend on 140C D200+SFR96. Selector65 would alias gate, actual reachability unknown. FC03 no singleton writes, two bounded b0 candidate sites 184D/5207 with alternate direct entries. Next trace SFR96 producers and FC03 multiple-entry dataflow, W2 7071 clock/mode path, diagnostic argument provenance. Firmware-only: no hardware, patch, other directories or original image changes. Full local JSON regenerated, sanitized summary in Git.

## DIAG.2e — UART mode and donor differential

See REPORT_DIAG2E.md, diag2e.py, RESULTS_DIAG2E.json. 140032 original-fragment scenarios PASS twice, identical full result; exact source/result blobs verified. W2 00C4 configuration selection proves bit00=1 SS descriptor (1024-byte bulk, SS companions), bit00=0 HS/FS (512/64); independently BB21 selects F2/7071=0/ASCII3 vs F9/7071=2/ASCII2. All eight donor W2 init/switch helpers byte-identical; seven W1 init bodies identical. Five donor mode branches call RET rather than active TX despite retained matching TX helper; stock ORICO calls actual TX. Do not generalize to all donor output. Absolute baud remains unresolved, standard inverse constraints in report; same-baud compensation requires tick ratio 2; no clock register semantics assumed. 30MHz crystal is not timer tick. Continue firmware-only FC03/indirect clock provenance and DIAG.3b; no hardware, patch, other directories, or raw donor upload.

## DIAG.6a — USB register access vs physical UART

See REPORT_DIAG6A.md, diag6a.py, RESULTS_DIAG6A.json. All five normal W2 configurations have one interface number, mass storage BOT/UAS only, no CDC COM. 5632 original-fragment scenarios PASS twice, exact source/result blobs verified: direct UART TX no XDATA writes, W1 01/04 zero-direction reads XDATA via MOVX (not SFR99) under separate synthetic address spaces. Vendor JM_GetRegister ordinal78 -> 1001EA00 -> 1001DED0 uses Windows SCSI_PASS_THROUGH_DIRECT (DF/10 family), corroborated by smartmontools; actual ORICO handler and relationship to W1 management packet NOT established. No UART-over-USB or retained log stream proven. Parallel Phase22A6b files preserved. Continue clock/FC03, USB carrier/DF/10 target matching, safe curated diagnostics; firmware-only. No hardware commands, patch, or independent Ghidra/E4 replay.

## DIAG.6b — original W2 register-read service confirmed

See REPORT_DIAG6B.md, diag6b.py, RESULTS_DIAG6B.json. Actual W2 48EA/5A93 dispatch DF ->49E4->0C69, state0 FD continuation then state1 read branch 0CE9..0D4A via AB00, address/length fields align with host JM_GetRegister; 7437 original-fragment scenarios PASS twice. XDATA response staging and transfer length proven, actual USB ingress/egress, safe MMIO reads and full scheduling not proven. No direct UART history or SBUF read. Low length zero copies 256 and high length is separately retained, do not assume safe generic reads. Continue firmware-only transport path and curated safe state evidence; no live commands, firmware modifications or other directories.

## DIAG.6c — W2 response transport setup

See REPORT_DIAG6C.md, diag6c.py, RESULTS_DIAG6C.json. 1970 scenarios PASS twice including two expected nonprogress cases. Actual IRAM41=4 dispatch 7FFD/9537 to 8069/958D ->808A -> continuation9B39. Integrated explicit stages 0D17 read -> response setup ->9B39 write pointer3A00/length and mode-dependent transport registers. CFDA busy guard tested; 7026 bit0 poll has no local timeout, synthetic clearance only. Continuation A58D; actual egress/status/ingress, scheduling, safe read map and UART forwarding remain unproven. No hardware commands, patch, independent E4/Ghidra replay or other directory changes.

## DIAG.6d — status, cleanup, ingress prefix

See REPORT_DIAG6D.md, diag6d.py, RESULTS_DIAG6D.json. 45388 scenarios PASS twice, including expected fatal/nonprogress. A58D no-sense status header and mode-specific setup -> B974 ->551C verified with explicit ready states. B974 has no local timeout for 50E2 drain; 935F invalid sense length -> D6B7 fatal loop. 551C bit23 queue record copy all slots to 35D0 verified, C65E stub, stop55D1. Complete scheduler, sense path, other DF command branches, safe read map, actual USB and UART forwarding unresolved. No hardware, patch or independent Ghidra/E4 replay.

## DIAG.6e — local DF state map and read provenance

See REPORT_DIAG6E.md, diag6e.py, RESULTS_DIAG6E.json. 78336 scenarios PASS twice, including all 256 state values, three complete selector scans, all fixed-pair byte combinations, context byte/producer, alternate setup and actual C65E queue consumption. 34F8 is saved operation context, not UART history. Eight states mapped, deeper mutating operation bodies and scheduler integration open. Windows diagnostic-only requirements recorded; no live transport until separate safe read contract and hardware approval. No device I/O, patch, independent Ghidra/E4 replay.

## DIAG.6f — broad read inventory and original identity/configuration responses

See REPORT_DIAG6F.md, diag6f.py, RESULTS_DIAG6F.json, CAPABILITIES_DIAG6F.json. 8702 cases PASS twice; complete 169-export host inventory generated locally (60 Get,8 Is,101 other names), 28 top-level W2 routes and eight VPD routes. E0 chip variant response, C3 configured VID/PID/serial offsets, current power page enable/raw timer and host divide-by10 corroborated by original host DLL. Full local JSON SHA256 bc6cc825daa4c0a844bc146bb89be4ef0605d502a1f0deed2335e4ba74529ef4; summary and capability registry committed. Candidate registry is not live whitelist. No actual device, independent Ghidra/E4, Windows execution, patch, release or arbitrary reads. Next remaining VPD and DF branches, safe address ownership, management carrier and offline response parser. Keep all read capability groups in registry; do not conflate stock code with physical proof.

## DIAG.6g — VPD response bodies and offline decoder

See REPORT_DIAG6G.md, diag6g.py, RESULTS_DIAG6G.json, diagnostic_decode.py, test_diagnostic_decode.py. 15709 original-fragment scenarios PASS twice, exact result repeated; all eight VPD page types now have some local response evidence, VPD83 restricted branch and B0 bounded inputs (not complete semantics). B1 reported RPM and B2 reported LBPU distinguish from physical drive behavior; C1 fixed label not negotiated speed. Pure offline bytes-to-JSON decoder and 1197 synthetic tests PASS twice; no USB/device API, serial/identifier redaction, explicit unverified provenance and length checks. All four tested blobs verified. Next remaining DF/management carrier, safe state ownership, standard response contracts, integrate actual output decoder tests and independent replay. No hardware, patch, Windows EXE, or live whitelist.

## DIAG.6h — additional VPD83/B0 branches

See REPORT_DIAG6H.md, diag6h.py, RESULTS_DIAG6H.json. 1760 original-fragment cases PASS twice; exact blobs verified. B0 per-context branch all256 exponent bytes in four synthetic contexts, VPD83 optional NAA descriptor (56/68-byte response), configured/generated serial and alternate 3459 formatting. Initial wider Cartesian run timed out; not counted. Remaining string-space modifications and invalid contexts, ordinary B0 broader domain, USB management carrier, DF deep branches and address ownership still open. No hardware, patch, live whitelist, independent Ghidra/E4 replay or Windows EXE.

## DIAG.6i — Flash backup path

See REPORT_DIAG6I.md, diag6i.py, RESULTS_DIAG6I.json. 7940 original-fragment scenarios PASS twice, exact blobs verified. JM_AllFlashBackup host wrapper uses 32768-byte chunks via DF/10 FA (not READ BUFFER 3C); stock 0C69 state0->6->7 -> BF5B transfers 24-bit address/length metadata to SPI-like hardware, including 04/03 stream and 714C trigger. Two expected nonprogress cases in unbounded DEDE poll. Physical SPI bus/bytes and USB delivery NOT proven; zero-length and 4FF9 configuration mutation checked. No live whitelist, hardware, patch, independent E4/Ghidra replay. Next XDATA candidate evidence/address ownership, 3C separate branch, Flash info, other address spaces and management carrier.

## DIAG.6j — XDATA evidence map and CODE-copy primitive

See REPORT_DIAG6J.md, diag6j.py, RESULTS_DIAG6J.json. 54544 validated boundaries; 10323 MOVX sites across three views, 8568 conditional anchored sites (W1 prior domains 3369; W2 local anchors 5199), 1755 unresolved/non-singleton. New W2 map 936 distinct anchored logical addresses and 25 semantic ranges across views; no physical aliases/safe reads inferred. AB1C original MOVC-to-MOVX helper 8192 cases PASS twice; 16 recovered direct transfers, none directly in local DF body; arbitrary USB CODE read not established. Full local JSON hash 81c65f57b4b44f67e691c7a30a9d0fb31753d3a7716ab47054ccdf75dd46e0b7, sanitized summary and source exact Git hashes verified. No hardware, patch, independent E4/Ghidra replay or Windows EXE. Next management carrier, RAM ownership, offline snapshot decoder and other read paths.

## DIAG.2f / DIAG.7a — UART fault position and offline infrastructure

See REPORT_DIAG2F.md, RESULTS_DIAG2F.json, diag2f.py, DIAGNOSTIC_CONTRACT.md, diag_session.py, uart_timing.py, associated tests and synthetic EXAMPLE files. 14905 original-fragment cases PASS twice; W1 numeric formats 1/2/4/8 hex digits, 49 injected TX failure positions remain EA=0; W2 CE80 hex+space, failure after final write may return. FC03 two prior bounded sites excluded on tested local entries only; global writers unknown. W1b1 F787->96 unmasked, four local D200+96 prefixes alias D265 if65, no actual reachability proof. Absolute baud/clock/pinmux unknown; passive procedure conditional on approval. 33 typed offline fields, JSON/text reports, adjacent snapshot comparison and same-clock/provenance temporal correlations; 11 unittest groups PASS twice, example timing retains ambiguity. No live transport, hardware, patch, independent E4/Ghidra replay or Windows EXE. Next dynamic argument and clock/selector reaching definitions, adapters for existing UART/USB/SATA/emulator trace exports, management carrier and independent replay. Preserve Phase22 and other paths.

## DIAG.2g / 7b — clock-labelled register stream and trace adapters

See REPORT_DIAG2G.md, diag2g.py, RESULTS_DIAG2G.json, trace_adapters.py and test_trace_adapters.py. 3584 original-fragment cases PASS twice, exact blobs checked. Both orphan W1 routines 93ED/1D5B write FCE7=1, log clk= plus seven hex bytes FCE6..FCE0 descending, clear FCE7; same register reads/writes even when logger gated. No recovered direct caller. Bank1 1859..187A reads same seven bytes ascending via235C into SFR F2, F1=82/8F=03, then clears FCE7; prefix1692 writes80. Clock semantics, actual source/baud, pad levels, hardware side effects unknown. Offline UART importer and native probe schema adapter, 5 unittest groups PASS twice (actual local catalog, synthetic native report), no live access, no fresh native export or independent replay. Preserve trace ordinal vs modeled ticks vs physical time, unknown caller and no causality. Next FCE context/call provenance, remaining dynamic arguments and real native export interop, then USB management carrier; no hardware/patch or other workstream paths.

## DIAG.2h — clock-context callers and FCE7 failure tail

See REPORT_DIAG2H.md, diag2h.py, RESULTS_DIAG2H.json. 6184 original-fragment cases PASS twice; exact blobs verified. Bank1 1859 full RET18CF: seven FCE0..6 bytes to F2, four F3 bytes 40/78/7D/01 (LE integer25000000, units/clock unproven), FCF7/FCFC/FCF8..FB exchange, stores D234..D23A. Actual local callers1C6A and1E39 tested: six/four/six-byte F2/F3 streams with zero guard and explicit synthetic reply; dynamic logger nibble pairs from FCF8/FCFC via233B/25AD. No arithmetic hardware emulated; plain RAM readback. 40 expected nonprogress cases at every submitted byte of both clk= routines leave FCE7=1 and EA=0; physical consequences and occurrence unknown. New W01 Phase23B, native ABI15 startup, Ghidra W1 startup and W05 suspend/reset handoffs reviewed. No firmware, hardware, independent replay, new Windows code or live access. Next arithmetic/stream provenance, actual UART clock, dynamic arguments and diagnostic adapters/management contract.

## DIAG.2i — clone throughput consumer and FD98 wait

See REPORT_DIAG2I.md, diag2i.py, RESULTS_DIAG2I.json. 74010 scenarios PASS twice, exact tested blobs verified. Bank1 actual 0D12 calls 08C6,1C6A,08C6 then emits /s; callers include COPY100% context. 08C6 feeds six bytes to F2 and writes 512/1000-like pairs to FCF registers, selects K/M/G/T via threshold999 with independent synthetic replies. 09D4 display fields, 0A2A adjusts D250 if unit M (all65536 byte pairs), init45; actual2670 writes D250 into FD98 after unbounded nonzero wait if F743!=0. Two expected nonprogress cases. Clone prefix1681..1697 writes FCE7=80. Stronger interpretation of FCE/F2/F3 as copy-rate measurement/arithmetic context, not proven UART clock; 25000000 units unresolved. No physical arithmetic, full caller chain, native/Ghidra replay, hardware, Windows changes or live transport. Prioritize direct UART clock/pinmux provenance, USB management carrier and offline adapters; avoid more broad clone matrices absent new evidence.

## DIAG.6k — bounded CODE source contracts / board coordination

See REPORT_DIAG6K.md, RESULTS_DIAG6K.json, diag6k.py and dated DIAGNOSTIC_CONTRACT amendment. Main six requested docs, live Phase23D, emulator E4A-W2-C013, Ghidra RAID, W05 latest static blocker and W08.16 blocker reviewed. Restored owner-local Phase16 archive in isolated fallback, no use of sibling compute. 7666 local scenarios PASS twice: all16 known AB1C sites (21 variants), ten59F7 sites, 47 source interval witnesses. 03E1->03F8 preserves incoming pointer, four descriptor consumers depend on mutable IRAM39..3B; W08 four helper extents do not overlap tested fixed intervals, but global CODE reachability NOT closed. Owner visual JMS561U/QFN76 labels and 30MHz reference recorded, routing/voltage/absolute UART baud unresolved. No hardware, patch, independent native/Ghidra replay, or live whitelist. Next actual EP0 pointer provenance and management response decoder/Windows offline shell.

## DIAG.6l — EP0 descriptor staging and reject continuation

See REPORT_DIAG6L.md, diag6l.py, RESULTS_DIAG6L.json. 3599 local sessions/routes PASS twice: all256 index routes,2048 stale-pointer EE reject sessions,1295 five-config sessions,2458 nested staging turns and2263 explicit ready callbacks. Actual DD90->7E29->A72D; 03E1/03F8 reads byte but35B4=FF selects DD68/DEB4, DC19 cleanup not40B2 data. Valid descriptors clamp length, local40B2 staging; bit00=0 rounds short chunk to4 but004C valid count unrounded, 578B 85 advertised/88 max staged. Amend 6k CODE interval through57E2. No physical wire/STALL proof, all-path source provenance or autonomous scheduler. Exact source/result blobs verified. No hardware/patch/independent replay. Next offline program consolidation, management reply semantics, and actual event dependencies.

## DIAG.7c — unified offline diagnostic workbench

See REPORT_DIAG7C.md, RESULTS_DIAG7C.json, orico_diagnostics.py and test_offline_workbench.py. Five existing exact-hash decoders unified in CLI/Tk GUI, file-only, explicit blocked live mode; JSON/text export never overwrites. Two 8/8 test runs under Linux Xvfb, actual verified catalog and synthetic captures/fixtures, CLI success/rejections checked. No Windows execution/EXE, hardware, real transport or fresh native trace. Latest Phase23E.1, emulator BAB8 partial, Ghidra CODE provenance and W05/W08 blockers reviewed. Next actual sense-bearing A03B/74FD response and ownership, management contract and actual trace interoperability. Physical UART and live USB safe contract require further evidence/owner approval. No sibling edits.

## DIAG.6m / 7d — Sense response ownership and offline decoder; shared ATL restored

See REPORT_DIAG6M.md, diag6m.py, RESULTS_DIAG6M.json, diagnostic_decode.py, test_sense_decode.py. Shared orico-infra-lab visible, own DIAG worktree command exit0, coordinator notified #17 comment7361612703. No lifecycle/package changes; original input absent in shared lab, verified owner-local fallback used. 8770 original local cases PASS twice. 74FD fixed sense18 uses low product address, 5618 prefix uses full product (170 divergent indices starting86, reachability unknown); CCAC writes slot only for context<15, reader unguarded. A001 sense presence vs status separate; B660 min length and error4 guard; 935F local staging34, mode0 rounded36 and clears slot only if context<15. New offline sense_fixed/status_header/alternate_status kinds; 26 PASS/3 SKIP in ATL twice (catalog/display skips), exact blobs verified. No physical USB, independent native/Ghidra, Windows EXE or live access. Next actual 5618 post-E8/response ownership, management protocol and real trace interoperability. Preserve concurrent W01 changes.

## Owner USB bench observation 0.1.4

See USB_BENCH_20261203.md. One expendable disk, 13/13 SCSI GOOD; 152D:0561 rev0007, SuperSpeed/UASPStor, config121, BOS22; advertised B1=1, B2 LBPU=1, RC16 LBPME=0/LBPRZ=0, capacity4000787030016, block512, physical exponent0, current power enabled/raw6000; C3 87 bytes matches USB IDs. Disk type and installed image hash not established. No UNMAP, sector I/O, E0, DF, Flash, writes or patch tested. Trial0.1.5 owner-local archive adds only fixed E0 with separate consent after C3 match, 27 synthetic tests twice; physical result pending. Existing offline workbench unchanged. W02/W03/W05/W08/coordination notified; no new finding ID or release gate closure.

## Owner USB bench E0/DF and proposed monitor

See USB_BENCH_E0_DF_MONITOR.md. Hardware 0.1.5 E0=0565 and 0.1.6 fixed DF XDATA34AC..34AF=152D0561 match C3/USB, 15/15 GOOD. No firmware hash or arbitrary read proof. 0.1.8 owner-local archive adds bounded ten-field W2 RAM monitor, 46 extra requests, 45 synthetic groups twice; new ranges physical NOT RUN. No MMIO/SFR/Flash/sector/write access. Host observer effect and non-atomic captures explicit. Request W01/W07/W05/W08 diagnostic field priorities through issues.

## Owner USB bench 0.1.8 and proposed RAM capture

See USB_BENCH_RAM_MONITOR.md. 61/61 SCSI GOOD, all ten monitor rounds. 4C00..07 zero, 3FA9..AC=01000000, 3F10..13 zero, 4C6D..71=0100001770, 34F4..F7=000D0001, 3459=0. Error slots/cursor/queue summary zero and saved context mask1 across ten active samples. Not passive or atomic. Proposed 0.1.9 7152-byte two-pass bounded startup-clear candidate capture excluding response staging; 51 mock tests twice, hardware pending. Raw private payload local only. No arbitrary read qualification, firmware or release.

## Owner USB bench 0.1.9 — actual two-pass RAM capture

See USB_BENCH_RAM_CAPTURE.md and USB_BENCH_RAM_SELECTED.json. 285/285 GOOD, 224/224 private rows matched report, 7152 unique bytes/pass identical, no missing planned ranges. Actual3000 records0..3 DF/8A/8A/8A, slot metadata41F3, periodic3FE4+8*i status pattern, 6 capacity LE64 matches, stale sense05/24/00 with header status0/length0, context34F8=0E. Not atomic/reset defaults/producer or completion proof. Raw private capture withheld (identifier-like strings and CDB/LBA contents); sanitized selected fixture available for all streams. No other hardware access or release.

## Owner 0.2.0 extended capture corrections; 0.2.1 MMIO/FA trial

See USB_BENCH_EXTENDED_020.md, USB_BENCH_EXTENDED_SELECTED.json, trial021/extended_fields.py and verify_flash_fields.py. 577/577 GOOD, 480 RAM rows/32 Flash chunks verified. Critical: both 512KiB FA files repeat original first32KiB (old wrong CDB address offsets), INVALID full backup; corrected CDB[8:11], 16+16 original staging cases incl15 collapsed old addresses. D000..EFFF exact original W2 image at1D000/3D000, NOT W1 runtime RAM; do not seed W1 gate/state from it. W2 7152 bytes/pass equal, only342C/342E changed vs prior. Cached SPI 347A..7D=A14013A1, class3470=0C, matches 240B/A234/252B, chip capacity candidate. E0 tail69010007. 0.2.1 adds five fixed MMIO ranges (7CFF,7058..59,7026,50E2,714C), two passes, corrected FA, 59 synthetic groups twice+1312 original fragment cases twice. Physical corrected FA/MMIO NOT RUN. Direct IRAM/SFR/Mask ROM still unresolved; no generic access, TESTEN or patch. Raw files owner-local. No release.

## Owner 0.2.1 — exact baseline Flash, first MMIO and CPU trace proposal

See USB_BENCH_CPU_TRACE.md, USB_BENCH_MMIO_021.json, verify_cpu_views.py. 589/589 GOOD, both corrected 512KiB FA backups exact baseline SHA, 32 chunks verified; MMIO 7CFF=17,7058/59=54/00,7026=0,50E2=0,714C=0 twice. W2 and image passes equal, 480 rows checked; image not W1 runtime. Actual AD8C mbto= arguments EA,E8,7CE1,7CD8,7CDC; 2048 stubbed-logger argument scenarios and1024 synthetic distinct-address-space FD cases twice. No direct IRAM/SFR/ROM transport proof; propose fixed bounded binary event ring with CPU context preservation and nonblocking overflow, placement/ABI/IRQ/DMA validation before implementation. No new hardware commands or patch, raw owner files local only.

## Whole-view access survey / EP0

REPORT_ACCESS_SURVEY.md and ACCESS_SURVEY_RESULTS.json; 54544 verified candidate instructions incl410 W2 orphan, 72 fixed CPU->XDATA projections, 169 DLL export names. Original EP0 classifier268248 bounded cases twice, no vendor-type route in primary grid; no generic CPU read found. Generic 59F7 indirect IRAM path exists; direct kind39 writers only01/FF, indirect/stack/unresolved unknown. No new hardware access or release; next actual CPU projections and management/ROM boundary review.

## CPU projection and generic pointer independent bounded execution

REPORT_CPU_PROJECTION.md, CPU_PROJECTION_RESULTS.json, audit_cpu_projection.py; 297984 original local cases twice. 59F7 kind0 IRAM,1 XDATA,FE paged unknown trap, remaining CODE, not host-selectable proven. 4C42 copies3450->44,3510..12->4A..4C; A8C3 maps selected IRAM to351B, B18F maps to3513 with guards. Physical XDATA3450=01/3510..12=000000/3513..14=0000/3518..1B=00000000/34F5=0D; no simultaneous CPU state or causal proof. No new live command, ROM mapping or firmware modification. Need native/Ghidra comparison and remaining vendor-carrier boundaries.

## FF fixed CODE/status responses and producer audit

REPORT_FF_STATUS.md / FF_RESULTS.json / audit_ff.py. Actual28D1 fixed7 CODE bytes,3463->3A12,constant1, low length (0 clear256),290D one-byte3465, separate2907 clear; 863C config projection to3463/7CD8, C9D4 sets3465/35FC=2 and continuation. 76559 local cases twice incl exhaustive state/selector routing and explicit paired dispatch; no downstream hardware or generic CODE/CPU/ROM access. ATL ready own clean DIAG probe; no lifecycle. Next 3C and read-only management, event correlation with IDENTIFY W01. No new live commands/release.

## READ BUFFER local response/address/counter

REPORT_READ_BUFFER.md / READ_BUFFER_RESULTS.json / audit_3c.py. 73481 original local scenarios twice:1064 fixed response,1143 conditional high address +2,118A short nonzero or1024-byte staging clear,1243 all65536 remaining counter values. 70Bx hardware transfer remains unknown, no direct CPU/ROM access or new live command. 3C separate from DF FA confirmed backup. Next unresolved ROM/address-space mapping and actual transfer boundaries, W01 event correlation. No release.

## Direct flow closure and SFR callback audit

REPORT_ROM_EDGES.md / ROM_EDGE_RESULTS.json / audit_rom_edges.py. 11481 direct branch/call targets inside same classified view; 38 computed JMP. 112 literal W1 A2/A3,B2/B3 pairs all known local addresses,11 consumer prefixes;2704 paired local tests twice, no physical SFR/IRQ/ROM claim. Owner021 ATA IDENTIFY candidate word217=5400, word169=1, cached4C00..07 zero independently matched current W01, non-atomic provenance unresolved. Next remaining computed and stack targets, physical CODE mapping, event correlation, no new live commands/release.

## W1 IRAM callbacks and linked scheduler prefixes

REPORT_W1_CALLBACKS.md / W1_CALLBACK_RESULTS.json / audit_w1_callbacks.py. 160 literal pairs all same-view targets,10 IRAM-based JMP prefixes; 5 guards and 2 linked scheduler prefixes 93C0/1E0C. 6880 local cases twice (1280 literal,5120 guards,480 scheduler), explicit return address push order, pointer read/replace and EA sequencing, stop before computed JMP. Actual stack, node producers, IRQ/ROM mapping unresolved. New resource priority CI non-private, local private, ATL exceptional; this stage local only, no CI/ATL calls or workflow change. Next actual node producers and independent native/Ghidra contracts. No hardware/release.

## W1 actual ring node producers and list mutation

REPORT_W1_RING.md / W1_RING_RESULTS.json / audit_w1_ring.py. Six-byte BE callback/next/prev nodes; actual A5D4/2475 sentinel self-links E7D9/D25B, A7E9/10C1 callback initialization. 97D7/1F59 insert before current,9483/1E82 unlink, if current then cursor=previous; actual dispatcher prefix on same VM. 1152 sessions twice,3456 inserts/removes,4032 dispatch prefixes,59904 reads/56448 writes. Explicit stack clear between prefixes; actual target/RET/IRQ/invalid topology not qualified. No ATL/CI, original local only. Next actual caller lifecycle and stack/IRQ integration, W2 computed dispatch/physical ROM unresolved. No hardware/release.

## W1 continuous dispatch, selected handlers and actual modeled RET

REPORT_W1_RETURN.md / W1_RETURN_RESULTS.json / audit_w1_return.py. 768 local sessions twice,4032 complete dispatch/handler/RET turns,152256 steps,8064 push/pop bytes each; IRAM-backed stack, no manual clear. Prepared actual node pairs, B0 guarded returns and B1 forced27B5; B1 sentinel2615 increments BE16 D259/5A once per visit. SP60/7D/7F/FD, upper IRAM assumed, IRQ/other handlers/physical mapping unknown. Ghidra1365e78 wider overlap tests separate. No ATL/CI, hardware or release. Next W2 dynamic dispatch and actual IRQ ownership, remaining CPU/ROM access boundaries.

## W2 inline constant and 16-bit selector ABI

REPORT_W2_INLINE.md / W2_INLINE_RESULTS.json / audit_w2_inline.py. 17 actual5A62 caller sites; LCALL consumes return, copies4 inline CODE bytes to XDATA through 5A79 nested calls, jumps caller+7. 2176 cases. Actual5AB9 two inline tables18F3/5CEF, all65536 B:A keys each, six matches,131066 defaults; all local targets, stop before target. 133248 cases twice,7133413 instructions,1320934 CODE reads,8704 writes,283904 pushes/pops each. Model DPTR0, upper IRAM synthetic, IRQ/physical access unproven. No ATL/CI, hardware or release. Next remaining indexed tables/5AE6 ownership, ROM mapping and event correlation.

## W2 indexed tables and literal callback provenance

REPORT_W2_ROUTES.md / W2_ROUTE_RESULTS.json / audit_w2_routes.py. All9 indexed tables tested9216 local routes, 388 adjacent literal producer pairs across6 IRAM origins,8 actual5AE6 LCALL prefixes3984 cases, exact retained return frame. 13200 cases twice,97752 instructions. All13 classified W2 computed JMP sites now have bounded mechanism witnesses incl prior5AAD; dynamic origins/IRQ/global reachability/physical ROM unresolved. No ATL/CI, original local only. Independent native/Ghidra pending. No new hardware commands or release; next dynamic producer ownership and physical map/read-only trace feasibility.

## DIAG.7e — offline bench evidence helpers

See REPORT_DIAG7E.md, bench_evidence.py, test_bench_evidence.py. Two local 5/5 synthetic unittest runs PASS; exact source/test blobs checked before branch update. Three selected report schemas, address-space-separated comparison, actual two-image SHA256/size check; known 0.2.0 invalid backup distinguished from 0.2.1 reported match. No hardware, original image rehash, Windows, CI, ATL or live whitelist. Next workbench integration and selected fixture replay; W05 transient error/ownership and W08 descriptor coherence remain open.

## DIAG.7f — integrated bench and Flash offline modes

See REPORT_DIAG7F.md, orico_diagnostics.py, test_bench_workbench.py. 8/8 targeted local groups PASS twice with stand-ins for unrelated decoder imports; three existing sanitized USB bench input Git blobs exactly reproduced, modified workbench/test source verified. New bench import/compare and flash byte verifier exposed through existing CLI and GUI selector; --second alias; reject incorrect equal images with exit1, invalid input/output exit2. GUI rendering, existing full decoder regression, Windows EXE, original Flash bytes and hardware NOT RUN. No live authorization; next full regression and bounded field/protocol registry, monitor contract review and request safe ownership/timing evidence. No sibling path changes.

## DIAG.7g — current capability/consumer registry

CAPABILITIES_CURRENT.json records historical physical vs offline status per operation, exact observed RAM/image/MMIO ranges, known invalid FA trial, selected CPU projections and explicitly unresolved CPU/ROM/UART/management access. General live whitelist remains empty, no new hardware approval. CAPABILITIES_DIAG6F.json retained as historical inventory. Four prioritized requests cover same-turn failure latch/owner (W05), physical RPM/port provenance (W01/W02), descriptor generation validity (W08), and observable vs reset-state mapping (emulator/Ghidra). Registry is documentation, not executable transport policy. Next full actual-decoder regression, field ownership review, and separately qualified bounded monitoring plan; no new live operation.

## DIAG.7h — USB Bench 0.2.2

See REPORT_DIAG7H.md and trial022/ source delta. Restored exact 021 archive; 59/59 prior tests and 63/63 updated tests PASS locally; selftest PASS. Verified both real prior Flash files match baseline and selected 021 fields agree across passes. New default one-spare-HDD bay comparison uses 39 SCSI requests per bay (12 already observed DF blocks twice + identity/standard metadata), no new addresses or CDBs and no Flash/MMIO. Stop on first anomaly; no automatic retry. Physical A/B tests and Windows execution pending, no general live approval. Owner-local 022 archive hash recorded. Next compare A/B reports, preserve uncertainty about port mapping, transient errors and cached IDENTIFY provenance; full offline GUI regression remains open.

## DIAG.7i — foreground experimental USB reads 0.3.0

REPORT_DIAG7I.md and trial030/ source delta. Five new fixed DF/FD one-byte MMIO candidates 7054/7E10/7E08/7E27/5008, nine original read PCs checked in both W2 banks on both previous physical backups. Separate MMIO consent after successful 39-query prelude, 46 queries with consent, strict stop/no retries, before/after identity. 67/67 local tests and 1280 decoder values, selftest PASS. No physical side-effect characterization, no Windows or 030 device test yet; user-local archive hash recorded. No production drives, arbitrary reads or firmware changes. Next inspect owner report and pass exact observations to emulator/W01/W05, not reset defaults. No direct IRAM/SFR/ROM or USB UART logs established.

## DIAG.7j — 0.3.0 physical result and auto LUN

REPORT_DIAG7J.md; trial031/. 46/46 GOOD, 7054=FB and four other new MMIO bytes zero; 768 bytes/pass, two identical passes; all address2:0:0:0, manual B uncertain. 0.3.1 auto logical address, 70/70 local tests, selftest PASS, five mutated report copies rejected. Actual Windows031 NOT RUN. No new operations, hardware repetition unnecessary. ADR-0003 role scope and LEAD adopted; preserve W01 branch changes, legacy #1. See compact resume and result record at next metadata checkpoint.

## DIAG.7k — physical 031 and power preflight 040

REPORT_DIAG7K.md and trial040 source. Actual031 Windows success: 46 responses and 1536 sampled RAM bytes exactly equal to030, automatic LUN0; physical slot still unknown. New focused040 default INQUIRY + four standard MODE SENSE power controls, no new vendor/read sweep or write. 75/75 local test groups PASS, selftest PASS, five offline comparison mutants rejected, exact host delta replay. Current enable1/timer6000; nominal 10min but actual standby/rail behavior unproven. Await one preflight JSON and separate scoped review/OWNER approval before any setting change. No persistent write or firmware, no ATL/CI, actual040 Windows NOT RUN.

## DIAG.7l — persistent lab and offline power workbench

REPORT_DIAG7L.md. Termalin actual lowercase diag runner works; uppercase exit64, assigned checkout and unrelated paths preserved. New offline power mode imports and compares complete040 reports with strict internal consistency, no raw authenticity or physical inference; no write. Four new tests and actual decoder imports; 41 collected /38 pass/3 skip, standalone1197 decoder assertions, CLI positive and rejection PASS on Python3.12.3. GUI/Tk and private UART tests NOT RUN, actual040 owner report still missing. No hardware, firmware, private transfer or ATL. Await actual preflight; continue source-only tool work as useful.

## DIAG.7m — Windows storage incident timeline

REPORT_DIAG7M.md. New read-only optional Windows System event collector and offline incidents mode: ten provider allowlist, bounded UTC groups, explicit missing/truncated coverage, multiple reported removals and signed reset/retry-to-removal gap. No root cause or ORICO attribution; no raw messages or serials. Five new test groups PASS; 46 collected/43 pass/3 skip on persistent lab. Windows PowerShell collector NOT RUN, actual incident input absent. 040 still missing; no device/settings operation, firmware, private transfer or ATL.

## DIAG.7n/7o — batch storage diagnostics and USB Bench 0.5.0

REPORT_DIAG7N.md: 13 standard response types, SMART JSON, selected cross-report comparison, 157234+ synthetic matrix cases; 58 workbench groups collected /55 PASS/3 SKIP. REPORT_DIAG7O.md/trial050: maximum51 standard requests, 37 new forms, first five preserve040, explicit STANDARD consent; only precise current unsupported statuses allowed to continue, other anomalies stop. 80/80 host tests twice, selftest PASS, exact patch replay. Actual Windows050 NOT RUN, no settings changed, no vendor/ATA passthrough/Flash/MMIO in default. Await physical report; legacy 040 importer does not yet support full050. No private transfer or release.

## DIAG.7p — physical 050 and original standard mode paths

REPORT_DIAG7P.md; 51 queries,35 GOOD,16 expected 05/24/00 rejects; 13 approximately2s,3 approximately1ms. 20 selected width pairs agree. Standby bit1/timer6000 current/saved; default18000, changeable FFFFFFFF; WCE true current/default/saved and changeable bit true, RCD false, not actual ATA cache state. Original two local baseline copies verified six spans/two banks, bounded tested page selection20 cases/image and cache flag/setting staging anchors; no execution of setter/commit. New complete-only verify_report050.py actual report PASS,14 mutants rejected; mode_firmware_witness.py both baseline copies PASS, mutated baseline rejected. No raw uploads, writes or new hardware. All existing safety gates remain.

## DIAG.7q — original read builder initialization and complete050 policy mode

REPORT_DIAG7Q.md. Original cache/control selected slices:17408+2048 cases, separate initialization512 fill+2048 combined, both owner-local backups identical. Changeable cache copies2 bytes and uses initial body; normal accepted DBD1 caller clears255 before builder, so zero-body assumptions now established in sequential scope, not stale-device or IRQ proof. New batch workbench mode verifies full050 and marks width disagreements unresolved; 5 new groups,63 collected/60 pass/3 skip, actual owner-local report analyzed. CLASSIC new reload C-lift demonstrates possible disabled readback/runtime mismatch; no NVRAM, physical effect or write approval. No raw uploads/hardware/firmware. All audit gates retained.

## DIAG.7r — stopped standard batch import

REPORT_DIAG7R.md; 184 synthetic terminal scenarios, 4 new groups, 64 PASS/3 SKIP of67. Complete default strict, partial prefix after full preflight and consent only; terminal cause unknown, no failed payload export; actual interrupted hardware report unavailable. Intermediate checkpoint; continue same iteration.

## DIAG.7s — policy observation comparison

REPORT_DIAG7S.md; new complete/stopped policy-evidence mode, 16 control/field observations per capture, distinguishes two-width agreement, partial and contradictory evidence; 4 new groups,68 PASS/3 SKIP of71. No physical inference, private transfer, writes or gate closure.

## DIAG.7t — timing decomposition, third connected substep

REPORT_DIAG7T.md. Existing exact 050 report independently re-extracted owner-local: GOOD35 median ioctl0.322ms; fast reject3 median1.192ms; slow reject13 median2001.576ms, median outside ioctl182.159ms. All12 noncurrent PC requests for tested01/1C slow; one of four current slow. Delay within synchronous call, driver/transport/firmware attribution unresolved. New batch-timing mode source-only 4 groups,72 PASS/3 SKIP of75; real private report not run through new module. Three linked 7r/s/t checkpoints; no hardware/writes/firmware, no private transfer or gate closure.

## DIAG.7u — power-stage stop and explicit skip import

REPORT_DIAG7U.md; four new groups,76 PASS/3 SKIP of79. Finalized power stage after inquiry only, unknown pages null, no incomplete proposal. Synthetic source-only tests; no actual stopped report or new hardware. 7r/s/t role memory restored.

## DIAG.7v — cross-stage policy observations

REPORT_DIAG7V.md. Early/skip power captures now compare to full or scoped stopped standard batch; explicit capture scope, stage completion and missing evidence. Lab80 collected/77 PASS/3 SKIP. Owner-local exact host mock confirms 20 early stop shapes +1 skip; not importer end-to-end or real interrupted capture. No hardware/settings/private upload.

## DIAG.7w — capture/event correlation

REPORT_DIAG7W.md. New capture-events mode, 120s surrounding window, explicit provider/window coverage, estimated step ordinal only when timestamps consistent. 5 new groups,85 collected/82 PASS/3 SKIP. Synthetic only, actual event log unavailable; no live operation, physical conclusion, private upload or gate closure.

## DIAG.7x — media consistency evidence

REPORT_DIAG7X.md. Actual 031/050 13 selected fields equal; 031 private passes reverified with prior verifier, cached candidate5400 vs B1=1 and zero rotation words; no physical attribution. New selected-only media-evidence mode,5 groups,90 collected/87 PASS/3 SKIP. W01 24B/C consumed as conditional distinction; no repeated firmware tests or changes.

## DIAG.7y — shared standard VPD policy witness

REPORT_DIAG7Y.md. Three selected original B0/B1/B2 slices per bank, both backups exact and matching. Shared nonzero predicate explains selected literal B0 limits/B1 nonrotating/B2 LBPU; zero B1 uses rotation lookup. Actual031/050 selected signature matches and prior 031 provisioning candidate first byte1; no actual path/owner/physical TRIM proof, no RC16 inference. Exact source hash, negative modified-image rejection. No hardware/patch/private transfer.

## DIAG.7z — integrate stock shared-policy signature

REPORT_DIAG7Z.md. Five-field B0/B1/B2 nonzero-branch signature separately labelled, 031 historical candidate first byte retained only when two passes agree. Both actual selected reports 5/5 constants, no owner/runtime/physical proof. Final91 collected/88 PASS/3 SKIP. New importer not run directly on private captures; independent local extraction. Three linked 7x/y/z checkpoints; no hardware/writes/firmware/private transfer or formal gate closure.

## DIAG.8a — selected predicate producer and actual importer qualification

REPORT_DIAG8A.md. Exact original selected geometry tail corroborates W01 word169 bit0 projection in mode0E, zero otherwise; word217 not consulted. Both backup checks identical, mutated hash rejected. Direct exact published media module actual031/050 local compare PASS,14/14, both signatures true. No fresh owner/mode/physical TRIM proof, no hardware or private transfer. Continue related evidence integration.

## DIAG.8b — separate ATA rotation and provisioning evidence

REPORT_DIAG8B.md. Historical conditional projection comparison and strict selected request identity/chronology. Actual 031/050 new module directly PASS,14/14, 8 actual-report mutations rejected. 8 targeted groups,93 collected/90 PASS/3 SKIP. No runtime/freshness/owner/physical TRIM proof, new hardware, firmware or private transfer. Two linked 8a/b checkpoints; previous actual importer gap closed.

## DIAG.8c — selected stock RC16 response layout

REPORT_DIAG8C.md. Exact stock local witness both backups, 4 span checks/image, selected zero fill32 and post-clear fields2..11; W01 earlier780 zero-tail cases consumed, not rerun. Actual030/031/050 decoded RC16 three zero metadata values each match; no physical geometry/provisioning or runtime claim. No new hardware/writes/firmware/private transfer. Continue cross-source geometry comparison.

## DIAG.8d — direct SMART / USB Bench comparison

REPORT_DIAG8D.md. Existing smart mode accepts saved031/050 selected report as second file; compares reported geometry/rotation, preserves missing/error/inconsistent SMART observations and historical candidate provenance. Five new groups,98 collected/95 PASS/3 SKIP. Actual SMART JSON absent; source-only fixtures. 8c stock RC16 static evidence and actual selected report matches retained. No hardware, firmware, private transfer or gates closed.

## DIAG.8e — saved SMART history comparison

REPORT_DIAG8E.md. Two ATA SMART reports; local reported identity/geometry/time gate, selected numeric deltas only, no identifiers exported, no physical power-loss/freshness/health proof. 5 new groups,103 collected/100 PASS/3 SKIP. Actual pair absent. No hardware/writes/firmware/private transfer.

## DIAG.8f — SMART history / Windows event interval

REPORT_DIAG8F.md. Four new groups,107 collected/104 PASS/3 SKIP. Comparable saved SMART pair and event window coverage; descriptive power-cycle/removal cooccurrence only. Actual050 independent timing nesting check all51 and zero UTC step overlaps; no actual SMART pair/event log. No physical proof/hardware/firmware/private transfer.

## DIAG.8g — original retained-state standby timer

REPORT_DIAG8G.md. Owner redirects to firmware behavior, SMART/Windows expansion paused. Original bounded instruction execution with retained state; 24182 timer calls+17 helpers per view, both exact backups agree. Held latch stalls counting, busy only defers on threshold, rearm preserves held latch. Synthetic input, expiry boundary only; no clock source/physical effect/actual reset or transport proof. No firmware or hardware changes. Continue timer-specific static evidence and continuous foreground coverage review.

## DIAG.8h — original timer latch and continuous trace gap

REPORT_DIAG8H.md. Both original W2 views: three fixed literal matches, two hold paths and one release in busy expiry; no complete indirect/ROM/hardware writer census. Both backup outputs match. EMU continuous foreground aggregate does not establish timer admission or tick source; request trace evidence, not invented events. CLASSIC trial remains unapproved; no physical action, firmware, private transfer or gate closure. Focus original internal behavior, not SMART/Windows.

## DIAG.8i — retained original timer policy histories

REPORT_DIAG8I.md. Seven linked histories,51 transitions/1433 modeled instructions per view, both exact original backups agree; changed baseline rejected. Threshold changes retain elapsed count; enable pause differs from explicit rearm/disarm; busy deferral and disabled helper behavior separated. Synthetic observations, not actual setter or scheduling, stop before expiry continuation. CLASSIC reload/reconnect and EMU aggregate dependencies consumed, not rerun/spliced. No hardware/settings/firmware/private transfer or formal gate closure.

## DIAG.8j — stock standby prefix transition contract

REPORT_DIAG8J.md. Existing fixed original witness compared to independent arithmetic oracle;614 checks/16754 interpreted instructions per view, both exact backups agree. Zero threshold not disable sentinel in admitted prefix, max reachable, all nonzero held values pause, unsigned wrap and busy deferral preserved. No setter, real time, physical result or gate proof. No hardware/settings/firmware/private transfer. Intermediate checkpoint.

## DIAG.8k — incorrect-model discriminators

REPORT_DIAG8K.md. Seven minimal counterexamples distinguish incorrect zero/max/held/busy/signed/saturating models; both views/backups agree. Both new scripts reject altered baseline in memory. Same bounded interpreter, not independent engine or new physical evidence. No hardware/settings/firmware/private transfer or gate closure.

## DIAG.8l — timer/geometry cross-role correlation

REPORT_DIAG8L.md: 13/13 document assertions, no new CPU/hardware execution. 1232 turns across 12 cases, zero selected timer entries; artificial one-tick-per-turn bound is not actual timer coverage. Both virtual geometries differ from historical reported geometry. Dirty detached server tree preserved; no gate or scope changes.

## DIAG.8m/n — retained original link histories and virtual power observations

REPORT_DIAG8M_N.md. Actual stock prefix 10 histories/40 transitions/1280 instructions per view per image, exact pair and views agree, hash control refused; explicit synthetic observations only. Separate EMU E2 model 24/24 histories, prior GOOD not durable after modeled loss without FUA, interrupted wake remains disconnected until explicit reconnect. Both replays byte-identical. No physical or actual handler proof; formal gates retained.

## DIAG.8o — native reconnect boundary

REPORT_DIAG8O.md: 1024 first isolated continuation returns; 512 alternate route selections verified; 512 reconnect entries refuse unmodeled SFR 0x8D write at two sites, 256 each. Native attempts 18560, no reconnect completion or timer follow-up. Exact replay, no speculative support or physical qualification. Notify EMU/GHIDRA for evidence-driven modeling.

## DIAG.8p — bounded native reconnect control-flow coverage

REPORT_DIAG8P.md: Strict native CPU 0/512 reconnect -> only SFR0x8D exact writes 256/512 -> 0x8D and 0xE8 exact writes 512/512. Full matrix yields 512 timer-prefix checks, all expected, 256 runtime-enabled rearm, 256 disabled preserve, 128 disabled-report rearm. No generic SFR widening: six negative controls refused, wrong-report oracle rejected. Raw low W2 BB52->002E->0031 and SFR0xE8 effect remain unqualified. Scripts/replay and pin recorded; no branch/hardware change.

8p reproducibility amendment: REPORT_DIAG8P_REPRO.md now independently runs none/th1-only/two-site with the same committed native_reconnect_8p.py source; outcomes 0/512,256/512,512/512 reconnect respectively. No classifier source remains private dependency. No new firmware/hardware claims.

## DIAG.8q — native original callback dispatch provenance

REPORT_DIAG8Q.md: six D2DB literal writers and BB21 alternate setter, original 7C7B suffix via XDATA2 bit4 and 7CD0/5AE6 dynamic jump. 56/56 distinct positive paths, D2DB 48/48 returns and selects BB21; separately invoked next suffix 48/48 uses BB21. 2096 positive original instructions;8 strict bit4=0 paths stopped at unmodeled XDATA7054 PC7C85; wrong-oracle fails. Verified original both W2 views and exact repeated JSON SHA. Reset-to-setter/IRQ/real link not established; no hardware/release gate changes.

## DIAG.8r — original callback shadow, cancel, and foreground gate

REPORT_DIAG8R.md: actual W2 DCA2 saves IRAM callback into XDATA3422/23 and sets bit15, D2DB/DA0E restores on set; DD40 cancels. 288 save/cancel scenarios pass; original 7CB0 caller24/24; conditional original 7C7B gate64/64 (16 saved,48 skipped); chained 7C7B→staged original 4A48→D2DB→next selected callback64/64. Byte-identical repeat, two wrong-oracle traps. Crucially XDATA7058=0x14 is synthetic and source, reset, physical persistence and hardware IRQ admission unproven. No release/gate effect.

## DIAG.8s — original 7058 bit4, D903 bit07 and natural reset-to-foreground

REPORT_DIAG8S.md: unchanged W2 CB23/C86E 144/144 native read-modify-write shows 7058 |=04, bit4 unchanged (72 clear/72 set); original D903 software bit07 polarity through160 bounded staged histories incl 32 explicit virtual XDATA2 transitions; continuous original reset2 views ×2 configs ×64 turns, 185600 native instructions, x7058=04 and bit07=0 at260 roots,8 executions original C86E,0 D903. 3 wrong-oracle traps and exact replay. Physical event and source 7058 bit4 remain unproven; no hardware or release impact.

## DIAG.8t — historical physical MMIO bit4 witness reconciled

REPORT_DIAG8T.md: owner 0.2.1 preserved **non-atomic, observer-effect** two-pass MMIO sample XDATA7058=54, bit4=1, previously overlooked when DIAG8r/8s called exact synthetic 14 unmeasured (14 itself remains synthetic). Same-CPU unchanged stock original native W2: 192 gated chains+72 C86E original writer cases, x7058 54 and14 produce identical 64 branch/return results (16 saved callback vs48 BB21), 44 counterfactual gives0 saved/64 BB21; 120 original 8628→8650 selector cases: 54→4FF8=0,44→4FF8=1. Exact direct literal references seven (six reads/one C88A RMW) per logical view, **not alias-complete**. Three identical repeat logs and four negative-oracle rejects. Historical MMIO 54 not time-synchronized with xdata2/soft07/reset; physical reconnect/producer unknown, formal gates unchanged.

## DIAG.8v — EQ1 stock-only recovery paper + original D903 caller scope

EQ1-STOCK-IDENTITY-RECOVERY-PAPER-20261204.md and EQ1-EVIDENCE-REGISTER-20261204.json: LEAD #6 comment7395145207 and main accepted ADR-0004, AUDIT TASK17-010. Owner board JMS561U PCBA-05-000-0456, probable FM25Q04A, no photo/rail/net/voltage/proven external programmer read/restore. Corrected owner 0.2.1 two full USB stock image hashes PASS but NOT independent SPI programmer backup; 0.2.0 repeated first32KiB invalid. EQ1 NOT ADMITTED, EQ2 NOT ADMITTED, recovery evidence G0/G3 missing; stock-only future paper scope, no physical procedure/consent. New original native W2 four D903 callers: 256/256 LCALL/RET/JC-JNC and 384/384 B89F conditional DD40 cancel/preserve, 6656 original native steps, repeat identical, 3 wrong oracles rejected. No physical event admission. See REPORT_DIAG8V.md.

## DIAG.8w — original vector43 native IRQ/RETI→callback D903 conditional provenance

REPORT_DIAG8W.md and three new DIAG8w native scripts: original stock W2 IRQ vector 0043 LJMP8721, original code writes literal01 to XDATA35B2 at8745 only if synthetic XDATA7CE0 bit0 set and XDATA7CD0 zero. Native IRQ entry/RETI source event matrix1536/1536,44672 instructions,384 producer events; original 7CDD bit10 conditional 5AE6 indirect callback7F5D→D903 matrix384/384,5024 instructions,96 D903; uninterrupted native IRQ→RETI→original 7CDD scheduler conditional D903 matrix512/512,20800 instructions,128 ISR producer events/64 D903 entries, no PC injection or RAM mutation after RETI. Three byte-identical replay outputs and five wrong oracles rejected. Prior EMU original C-lift w2_irq_loop_reference already modeled vector43 producer; this DIAG result supplies native IRQ/stack/carry corroboration and cross-path proof, not new physical event/IRQ cause. Synthetic IE0x84 bit2 status, XDATA7CE0/7CD0/7CD4, preempted PC and pointer inputs; no observed silicon IRQ or USB reconnect, no G0/G3/EQ admission. EQ1 stock-only paper 8v unchanged.

## DIAG.8x — natural IE=84 root and stock CPU state IRQ gating

REPORT_DIAG8X.md, native sources natural_ie_gate_8x.py, natural_irq_fork_8x.py, original_irq_literal_inventory_8x.py. On original two W2 views×two existing LoopBus statuses, original reset→64 foreground turns each:256 full turns,185600 native original steps; original **PC8663 SETB EA** once per context changes IE 04→84, third-callback pointer IRAM6C6D 8618 first/7F5D in next63, bit10 set naturally. New exact original CPU PC/IRAM/SFR+known XDATA snapshot handoff at first/second original PC7CDD into separate IRQ-capable native session (transparent CPU-instance fork with hypothetical vector43 IE-bit2 and explicit 7CE0/7CD0/7CD4/7CFC observations):128 cases,64 synthetic IRQ refused when natural IE04,64 admitted when natural IE84;16 original ISR35B2 writes and16 native D903 entries on inherited original callback pointer, no manual IE/callback/PC/IRAM seed or post-IRQ state injection. Original boot captures 164776 CPU steps plus3176 fork steps, not physical observations or one uninterrupted original reset CPU. Original W2 literal DPTR sites x7CE0 at8729/8748/8779, x7CD0 at8736, x7CD4 at8752, x35B2 at7F5D/8741/DD23 only in exact direct-literal search; dynamic aliases/hardware unknown. Three byte-identical reports, five wrong-oracle controls rejected. No hardware status ownership or physical IRQ/USB event; EQ1 paper-only gate still NOT ADMITTED.

## DIAG.8y — original EA/DD22 clear window and ambiguous ISR status acknowledgement

REPORT_DIAG8Y.md and two new source scripts original_irq_clear_window_8y.py / original_irq_ack_models_8y.py. Original PC8663 SETB EA (IE04→84), immediately PC8665 LCALL DD22 clear XDATA35B2/35B3. Original synthetic vector43 ISR PC8745 may set XDATA35B2=1 when XDATA7CE0 bit0=1/XDATA7CD0=0. Bounded native 192 timing-window cases from four ORIGINAL reset-derived PC8663 CPU state snapshots: 24 conditional original ISR35B2=1 are then erased by still-pending original DD22 if IRQ queued before EA enables; 24 analogous producer cases triggered **after** DD22 retain35B2 at bounded PC8668, no claim after this PC. 192 actual synthetic IRQ/native RETI, 7312 original post-fork instructions plus 164404 distinct original reset-capture instructions. Separate 640-case native original ISR (19328 steps) under two explicitly different, hypothetical XDATA7CE0 register write semantics: ordinary register versus W1C; W1C leaves nonzero residue224 and bit4 residue96, e.g. initial11→10, whereas ordinary ends0. No proof real chip uses W1C, has IRQ mapping or receives event in this timing window. Both full result files byte-identical replay, 4 false oracles rejected. This is exact-source timing and hardware-contract dependency, NOT observed lost USB event, ATA/drive data hazard or candidate patch permission. Original baseline unchanged, no physical operations; ADR0004 EQ1/2 not admitted and G0/G3/F03/F05 open.

## DIAG.8z — original W2 repeat IRQ, auxiliary 7CFC source and software flag contract

REPORT_DIAG8Z.md and three original native sources: original_irq_two_pass_8z.py, original_irq_aux_8z.py, original_aux_source_irq_8z.py. All original W2 stock CODE unchanged, two W2 views, 2432 cases/84864 retired original native instructions. Synthetic back-to-back IRQ:1280 cases/59424 original instructions,2144 externally re-requested native entries/RETI; conditional W1C x7CE0 status11 first ISR bit0 writes01,00 leaving10; explicit second IRQ handles bit4 writing10,00 leaving00, 64 W1C mixed cases, no hardware retrigger inference. New original trailing ISR 877E XDATA7CFC bit0 access/878A literal01 write and IRAM34=03 + IRAM47=0E triple bit7D clear,bit7C andbit75 set;640 cases/13472 steps,96 matching flag condition, x7CFC hypothetical W1C 192 nonzero residual. **First direct original software producer** 858E MOV DPTR,#7CFC;MOV A,#01;8593 MOVX @DPTR,A, confirmed original code; 12 exact literal DPTR sites including ISR877E. Staged original858E→8594 pre-DED7 then explicit IRQ in same native CPU512 cases/11968 instructions: ordinary model sets bit0 in256 and changes ISR triplet in64; hypothetical W1C clears bit0 in256, zero triplet changes. No ordinary ingress to858E or real x7CFC hardware semantics/IRQ/USB event. Three byte-identical positive runs,7 wrong-oracle traps. No physical operations, EQ1/2 not admitted, EQ3 blocked; original firmware and W01 files unchanged.

## DIAG.8aa — real original 858E caller roots, nested IRQ/DED7 and distinct D713/D724 SFR E8 frontiers

REPORT_DIAG8AA.md and five executable native sources `original_858e_callers_8aa.py`, `original_858e_caller_irq_8aa.py`, `original_c7dc_e8_frontier_8aa.py`, `original_d724_sfr_e8_8aa.py`, `natural_858e_provenance_8aa.py`. Original true literal LCALL858E roots 4BAF and C7E2 (from 4B91 and C7DC), native 1280 cases/39040 instructions,1152 actual source+DED7 returns,128 original C7DC status7E20 nonzero skip,256 4B91 XDATA3450 zero-specific bit3 XDATA3417. Same CPU genuine upstream callers->PC8593 writes x7CFC→synthetic IRQ at next original8594→ISR/RETI→true DED7 clears flagged bit7D/7C/75 in256 conditional cases;2048 cases/106240 native instructions. Original C7DC after 858E/DED7 calls original D713: bit08=0 jumps RET D723 and caller writes IRAM68/69=BB21 (1024 cases); bit08=1 reaches strict unmapped SFR E8 write at D71E with original PC/state unchanged and callback not selected (2048 cases);3072 cases/97280 steps. **D724 is different independent function** with direct callers 677F/6801, original bit0B=0 128 native returns, bit0B=1 128 atomic unmodeled SFR E8 traps at D72F;256 cases/1152 native steps. Finite natural unchanged W2 reset original profiles (4 contexts/256 full turns,185600 instructions) have zero 4B91/C7DC/858E/8593 entries in those finite model runs; not proof of unreachability. Total five double-run exact byte-identical result files,6660 scenario rows/429312 native instructions,13 deliberately incorrect oracle controls rejected. W01 Phase24W/X and EMU new E4A same-CPU reset/virtual IRQ research preserved; no fake hardware E8 implementation, real interrupt, W1C semantics, EQ admission or physical device action. Next coordinate SFR E8 ownership/mapping before any previously blocked D713/D724 continuation.

## DIAG.8ab — original-native SFR E8 paired save/reset/restore gate interface

REPORT_DIAG8AB.md and two new source scripts original_e8_save_gates_8ab.py and original_e8_write_frontiers_8ab.py. Independent unchanged original native W2 CODE verification (both views) shows two **separate** save-and-restore channels: D49F JB08; set bit08, copy IE.bit0→softbit05, EA.bit7→softbit04, original **D4AC MOV IRAM6E,SFR E8**; D4B3 JB0B, set bit0B, copy IE.bit0→bit0A, EA→bit09, original **D4C0 MOV IRAM6F,SFR E8**. Both would next LCALL **DC55 MOV SFR E8,#02**, unknown hardware semantics; corresponding original D713 D71E and D724 D72F later restore saved values from IRAM6E/6F. Native executed all 15 literal original gate caller sites (8 D49F/7 D4B3),1920 bounded cases/9600 original retired machine steps; 960 already-latched genuine native RETs to caller+3,960 first-entry strict original atomic SFR E8 **read** barriers at D4AC/D4C0, no hardware reads or 6E/6F values overwritten. Exact original W2 E8 literal opcode inventory: reads D4AC/D4C0; restores D71E/D72F; immediate writes **0031=03, A968=02,D4DF=02,DC55=02**. 25 original `LCALL DC55` byte-literal sites verified; native 29 PC root fixtures×2views×4banks×4IE×2IRAM seeds =1856 strict original atomic SFR E8 **write** barriers/1792 actual retired instructions. At original A963 caller the actual native IE-clear path executes before A968 E8 trap, IE=00. Total3776 cases/11392 original retired steps, 2816 strict atomic SFR E8 refusals, 2 byte-identical report replays,7 false oracles rejected. W01 Phase24WX already models saved E8 through C-lift; our independent native proof DOES NOT cross unmodeled E8. New SFR hardware source/mapping/normal ingress remains unknown, no physical operations or EQ admission.

## DIAG.8ac — W1/W2 exact SFR E8 lexical and original native pre-E8 interposition

REPORT_DIAG8AC.md, original_w1_w2_sfr_e8_8ac.py and original_e8_gate_interpose_8ac.py. Exact owner-original W1 code views44540/10236 differ while W2 code views65520 bytes identical; original W2 literal read SFR E8 sites D4AC/D4C0, restore writes D71E/D72F, immediate writes0031/A968/D4DF/DC55. Original W1 view0 raw 43 E8 substring at6300 is NOT an original ORL E8 instruction: contained inside original `62FF:75 43 E8` MOV direct43,#E8; W1 view1 none in scoped list, not decoded alias-complete. Original native W2 first original LCALL D49F/D4B3 from 15 anchored callsites runs seven true instructions to pre-unknown-E8 read (no hardware SFR used), retains original SP/IRAM and saved IE bits, then explicit ARTIFICIAL PC switch to second literal LCALL site on SAME CPU (not natural interrupt or proven reentrance), 14400 scenarios/158336 original native steps. 10816 second original latched RET,3584 opposite-channel fresh original prefix reaches its own E8 read boundary with independent bit08/0B latch; original IRAM6E/6F unchanged, no E8 read/write modeled. Two positive logs byte-identical repeated, six deliberately wrong oracles rejected. This is counterfactual software control-flow and source-only SFR inventory, NOT physical E8 semantics, interrupted firmware, IRQ event, or safety proof. Keep G0/G3/F03/F05 and ADR0004 EQ1/2 not admitted.
