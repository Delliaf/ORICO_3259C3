# W01 remaining functional and hardware dependencies

Updated at A6n/23A. States are evidence scope, not percentages or release status.

| Block | Current evidence | Remaining decisive work |
|---|---|---|
| W1 service protocol | 16 local routes; 12/16 bounded bodies; 03/04 and 03/06 ingress now composed incl 7857/72C6 and queue, parser and terminal bounded | autonomous completion, full packet ingress/egress, integrity arithmetic and physical transfers; remaining routes not promoted |
| W1 startup | logical reset prefix known; A6BC->93C3 continuous accepted fixture and fatal boundary comparisons; two-node ring | FC02 reset/ROM/physical mapping, actual config copy/FE and logger, initial EC1A callback A0FB, IRQ event routing |
| W2 startup | E4A strict traps and Ghidra/W2 shared regions, DIAG E8 context | physical map, W2 foreground startup sequence, actual inter-window handshake, E8 and A6 semantics |
| Scheduler/IRQ | E4B_MAIN_LOOP actual ring dispatch, local software EA5B set/clear | actual producer caller/registration, C4/C5 clear, B2/B3/D1, D816 provenance, pending paths, W1/W2 events |
| ATA/USB/SCSI | W2 local dispatch and E4B synthetic virtual ATA, DIAG transport setup | continuous actual USB ingress -> UASP/BOT -> SCSI -> taskfile -> DMA -> IRQ -> USB response, LUN/context/port mapping, two concurrent ports |
| Identity/SMART | B2 SMART gate/checksum, local IDENTIFY construction, DIAG VPD | actual disk RPM/capacity provenance, SMART source, report vs physical device |
| UNMAP/FLUSH/FUA | W08.12 bounded capacity-table guard, RAID local FLUSH, E4B virtual persistence | physical capacity freshness/units, TRIM range, real completion/error/durability |
| MMIO | bounded logical traces, 362 unresolved W1 MOVX from prior Phase16 | reduce unresolved addresses with selector/flow proofs; F2/F3/FC87/FE/FB, DMA producers, unknown registers |
| SPI/NVRAM/ROM | codec, donor and W2 PIO evidence, DIAG.6j XDATA/CODE classification | physical SPI map, watchdog/reset, MFG vs Mask ROM interface; no assumption MFG=ROM |
| Native ABI/build | SDCC objects for new ingress/startup; Ghidra conditional ABI, W08 guard modules | target adapter, original ABI/stack/IRQ, linker memory map and replacement differential; no full Native firmware |

Priority next: initial callback and event provenance, then W2 and continuous I/O, not raw test count. A6n closes prior integration task but does not close whole RAID hardware dependency.

## Phase23B update

Scheduler: logical IRQ producers E7A2/E7A8/E7AF verified, native idle IRQ and separate real producer->dispatcher replay verified; strict D2/E6 traps remain. C4/C5 no direct clear in classified W1; F69D new nonzero source and D816 remain unresolved. Startup AC0F/A0FB bounded C added (W05 prior native evidence). Completion producer chains FD/F7 identified statically, require chained execution. Third target C object compiles; original interrupt ABI, adapter, link and physical events open. See REPORT_23B.md. No promotion of 12/16 service bodies or full Native.

## Phase23C update

Actual original local service packet selection, task registration, scheduler, FD/F7 mode1 producer chains and terminal response/root-only cleanup executed in flat logical VM; 270 sessions/2064 differential task turns. Native ABI15 strict FD83B9 E1 and F7 89F1 B1 boundaries, six F7 default error cleanups. Alternate modes first token only, mode3 DMA excluded; external status and synthetic integrity stream not actual CRC/ATA result. Next W2 foreground/USB/SCSI, actual IRQ routing and W1 alternate paths. Physical transport, C4/C5 clear, D816, adapter and link remain open. No promotion of 12/16 local service bodies, no deployable firmware.

## Phase23D update

W2 original queue producer/consumer and foreground reconstructed, actual scan caller53C7, TUR local response and READ/WRITE6/10/16 to descriptor6300..6313 and ABD3 observed completion gate. 1142 bounded sessions, 69142 compared writes. Explicit external MMIO observations, not hardware transport; 54D0 ingress, C013 boot, bit23/7B IRQ, error recovery and real response still open. No native replay/SDCC/link or deployment. See REPORT_23D.md.

## Phase23F update

Actual C041/6595/9CDF/541D->54D0 or5511, 551C/TUR/A58D/B974 local chain reproduced, repeated command same CPU. 3000 slot producer, physical readiness and counter readbacks, deferred5215, error recovery, true IRQ and port ownership remain open. SDCC object compilation restored, target linking/ABI and independent native replay not proven. See REPORT_23F.md.

## Phase23G update

Integrated original mode1 RW registration/descriptor/completion/retirement; eight two-record deferred5215 sessions; conditional changing7096 observation affects status, no physical false GOOD proof. Candidate graph and CF44 boot clear narrow slot producer search, unresolved dynamic/ROM/DMA paths remain. SDCC object compiled, not linked. Next AB86 other mode, recovery7CC0, actual producer and native. See REPORT_23G.md.

## Phase23H update

Alternate bit00=0 receive AB86 and local RW/TUR through B974 and deferred5215 reproduced. C prefix compared, remainder original assertion tests. E8/IE difference, response0068/1480, explicit slot/status/readiness. Actual slot producer/IRQ, physical semantics, target ABI, native/SDCC still open. ATL stopped, local GCC fallback. W05 recovery scope preflight consumed; no duplicate patch. See REPORT_23H.md.

## Phase23I update

RC10/16 response construction reconstructed; table producers, physical LUN, arithmetic freshness and actual data transmission open. RC16 local provisioning flags zero; exponent and PMI validation observations are conditional, not physical failures. See REPORT_23I.md. No target link/native proof.

## Phase23J.1 update

Capacity table propagation and composed local RC16 proven with explicit readbacks; primary/derived/7A copies and mode-sensitive select. Need actual source producers3E08/3F98/3F10/4C13, hardware compare/freshness, IDENTIFY/physical port and data transfer. Target object compile PASS, link/native pending.

## Phase23J.2 update

Original staged IDENTIFY geometry and provisioning source reconstructed, actual primary export and local RC16 composed. Real ATA fetch/3600 producer, actual context/port, full caller, other 1BB4 branches, arithmetic and data transmit remain open. No target link/native proof.

## Phase23J.3a update

See REPORT_23J3A.md, jm_w2_identify_fetch23.c, w2_identify_fetch23_test.py, w2_identify_fetch23_results.txt and reconstruction_registry23j3a.json. ATL stopped, #17 7364300192, no lifecycle action; isolated owner-local Phase16 444/444, both DIAG021 Flash passes exact baseline. C452/A11D EC/C27D/B70E/BA82 and mode0E B1 bounded C: 984 host comparisons,31200 writes,4416 reads,119976 generated reference steps, twice identical. Actual 37B2 word217=5400 RPM,3752 word169=1,3FA9=1,4C00..07 zero; non-atomic, mode/accepted transaction unproven. Static B907/D883/BE70->5CCB/18CF edges not continuous replay. Next callback/validity, DMA/IRQ, RPM writer, 5DB6/DF45 and physical port mapping. SDCC/native NOT RUN. Preserve DIAG/W05, no hardware/patch/merge/release.
