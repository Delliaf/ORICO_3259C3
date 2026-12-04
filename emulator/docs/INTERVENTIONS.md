# Emulator intervention registry — E4A-STARTUP (2026-12-02)

Scope: original logical W1b0 startup, booted fixed-route service laboratory and separate W2 prefix. Each active observation is explicit; none is a hardware contract. B/C = interpretation/hypothesis; A = bounded code or test observation only. Owners below are coordination issue contacts, not new task assignments. Source checkpoint 82548b8dbc82f071f5ee396d8aa333789811c25d. Update this registry with each completed stage.

| ID | Location / intervention | Reason and missing evidence | Coordination | Status |
|---|---|---|---|---|
| I01 | CodeMap.image_view, PC0000, flat logical reset, independent W1/W2 views | Physical CPU/code windows, ROM/reset mapping and handover unknown. | W01 #1, Ghidra #20 | C active |
| I02 | startup.py w1_regions and startup_probe W2_RW/WR; clear ranges D000..EFFF / 3000..4FEF | Original zero loops observed; ordinary RAM/latch and physical aliases/read side effects unproven. Finite explicit candidate addresses only. | W01/DIAG #1, Ghidra #20 | A loop, C map |
| I03 | BootObservations FC02, FC03, FB20, FBFF, FA A6/B3, FCD6; other initial candidate byte latches | Initial mode, variant, check outcomes and device status need actual producer/reset values. Busy FB20 not automatically cleared. | W01/DIAG #1, Ghidra #20 | C active |
| I04 | W1Boot.step CPU629D, flash0400..05FF -> E800..E9FF, FE=1 | Original transfer setup and verified config page/signature known; physical SPI/controller transfer, selection/FE producer unknown. No delivery mode by default. | W01/DIAG #1, W08 #8 | A data, C event |
| I05 | W1Boot.step TX_PC, optional UART completion delay; SFR98 TI set | Original DIAG TX/poll/clear sequence; clock and physical pad/IRQ not known. No completion if delay=None; no real baud claim. | DIAG #1, Ghidra #20 | A code, C timing |
| I06 | ABI15 startup_latches (E8 at W2 A968, A6/B4 at W1 6C74, UART and other exact SFR sites) | Byte storage only; physical meaning, selector side effects and E8 guard restoration/IRQ routing missing. | W01/DIAG #1, Ghidra #20, W05 #5 | C active |
| I07 | old MainLoopService.initialize and synthetic SP7, node pointers, CONFIG/selector fixture | BootedService now executes original reset through actual initialization; no these initial state writes on booted path. Older isolated probes retained for differential regressions. | #15 | eliminated on booted path |
| I08 | BootedService setup(w2, media_pair), W2 PC CF3E, mapped synthetic IRQ status routes | W2 separate startup now reaches C017, not joined; actual W1/W2 handover, IRQ priority/context and physical port mapping missing. | W01 #1, Ghidra #20, W05 #5 | C active |
| I09 | MainLoopService.issue: D400 packet inject, FE=1, FCF8/FCFC inputs; _event(6DC7) explicit caller frame | Ordinary USB/SCSI ingress and physical integrity/interrupt source not modeled; explicit valid host CRC preflight is hypothesis, not hardware auth. | W01/DIAG #1, Ghidra #20 | C active |
| I10 | MainLoopService.issue F7 F704/F705; BootedService b9_observation; FD11/F75B input values | Hardware readiness and route/context selection unknown. No automatic clear. | W01 #1, W05 #5 | C active |
| I11 | MainLoopService.poll ready=True C4/C5 observation, observe_guard EA5B | Original C4=1 cleanup and EA5B software writers observed; actual clear and caller provenance not resolved. FD waits retained. | W01 #1, W05 #5, Ghidra #20 | C active |
| I12 | taskfile.capture/decode/submit, explicit port and outbound sector, Scheduler latency/timeout | Original taskfile copy known; physical SATA FIS/NCQ, DMA descriptors and port mapping unknown. Abstract ticks not seconds. | W01 #1, W04 #4, W05 #5, Ghidra #20 | A copy, C routing |
| I13 | MainLoopService._run_pending: W2 result route, status registers, _event(A7AA/A430) | Actual bounded original ISR and marker writers; real cross-context event sources and error recovery unknown. Failed result never overwritten with success. | W01 #1, W05 #5, Ghidra #20 | C active |
| I14 | response status/fields injection; readback/apply_payload staging; integrity.finalize FB stream/host CRC | Original descriptor and finalizer executed; actual returned taskfile, physical inbound DMA, CRC engine and USB delivery unknown. | W01/DIAG #1, W04 #4, Ghidra #20 | A local code, C transfer |
| I15 | Media power_loss/power_on and fault injection, FileMedia reopen, virtual scheduler reset | Explicit virtual device events; physical detach, flush/park, shared reset isolation and actual PR11 failure recovery unproven. | W04 #4, W05 #5 | C active |
| I16 | BootState snapshot/restore; component CPU/Lab snapshots | Joint boot state including pending UART/config event replay implemented; complete joint booted service/transport state, persistent file replay and independent IRQ/background scheduling not complete. | #15 | partial |
| I17 | Fixed route per session, explicit request serialization | Both virtual ports exercised sequentially; no simultaneous original F7+FD, ordinary USB BOT/UASP or NCQ original execution. Need actual context map and transport. | W01 #1, W04 #4, W05 #5, Ghidra #20 | open |
| I18 | Baseline-only W1Boot parse and bounded original harness | W05 EXP02/R1/R2 and W08 EXP05/Hybrid/Native need explicit packed-image SHA/layout and same-scenario adapter. No candidate production claims. | W05 #5, W08 #8 | open |

Current measurable delta: previous partial W1 initialization replaced on booted path by 27955..28662 original instructions from logical reset, actual ring root+background and SP5F. 8 booted sessions,104 successful local commands,8 retained faults;216 explicit receive/completion entries and52 FD readiness observations. Positive standard boot uses one config transfer and115 UART completions. No physical transport, full reset chain or S01-S18 acceptance implied. See E4A_STARTUP.md.

## E4A-W2-C013 amendment (2026-12-03)

| ID | Location / intervention | Reason and missing evidence | Coordination | Status |
|---|---|---|---|---|
| I02 | W2StartupBus new C013/BAB8 finite site/value permissions; 37/39/44 individual bytes | Exact original writes, RMW 0072/0082 and 35B5 zero-loop read observed. No broad MMIO, physical reset values/side effects not established. | W01 #1, Ghidra #20 | A code, C map |
| I19 | C03C XDATA0017 and BAC1 XDATA5056 explicit initial observations | Actual OR 01/02, explicit byte seed only; missing input traps. No inferred hardware status or auto-completion. | W01 #1, DIAG #1 | C active |
| I08 | Separate W2 logical reset now reaches D0C3/XDATA5023 | C013 actual return; BAB8/D0C0 nested, 240B not reached. D0C0/5023/5027, W1/W2 transport and IRQ producer unresolved. | W01 #1, W05 #5, Ghidra #20 | partial |
| I09 | 551C/55CE->C65E static ingress leads, DIAG2E descriptor selector | No CDB receive or USB response demonstrated; 0000 write latch is NOT a speed/status model. | W01/DIAG #1, W05 #5 | open |

12 original reset cases/12 replays; latest 25825 instructions (+189), no new runtime event injections. W1 historical profile unchanged; no reduction in I09/I13 explicit service callback entries yet. See E4A_W2_C013.md. Full physical boot and transport remain unqualified.

## E4A-W2-BAB8 amendment (2026-12-03)
- I08: Native exploratory bank0 progression to BAE8/XDATA704A, 25988 retired instructions. Independent Phase16 local C0A7 call reaches C0AA after BAEC RET in 512/512 supplied-input cases. No native continuation qualification yet.
- I20: Eight explicit RMW inputs 5023/27/2B/2F/33/37/3B/3F and 704A; exact read/OR/write/read/AND/write (704A OR20) observed in reference. Ordinary byte storage and initial values are C hypotheses; missing inputs stop. 5056 also appears in W05 abort path; no per-port meaning. No automatic hardware effects. W01 #1 / W05 #5 / Ghidra #20.
- Native adapter staged opt-in; pending full replay. No decrease in physical ingress or callback interventions. See E4A_W2_BAB8.md.

- I08/I20 amendment: native BAB8 now qualified on 26 reset-origin cases, 26 replays, both banks; exact C0AA/SP73 at25992. Explicit observations and C physical-model classification unchanged. Next D9E9/7026. No physical ingress or callback intervention reduction.

## E4A-W2-C09B amendment
- I08/I20: actual original C09B return; explicit 7019/7C20 observations, 7C20 nonzero never auto-clears. Exact MMIO site/value guard, no general hardware model. C871/7054 read remains denied. 16 cases/replays, no new event injections, no physical ingress reduction.

## E4A-W2-240B amendment
- I08/I20: actual original logical 240B entry reached; explicit same-byte readback of prior7054..56 and four explicit inputs, no physical configuration provenance. Old strict default preserved. New 24 native cases/replays; no completed foreground turn or transport/event reduction. Next DEE1/714C; no automatic ready.

## E4A-W2-240B-PIO amendment
- I08/I20: actual original D847/A234 returns, two distinct one-byte FIFO transaction shapes, explicit initial control and per-transaction completion/readback model. Missing input and permanent busy retained; no physical NOR command or timing claim. Next DCD9/SFR98 UART; no new ingress/transport reduction.

## E4A-W2-240B-UART amendment
- I08/I20: separate optional startup mode4, exact SFR98/99 sites; explicit instruction-tick TI event after actual TX, not hardware time. Permanent wait and pending TX retained. Original computed 5AAD selector observed; next strict AB3C/4FF8 or extra SPI. No autonomous UART or physical transport claim.

## E4A-W2-AB39 reference amendment
- I08/I20: independent bounded fragment contract only. Explicit4FF8, prior3480, two transaction poll profiles and3601..4 data observations; no physical DMA or freshness assumption. 7F/9D matching adjacent bytes and C2 three special paths observed. Native continuation still open.

## E4A-W2-AB39 native amendment
- I08/I20: optional exact transfer setup and distinct external fresh eight-byte completion observation, no physical DMA implementation. Missing readback denies despite initialized RAM. Native matrix pending; actual exploratory AB85->7916 verified.

## E4A-W2-D746-B93E amendment
- I08/I20: exact ordered D746/B93E continuation, explicit7033 and70F5 after fresh prior transfer, retained missing-input traps. No physical register meaning claim.

## E4A-W2-DIAG-021 amendment
- I08/I20: independent bounded fragment replay with explicit cached reply, verified-image readback candidate and synthetic register/mode observations. DIAG host observations are not reset defaults, W2 image view is not W1 RAM, no physical transfer assumption. No native profile change.

## E4A-W2-DIAG-STARTUP amendment
- I08/I20: explicit verified-image header readback under AB39 hypothesis, fixed DIAG ID, prior original cache/RAM/latch writes verified. Ordered RMW, no physical reset inference; only actual clear CAE6 branch. No legacy profile changes.

## E4A-W2-REPEAT-INIT amendment
- I08/I20: second DE01/CB08/C86E uses prior actual CPU writes under explicit repeat-readback hypothesis; no initial FF reseeding or physical readiness. CB6B actual inline CODE copy.

## E4A-W2-SECOND-BLOCK amendment
- I08/I20: second image-slice readback candidate under D3E2 address/count contract, separate full-block event and716F status; no physical NOR/DMA assumption or implicit fresh RAM. AB08 DPS remains strict.

## E4A-W2-CONFIG-COPY amendment
- I08/I20: optional exact AB00 second-pointer selection, original config consumer reads freshly delivered block, no synthetic copy; no broad SFR, IRQ, physical DMA or silicon semantics. Legacy mode4 and missing-copy traps retained.

## E4A-W2-THIRD-CONFIG amendment
- I08/I20: third independent exact image-slice readback candidate under DE13 address/count, 7160 conditional feed-only 7033=0, no hardware checksum result or physical DMA assumption. Prior data overwritten only at observed delivery, missing fresh data fails closed.

## E4A-W2-FOURTH-CONFIG amendment
- I08/I20: fourth independent exact image-slice readback candidate under DE1C address/count, 6B44 conditional feed-only7033=0; original power configuration values, no physical DMA/checksum/timer or inferred freshness. Omitted data/consumer and permanent busy traps retained.

## E4A-W2-FIFTH-CONFIG amendment
- I08/I20: fifth distinct exact128-byte image observation under DBE9 address/count hypothesis. Original D26D two-accumulator checksum and 9270 comparison/copy execute natively, both altered observations reject; no physical DMA/NOR assumption or implicit fresh RAM. No USB/callback intervention reduction.

## E4A-W2-CONTEXTS amendment
- I08/I20: two independent context-specific explicit image slice observations despite equal bytes; original feed/copy and conditional flags, no physical DMA/NOR or hardware readiness. Missing second delivery retains first context and denies second read.

## E4A-W2-PUBLICATION amendment
- I08/I20: actual original configuration publication, no additional external events, explicit prior readback hypothesis. B575 entry with original stack; no physical timer or transport semantics.

## E4A-W2-B575-REFERENCE amendment
- I08/I20: independent bounded synthetic caller reference only, explicit7CFF and UART TI. No native full reset return or physical semantics claim; source qualification pending.

## E4A-W2-B575-RETURN staged amendment
- I08/I20: optional exact DCEF UART second helper, explicit instruction-delay completion and7CFF observation. Native return adapter/tests staged, not qualified; old profile remains strict. No physical link/mode or transport inference.

## E4A-W2-CALLER-REFERENCE amendment
- I08/I20: bounded independent caller fragment, synthetic SP/register inputs and explicit 7E25 readback/0002/7054/7058 observations. Actual indirect callback and UART branch; no callback body completion, no hardware provenance, no native adapter qualification, no I09/I13 intervention reduction.

## E4A-W2-LOOP-REFERENCE amendment
- I08/I20: independent bounded synthetic caller and explicit initial observations, frozen PC/op/address scope and three separately controlled external register updates. Actual callback return, replacement and stack preservation through repeated loop turns; no manual callback/PC/SP assignments after entry. No reduction of native reset/physical ingress I09/I13 interventions claimed. Unknown producer/IRQ/transport remain unresolved.

## E4A-W2-IRQ-LOOP-REFERENCE amendment
- I08/I20: bounded explicit vector0043 delivery hypothesis only at loop boundary with EA enabled, original frame pushed and actual RETI; status7CE0/7CD0/7CFC observations and prior experimental7E27/7E10 event. 35B2 producer and IRAM10 clear executed by original code, not host injection. No claim physical delivery/enable/priority or reduction in native I09/I13; no arbitrary state or callback assignment.

## E4A-W2-EVENT-PRIORITY-REFERENCE amendment
- I08/I20: separate bounded synthetic 721D callback frame and explicit interrupt-delivery hypothesis with actual EA gate; initial pending and MMIO observations are fixtures. Original producer/consumer writes and return frames checked; no direct event injection into flags after entry, no claim of physical delivery/loss or reduction of native interventions.

## E4A-W2-UART-HISTORY amendment
- I08/I20: tighten existing explicit UART observation replay; reject malformed timing and inconsistent TI while outstanding, no new completion source, no physical UART timing or native intervention reduction claimed. Isolated mocked tests only.

## E4A-W2-UART-EPOCH amendment
- I08/I20: observation epoch identity and temporal boundary checks only; IRQ excluded, no new completion source, physical or native qualification claim.

## E4A-W2-RETRY-REFERENCE amendment
- I08/I20: synthetic root721D/explicit initial observations, explicit timer3->0 only after one retained turn, no fabricated counter/callback assignments. Native interventions unchanged; no physical timer or transport semantics inferred. No new I09/I13 reduction.

## E4A-W2-UART-NATIVE-COMPOSITION amendment
- I08/I20: source-only native synthetic fixture qualification of existing UART observation and replay contract, not original boot or new physical event semantics. No I09/I13 reduction.

## E2-DMA-COMPOSITE-REPLAY amendment
- Synthetic host-side DMA ownership and in-memory replay only. No new firmware execution or physical DMA/IRQ producer. Existing interventions and native/physical blockers remain. Reject multi-file rollback; serial replay restricted to same modeled timeline.

## E2-NATIVE-DEVICE-MACHINE amendment
- Synthetic CPU/device completion mailbox and one-tick-per-retirement rule only; explicit host ingress, no physical mapping, original callback or IRQ producer inference. Actual native synthetic execution and composite replay. No I09/I13 intervention reduction or F03/F05 closure.

## E2-DUAL-NATIVE-MACHINE amendment
- Source-only dual native contexts with synthetic doorbell/response, alternating schedule, fixed abstract request plans. No original W1/W2 execution or physical bus, IRQ, ingress attribution. No I09/I13 intervention reduction or F03/F05 closure.

## E2-SCSI-REFERENCE amendment
- Synthetic host-command oracle only, not original CPU ingress, USB transfer residue or physical LUN attribution; no I09/I13 reduction or F03/F05 closure.

## E2-BOT-REFERENCE amendment
- Standard-framing laboratory reference only, synchronous SCSI, abstract recovery, no actual USB or original ingress, no physical timing/cache mapping. In-memory transport replay and temporary file persistence test distinct. No F03/F05 closure.
