# DIAG.6m / 7d — Sense ownership and offline response decoding; ATL recovery verified

2026-12-03; PR14/Issue1, DIAG paths only. Experiment pin 426a01a740a3f69d1535d9b00d33c1b37feeaa66; publication parent 426a01a740a3f69d1535d9b00d33c1b37feeaa66, Phase22 handoff 00d091e5574825268d5e26606dfe4af0192ad9af. Reorganized main AGENTS e21b5435332ff8ebbea2f72d0f669f4f80c5aa5b, STATUS bac65523be7528c2dc4c026f36f950be54ea281f, WORKSTREAMS 713a8c28557c41a41ebd261108889306bb4d8425, current.json 4897c7d56d0b37771a308a94877fb003f2340822, BOARD-20261203 4dcf6cd7cd4fab251d975701991b0a0544618225, ARTIFACTS fd50dd7b591af24c2d36035196b1064f5dc05f66 read at preceding checkpoint. W01 Phase23E.2, W05 63950e1c9be64cf42cf509d1a61dba9f8207a1be, W07 native 8bf12e77e56c54e555493c44c829572a8b6bd422, Ghidra 86bf70e6019388d5a821d055bfa9963be3306ea6, W08 f00db7d7b5f867e643b2862644b45535073d898e handoffs consumed. No hardware commands, firmware modification or sibling edits.

## Infrastructure

Coordinator issue17 comment7361528603 and PR34 head813225593683863d083256941624b1ed1fb70f2a read. ATL list returns orico-infra-lab Running/Ready, developer security profile, disposable4GiB; own /workspace/orico-lab/worktrees/diag command exit0, pinned detached HEAD 426a01a740a3f69d1535d9b00d33c1b37feeaa66, Python3.13.5. Nineteen previously documented CSV modifications outside DIAG left untouched; no DIAG modifications before this task. No create/stop/restart or package installation. Cross-chat access verified and reported issue17 comment7361612703. No original ZIP/Phase16 archive located under shared lab directory at check time; original replay uses separate owner-local container /tmp/diag_resume and verified inputs. ATL used for offline decoder implementation and regression. No proprietary inputs transferred into shared worktree, Git or public CI.

## A — original Sense generation

74FD initializes128 bytes at XDATA3A00, writes fixed-format70 at byte0, additional length10 at byte7 and length18 at341C/D. Reads error index k at3488+IRAM40 (no local range guard in reader); 3-byte table lookup with low product byte only: CODE5BEB+i+((3*k)&255) for i0..2; copies eight shared bytes4C0B..4C12 to response offsets3..6,8..11. 1280 cases all256 k, context0,7,14,15,255, exact full staging and unchanged source fields, preserved IE/SFR99. No assumption arbitrary indices valid or contexts reachable. Shared information bytes not established as belonging to same operation.

A001 builds16-byte type03 header, tag from35D1/D2, status from IRAM42 (zero ->0, nonzero ->2), presence of sense independently from3488+IRAM40. Nonzero error calls74FD and copies48 bytes from3A00 to4B20; declared sense18. Zero error writes declared sense0, leaves old tail untouched. 1280 fixtures, status alternates with index parity (not full Cartesian), header and relevant tail checked. A001 is local status staging, not proof actual host-visible GOOD/error semantics.

5618 prefix through56C2 uses descriptor pointer at3FE0/1 to obtain tag at pointer+2/3, error index from3488+IRAM40, shared3FD0 to offset16 of its response buffer3522, status02 and declared sense18. Table address uses full product, CODE5BEB+i+3*k. 1280 fixtures, explicit descriptor and context. Stop before56C3 LCALL DC55 (E8). Not an autonomous scheduler/transport. Address formulas differ for 170 indices86..255; equality for0..85 only establishes address equality, not semantic validity. Important for W08 CODE-as-data provenance: high index synthetic observations may read other data/code, but actual reachable index range unknown. Do not equate complete local response with a valid wire response.

CCAC writes index to3488+IRAM40 only if IRAM40<15. Nonzero index sets IRAM41=3/42=1 even if no slot write; zero leaves these two flags unchanged. 1280 fixtures incl out-of-range contexts. Thus reader and writer bounds differ; investigate actual context ownership and producers, not a physical cross-port error claim.

## A — REQUEST SENSE and status staging

B660 calls D283 with5, checks35E4 and35E0, any nonzero yields local CCAC error4. Valid branch calls74FD, sets length min(18,35E3), IRAM41=4. 2048 valid length fixtures and1530 single-invalid-field fixtures. No claim complete SCSI validation or live REQUEST SENSE safety. Sense generation does not clear error slot; later status helper935F ends CCAC with zero and clears slot only if context<15.

72 local A001->935F sequences, both bit00 modes, both initial EA states, representative nonzero indices and contexts0,14,15. Mode1 sets7028/29 and5061/62 to34,7026=2, busy bit0 initially clear in synthetic RAM readback. Mode0 sets0068=34 but copies36 bytes to1480 (rounded; two zero pad bytes in fixture), writes006B=0. Both preserve EA and clear slot only for context<15. No physical transmission, transfer completion or independent context synchronization. Earlier DIAG6d no-sense result retained. Next actual A58D/5618 continuation after E8, W01/W05 async ownership and ordinary management transport; coordinate rather than duplicate Phase23E.2.

## A — offline workbench

Existing diagnostic_decode.py extended with explicit kinds sense_fixed (18-byte stock70), status_header (16-byte plus declared0/18), alternate_status (34-byte staged prefix, distinct first payload status byte). No changes to transport, existing workbench automatically lists new kinds. Retains raw key byte without normalizing out-of-range values; no guessed error meaning. Redacts sense information and command-specific information. Handles truncated header/body and trailing bytes, rejects unsupported type/length. Alternate layout is not interpreted as fixed sense70. All capture provenance unverified, live_allowed=false. Tests include 256 raw key values, every truncation point, malformed lengths, privacy and workbench import. These are synthetic decoder tests; direct original-output integration with decoder not yet run.

## Reproduction

Original owner-local ZIP SHA256 81c287b77dfb050ee8c3ea184bc5c863466ef1245a30c0f3fc4c08531e87c311, SPI SHA256 6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f, duplicate W2 equal, Phase10 VM unchanged hash814ff9bf97790a4d59a6b0d961480fb1e86f9b7c89acb8a20df93ce772f94c3e verified. Phase16 extracted files reused, archive not freshly rehashed this turn.
    python diag6m.py /path/phase16 /path/binaries_only.zip run1.json
    python diag6m.py /path/phase16 /path/binaries_only.zip run2.json
    cmp run1.json run2.json
8770 cases per run, exit0 twice, identical JSON. Source SHA256 2d934d98c07f50abb9b967b9d6cb2bb7341b61e6fecd0d6713e01508e669e0e7, blob994e24d1065c7d7aa5cbd1811459f5250883c454; result SHA256 28c13ba3f431eaf9ce5a0044c206c25376e666412681dbb1f9a23d12e2256bea, blob56a93d585303382f3152740ac56f9c157da8e8f1.
ATL own DIAG directory:
    PYTHONDONTWRITEBYTECODE=1 python3 -m unittest -v test_sense_decode test_diag_session test_uart_timing test_diagnostic_decode test_trace_adapters test_offline_workbench
Before change24 tests:21 PASS/3 SKIP. After change29 tests:26 PASS/3 SKIP twice, exit0. Skips: two owner-local catalog fixtures not supplied and GUI display not requested. No new independent native/Ghidra replay, Windows execution/EXE, hardware or live whitelist. Decoder SHA256 d006a650c7c308c300b07ad2b3aa61c266bb790846eb064c74cf44dbfa264000, blobd378b10bbccfd636b84da1d5c9063fe3aa3fd5b4; test SHA256 7b6abca7aa95700d02d9bf74e1c69abcd77c676d87de33fb6a36555cdc476f38, blob7d7522463617513d3a860d7eb4db7e08c6cf6c74. Exact tested Git blobs verified (base64 for ATL text to preserve newline). No raw table bytes or private data published.
