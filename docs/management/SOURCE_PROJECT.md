# Canonical source architecture v1.0

Approved target layout; directories below are planned, not created as empty placeholders. Existing research, patches, tools, emulator, docs and release remain, no mass transfer. INT owns canonical tree; W08 owns packing/link tooling; producers retain research paths. Existing firmware/baseline.json is source identity, firmware/README and docs/architecture.md remain.

    firmware/
      baseline.json
      reference/            # authorized manifest + generator links, not original binaries/lifts
      reconstructed/
        original/           # independent faithful original semantics incl known bugs
          boot/ usb/ scsi/ sata/ raid/ scheduler/ queues/
          recovery/ power/ diagnostics/ memory/ hardware/ rom/
        nas/                # changed behaviors/policy, separate modules per subsystem
          boot/ usb/ scsi/ sata/ raid/ scheduler/ queues/
          recovery/ power/ diagnostics/ memory/ hardware/ rom/
        include/            # shared types, stable contract headers, versioned interfaces
        hal/                # CODE/XDATA/IRAM/SFR/MMIO/ROM access boundaries
          host/             # strict reference adapter to emulator or fixture
          target/           # 8051 C/ASM, known hardware only
        target/             # startup/interrupt/ABI thunks/link sections, per-window/bank
        profiles/           # selection of qualified modules + exact dependencies, not images
        tests/              # module, contract and integration tests/fixtures (sanitized)
        registry/           # module adoption records, selection and source provenance
    shared/                 # canonical facts, symbols, ABI, annotations, schema adapters
    patches/                # existing W08 builder/compilation/pack/link tooling
    emulator/               # independent CPU/bus/device oracle, not production HAL
    tools/ghidra-jms56x/     # reproducible import/export, no shared DB
    release/                # profile manifests, review/qualification evidence (no images)

Layer contracts: types include explicit widths, endian, owner/tag/context/generation, logical LUN distinct physical port, valid/error enum not silent GOOD, bounds and lifetime. Names of semantic types are architectural requirements not claimed original struct layout. Each original entry module declares original coordinates, possible contexts, reads/writes, flags/registers/clobbers, stack, timing assumptions, memory/data dependencies, unsupported states, source and test refs. Shared tails/internal entries model multiple entry contracts and shared bodies; no forced partitions. HAL explicit address spaces and view/context, ordered read/write side effects, time/event/IRQ interfaces; unknown host access traps, unsupported target contract blocks selected module (no fabricated stub/ready). Host logic cannot pretend to reproduce target cycle/ABI. Target thunks define call/return, banks, DPTR, PSW, SP, IE/E8 and reentrancy only from verified contracts. Original and NAS code separate directories/namespace and selection, no silent fix; policy differences recorded as intended tests. Build profile pins baseline and module versions/target spans, expected old bytes, selection, ABI, compiler/flags, linker map, hashes/CRC and allowed outputs. Existing builder's nas-native mode is Hybrid until independent executable exists. No new linker scripts/hardware constants until INT/W08 qualified contracts.

Migration: INT first inventories old phase C/ASM without relocating; source is immutable pinned research blob. Classify machine lift vs manual semantic code vs target compiled; don't copy proprietary generated lift into public repo. Candidate module -> compare duplicate/overlap/ABI and data reads -> exact source/adaptation diff + independent tests -> source adoption record -> host-only qualification if applicable -> target compile/map/exec and composition -> registry/profile pin. Keep old paths and compatibility wrappers if allowed, mark superseded with link (not erase); no module moved only to inflate coverage. All stages in PROCESS. Unknown hardware remain explicit, cannot pass target selection if required. New subsystem boundaries or incompatible contract require ADR; ordinary module acceptance is INT/AUDIT/W08/LEAD. Source-only canonical project is not a firmware candidate release.

Annotated original: Ghidra imports owner-local exact SHA into separate project per role/run with pinned W1/W2 profiles; INT exports stable IDs, addresses/aliases, labels, comments, type/ABI and xrefs, code/data intervals, confidence and conflicting/unknown evidence, implementation links. GHIDRA provides deterministic generator; same input/annotations/tool SHA reproduces listings/P-code/local C/project. Publish permitted metadata, hashes and generators only; original binary/decoded/full listings/Ghidra DB private. Regenerate on changed registry/evidence/profile pin; compare manifest, negative unknown handling and annotation idempotence; not manual shared DB edits.
