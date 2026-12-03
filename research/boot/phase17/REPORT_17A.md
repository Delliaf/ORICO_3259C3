# Phase 17A — isolated native compiler probe

Parent ef13b3b33b6c2e66b54626c4b31a0d10b224c133; PR #14. Baseline 105.1.0.7 SHA256: 6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f.
Current main AGENTS.md and WORKSTREAMS.md reviewed. W04 7054865681ff33fa59e364786c3957a1742c7557, W05 787f7075db9b2cf72ec6f4cabb891ec4d00784ed, W07 PR16 ef0369ab30bd92377507984786d2bbb5bf0b2584; E2B_CODE handoff reviewed, no dependency implementation imported.

ATL temporal-dev-server, isolated /workspace/orico-lab/w01-phase17, SDCC 4.5.0 #15242, sdas8051, uCsim 0.8.15. Ghidra 12.2 installed, original image absent in ATL. Owner-local baseline available in separate local runtime. No proprietary image transferred. make unavailable in ATL; direct commands used.

Run from archive root or research/boot:
`python3 phase17/verify_target.py . /new/out`

A: jm_models.c and jm_transport.c compile to REL separately; warnings 45/17 (110/126), because the compile-only backend always reports success. Not a hardware error backend. Isolated prior C/ASM probe linked, code footprint 188 bytes, result IRAM 08..09 = 00 13 at PC 00B4, input 12FF, result 1300 via DPTR. Result repeated in fresh temporary directory. Modules are not linked to the probe. No claim of original ABI, native controller compatibility, or actual completion. No release artifact; temporary probe removed. Next: independent queue/error functions with host differential and native synthetic checks. Root files unchanged.
