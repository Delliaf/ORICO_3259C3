# NAS Edition unified offline builder

Research only, **do not flash**. G0–G6 still apply. The default is in-memory, not writing an image. With --experimental-output-dir use a fresh directory outside the repository. No proprietary inputs or generated images in Git or public CI.

## Commands from repository root

```sh
python3 patches/nas_build.py original-reference /owner-local/binaries_only.zip
python3 patches/nas_build.py nas-classic /owner-local/binaries_only.zip --manifest /owner-local/reviewed-v2.json
python3 patches/nas_build.py nas-native /owner-local/binaries_only.zip --emulator-root /path/to/pinned-emulator-checkout
```

Classic means guarded packing, not semantic approval. Use v2 schema (see original-reference.json and builder_v2.py). Native accepts no arbitrary manifest; it builds and verifies the single experimental status_dispatch module, preserving all other original code. No unknown/free placement, no standalone reconstructed firmware. It compiles C with embedded original-ABI ASM twice, checks Intel HEX record integrity, exact linker map, code bounds, opcode/branch whitelist, and expected original/candidate hashes; then executes 1,048,576 original-vs-new native CPU cases plus two exhaustive 131,072-case uCsim fixtures before packing. It rejects errors instead of falling back to an unqualified image. Full report local only.

Toolchain: SDCC 4.5.0 #15242 (sdas8051 from same package), uCsim 0.8.15 (ucsim_51), GCC, Python 3.13.5. Pinned emulator core in PR16 commit 1a0fad859299aa00cd626e893e3bfd93f321746b; the three consumed core files are verified by Git blob in build.py. Obtain that source in an isolated worktree; do not merge its branch or resource archive. Tested Debian trixie packages: sdcc, sdcc-libraries, sdcc-ucsim 4.5.0+dfsg-1. See handoff for package hashes and exact scope. Firmware-free tests:
```sh
python3 -m unittest discover -s patches/native -p test_native.py -v
```

Native module inventory:
- status_dispatch: conditional offline behavioral equivalence, not a bug fix, not approved for hardware.
- always_on, drive_identity, trim_unmap, write_cache, flush_fua, queue_manager, port_recovery, reset_diagnostics: no validated native integration yet. Existing streams own semantics; all disabled.

The first replacement occupies W2 A178..A1CC in both copies; CCAC call at A1CD, original RET at A1D0 and CCAC body unchanged. No added stack/data/XRAM allocation by replacement. No proof of every interior entry or indirect branch, interrupt timing or silicon behavior. See [handoff](../../release/handoffs/2026-12-02-W08.2-native.md).
