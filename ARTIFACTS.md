# Owner-local artifact inventory

Do not commit, attach to public Issues, upload to public CI, or publish proprietary originals, decoded binaries/listings, full diagnostics, private identifiers or prompts. Store backups outside Git. Verify actual files locally; a manifest is not proof of availability. Do not copy private inputs into shared worktrees.

| Artifact | Identity / availability | Consumers |
|---|---|---|
| binaries_only.zip | contains two identical 524288-byte SPI reads with raw SHA256 `6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f`; header match required. Hash here is raw image, not ZIP. | W01/W07/W08/emulator |
| ORICO_3259C3_Firmware_Audit_0.1.zip | owner-local original audit; verify provided checksum/provenance on receipt | W01–W08 |
| Phase14 C reconstruction archive | owner-local, contains generated C/IR not committed; verify internal manifests | W01/emulator |
| Phase16 complete archive | reported by [W01 handoff](https://github.com/Delliaf/ORICO_3259C3/issues/1#issuecomment-7343850115): SHA256 `1858c9636a20f107a8313d41a0ef2d89d6679f7aa39408e93c6211ecd02a3998`; 445 entries, 444 checks. Exact owner filename/availability confirm on receipt. Not independently rehashed here. | W01/emulator |
| Original MPTool / FWUpdate binaries | owner-local; pin original archive hashes, compare with W01 report | W01 |
| SMART/Windows incident sources | private, do not distribute; sanitized PR11 evidence is shared | W05 |

Emulator E2a reports original SPI and full local Phase14/15 generated reference unavailable in its session. Owner can attach the original ZIP and latest complete archive to that session; do not upload them to GitHub. Each task records received hash, verification result and missing inputs, then commits only sanitized evidence.
