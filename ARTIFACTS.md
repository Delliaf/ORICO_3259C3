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

## Owner-uploaded third-party reference archive (2026-12-02)

The owner has placed ten third-party files in a separate public archive branch, `resources/intake-20261202`. Pinned [catalog](https://github.com/Delliaf/ORICO_3259C3/tree/1c3b91a1f4e70e2ae8020f0b9eb01882ca414166/resources), [index](https://github.com/Delliaf/ORICO_3259C3/blob/1c3b91a1f4e70e2ae8020f0b9eb01882ca414166/resources/INDEX.md) and [SHA256 manifest](https://github.com/Delliaf/ORICO_3259C3/blob/1c3b91a1f4e70e2ae8020f0b9eb01882ca414166/resources/SHA256SUMS.txt), commit `1c3b91a1f4e70e2ae8020f0b9eb01882ca414166`. All ten blob IDs and sizes matched locally supplied originals; redistribution rights and publisher authenticity are not verified. Do not mirror, republish or import vendor code without license review. The branch is not a release and must not be merged into any development/integration branch. Original ORICO SPI dumps, decoded images, generated firmware, private diagnostics and conversations remain owner-local; no exceptions to existing guards.

When authorized to inspect already uploaded resources, download only required files from the pinned archive in an isolated local directory outside tracked source. Verify SHA-256 against the manifest; use offline static analysis only. Do not execute utilities against hardware. The archive branch intentionally contains files prohibited by development CI, so its guard failure is expected; do not weaken the guard. If direct binary retrieval is unavailable in the current session, request the specific owner-local archive rather than inventing results. Historical notes about prior availability are retained. The forum source exports were not included in this upload.

### Additional reference intake (2026-12-02)

The current third-party catalog is now [INDEX.md](https://github.com/Delliaf/ORICO_3259C3/blob/0fee057ac53a29c0090541420cd42c833ea8a8c0/resources/INDEX.md), [MANIFEST.json](https://github.com/Delliaf/ORICO_3259C3/blob/0fee057ac53a29c0090541420cd42c833ea8a8c0/resources/MANIFEST.json), [SHA256SUMS.txt](https://github.com/Delliaf/ORICO_3259C3/blob/0fee057ac53a29c0090541420cd42c833ea8a8c0/resources/SHA256SUMS.txt) and [MISSING.md](https://github.com/Delliaf/ORICO_3259C3/blob/0fee057ac53a29c0090541420cd42c833ea8a8c0/resources/MISSING.md), pinned commit `0fee057ac53a29c0090541420cd42c833ea8a8c0`. This supersedes the earlier ten-file pin for new experiments while preserving historical references. 17 cataloged files, 18,601,469 bytes, 17 distinct SHA-256 values. Seven additional files read as base64 from GitHub, decoded, byte counts checked and SHA-256 calculated; archive member integrity and publisher authenticity not independently verified in this intake. No new code or binaries in main. Only owner-authorized offline inspection; preserve existing safety, privacy and license rules. Owner-local inputs remain excluded from public resource catalog; do not mirror or disclose them. No integration of archive branch.
