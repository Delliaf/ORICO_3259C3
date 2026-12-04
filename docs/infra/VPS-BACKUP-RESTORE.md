# ORICO VPS — shutdown and recovery checklist

Owner requested a backup before deleting the rented VM and recovering it later. This checkpoint does not authorize or perform deletion, stopping, or interruption of other role sessions. All earlier task results and technical restrictions remain unchanged.

## Why Git alone is insufficient

The live lab contains 17 non-bare worktrees (14 under worktrees and three registered scratch worktrees), not just the original seven. Multiple EMU worktrees, DIAG and W08 contain tracked changes and untracked files. W01 and DIAG also have previously observed line-ending differences. No commit, reset, cleanup, stash, push or forced migration of another role's files was attempted. At one sampled instant no compute units or locks were active, but chats may still be working; this is not proof of quiescence. Approximate on-disk project usage: toolchains 3.0G, scratch637M, Git object store49M, worktrees44M, cache26M, logs56K. Whole tree approximately 3.8G before compression, archive size/quota unverified.

## Off-host encrypted copy

A manual Termalin backup job named ORICO VPS recovery was created for the existing owner VM, destination Termalin storage, retention last 3 archives. It includes:
- /srv/orico-lab (bare repository, all worktrees, scratch, logs, installed toolchains and cached packages)
- /srv/orico-recovery (inventory, checksums, recovery scripts and verified runner configuration copies)
- /usr/local/bin/orico-run and its previous backup
- /usr/local/libexec/orico-run-worker
- /etc/systemd/system.control/orico.slice.d

Transient lock files are excluded; their directory can be recreated. The backup is project-scoped, not a full VM image. SSH/Termalin credentials, host identity, network config, OS packages and swap image are not deliberately included as system paths. Do not copy any owner-local originals into public Git or widen input permissions. Raw working data belongs only in the owner-approved encrypted backup, not public Git. Exact Termalin job confirmation link supplied privately to the owner.

**Current backup state: DRAFT, owner confirmation required, no successful off-host archive observed.** The connector requires the owner to confirm in the cabinet to create the encryption key. Do not infer completion from draft creation. No additional storage purchase authorized. Storage quota, encrypted archive size, encryption-key retention and availability after VM deletion must be checked before deletion.

## Before deletion

1. Confirm backup job in Termalin cabinet and retain the encryption key securely outside the VM. Verify storage capacity and that encrypted archive remains accessible after source VM removal; download an off-host copy if retention is uncertain.
2. Let all chats complete their checkpoint and save relevant work. Stop submitting new jobs, verify no active units/processes and no held role/compute locks. An idle sample alone is insufficient. Coordinate with roles; do not terminate their jobs without instruction.
3. Refresh inventory with `bash /srv/orico-recovery/capture-inventory.sh`. This creates current worktree/commit listing, dirty/untracked counts, installed package versions, swap, resource limits, tool launcher copies and SHA256 checks.
4. Trigger confirmed manual backup and verify status successful, nonzero archive size, time after final checkpoint. Check availability from the owner cabinet, preferably decrypt/save off-host; an archive written only on the VM is insufficient. Avoid deleting the source while the backup is in progress. No claim of atomic snapshot while files are changing.
5. Owner decides and performs VPS deletion via hosting panel only when above steps are satisfied. INFRA does not claim ability to delete hosting resources via Termalin. Keep GitHub and encrypted backup independently available.

## Restore on replacement host

Recommended Ubuntu24.04 amd64, 2 vCPU/4GiB RAM/40GB NVMe, free capacity for archive and extraction. Add a **fresh** Termalin Connector; owner provides live server name, do not assume old hostname or ID. Do not restore old connector credentials. In Termalin cabinet Backups -> archive -> Decrypt & save, owner decrypts using their key and restores the saved project/configuration files at their original absolute paths, including /srv/orico-lab and /srv/orico-recovery. Preserve Git worktree metadata and permissions; copying individual source folders alone is not equivalent. Exact package versions recorded in inventory; new apt package versions may differ. Do not blindly overwrite existing project data on an occupied host.

Run root recovery helper only on replacement authorized VM:
    bash /srv/orico-recovery/restore-orico.sh --check
    bash /srv/orico-recovery/restore-orico.sh --activate

If prerequisites missing, --check may fail; --activate installs selected Ubuntu package prerequisites, creates/reuses project account, fixes ownership of the restored project tree, restores launcher/worker with conflict checks, reapplies persistent systemd resource caps and checks real tool versions/SDCC package hashes. Requires network for apt, systemd cgroups v2, original absolute paths, no active project processes. Existing packages can differ; exact old apt binaries not backed up. 2GiB swap must be provisioned separately if absent, no automatic disk/system-wide config mutation in helper beyond scoped installation. Do not restore old /etc/fstab or SSH settings wholesale. Owner must have decrypted archive first; helper does not retrieve/decrypt or unpack it. After recovery compare saved inventory with actual worktrees/dirty state and check per-role access, native library compatibility and smoke scheduler. No need to re-download Ghidra/JDK/SDCC/Rust if archive complete and tool checks pass. No old technical test reruns unless relevant conditions changed. Keep original backup until recovery is verified.

## Actual verification

On live source host, capture-inventory.sh and restore-orico.sh bash -n PASS; capture-inventory actual exit0. restore-orico.sh --check exit0: all three launcher config hashes, javac25.0.5.1, Ghidra12.2, SDCC4.5.0 #15242, two pinned package SHA256, registered worktree listing and swap/disk check. restore --activate NOT RUN (not a replacement host); actual archive, restore, reboot and final consistency verification NOT RUN. Script SHA256 restore 8247906b3fb31b479553a82ae8b2ad5212c29f53d93dfe4add2467cf2c523e03, capture c58fe6d99184ab8528754b87631ee52861046c12af32ccc905eaffd2f1362dc1. Source-only bootstrap route in TASK-17-005 and parallel runner scripts remain fallback if no archive, but cannot recover uncommitted local results. No paid resources, ATL startup, private Git upload, server stop or deletion.
