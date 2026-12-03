# Persistent lab — bounded parallel execution

2026-12-03. Owner explicitly requested parallel work on existing persistent VM following TASK-17-006. Existing INFRA PR34. No new task ID, no change to technical sources or role leases. No paid resources, ATL start, CI activation, system SSH/firewall/Zabbix/connector change, private transfer or physical qualification.

## Installed execution policy

Host Ubuntu 24.04, systemd 255, unified cgroups v2 with cpu/memory/pids controllers. 2 vCPU, 3.8GiB RAM, 2GiB swap. Before migration legacy compute lock clear and no orico-lab processes. Exact old runner SHA256 bca06cf22c40b7af0d35449d6c3884e6b7a70e65afca1dc4fbcc11cfeb932360 backed up at /usr/local/bin/orico-run.pre-parallel-20261203. New root-owned launcher /usr/local/bin/orico-run SHA256 439903ea23ba96d72ddd27981c3d1e7c23085ac2f6721777e7786fe836c16d2f and worker /usr/local/libexec/orico-run-worker SHA256 930fd05dfe34fd4e6bdaef0c8f74ba69704f0c5ebb90144d59e1461b609233f1; exact scripts preserved alongside report. Both bash -n PASS before install, replacement staged and moved atomically with legacy exclusive lock held.

Parent orico.slice persistent systemctl set-property: CPUAccounting=yes MemoryAccounting=yes CPUQuota=180% MemoryHigh=2900M MemoryMax=3200M MemorySwapMax=512M TasksMax=512. Actual show values CPUQuotaPerSecUSec=1.8s, MemoryHigh=3040870400, MemoryMax=3355443200, MemorySwapMax=536870912, TasksMax=512. Drop-ins in /etc/systemd/system.control/orico.slice.d. These reserve capacity for OS; no hard real-time guarantees. Reboot not performed.

Each invocation launches transient collected systemd service as existing unprivileged orico-lab, NoNewPrivileges, UMask0077, KillMode=control-group, OOMPolicy=kill, RuntimeMaxSec1140, TimeoutStopSec20; clean project environment, role HOME/TMPDIR and previously pinned tool paths retained. Child timeout900s (+20s stop grace), nice10 and ionice class2/7. No idle daemon/queue process. Parent service cgroup controls CPU and memory, not security isolation. All roles still share one Unix account; respect leases. CPU quotas are scheduling limits, not fixed core pinning. Resource limits include launcher process/children; memory pressures can kill an oversized job. Limit exhaustion is not a technical negative result.

| Mode | CPU quota | MemoryHigh | MemoryMax | SwapMax | TasksMax |
|---|---:|---:|---:|---:|---:|
| light | 35% | 96MiB | 128MiB | 0 | 32 |
| heavy GHIDRA | 100% | 1280MiB | 1536MiB | 256MiB | 128 |
| other heavy | 100% | 768MiB | 896MiB | 256MiB | 96 |

Heavy slot locks: two concurrent jobs max (one per role/worktree). Light jobs across other roles can run even when both heavy slots are occupied. Each role lock exclusive for full command. Legacy compute.lock now shared by each new worker, preserving compatibility with exclusive toolchain maintenance and old runner. Total wait bound 180s across legacy lock, role lock and heavy-slot acquisition; timeout exits75 with ORICO_QUEUE_TIMEOUT. No FIFO guarantee, queued commands are bounded transient services. Different role light queries need not wait for heavy slots; same role commands must wait for the worktree lease. Systemd exit status and stdin forwarded. Root is required to submit service from authorized Termalin session; actual code runs nonroot. Do not grant sudo or use root to bypass runner. Old direct nonroot invocation now refuses with exit77; normal Termalin root invocation syntax remains compatible.

## Usage

    orico-run ROLE COMMAND [ARGS...]
    orico-run --light ROLE COMMAND [ARGS...]
    orico-run --heavy ROLE COMMAND [ARGS...]

Automatic light mode for simple id/pwd/ls/stat/cat/head/tail/wc and specified Git queries; other commands default heavy. Explicit --light for genuinely small Python/status checks only; limit128MiB. Use default/heavy for compilation, test suites, Ghidra (768MiB-1GiB heap, max-cpu1), substantial scripts. No changing shell/SSH access or installation. For a long command use Termalin job_start and job_status; do not assume completion without status. Keep checkpoints on GitHub and use live exact worktree pin. No simultaneous write to same checkout. If exit75 after 180s, coordinate retry once current work completes; don't start ATL or bypass limits. If OOM/timeout, report exact role/command/result; do not silently repeat or inflate limits. Parent memory pressure may occur with numerous waiting jobs or memory-intensive real analyses; tune only after measured evidence. No automatic role/priority starvation prevention beyond bounded wait.

## Actual fresh scheduling qualification (synthetic, no research re-run)

cgroup probe before migration: uid997, memory.max268435456, cpu.max50000 100000, tasks.max32. Installed GHIDRA heavy probe uid997 memory.max1610612736 cpu.max100000 100000. Five command concurrency test using short Python sleep/monotonic timestamps, both heavy starts confirmed before submitting third heavy, other-role light and same-role light. Seconds relative to first start:

| Job | Start | End | MemoryMax MiB | CPU quota |
|---|---:|---:|---:|---:|
| EMU heavy | .01 | 7.01 | 896 | 100% |
| GHIDRA heavy | 0 | 9.0 | 1536 | 100% |
| W08 heavy | 7.16 | 7.46 | 896 | 100% |
| DIAG light | .15 | .45 | 128 | 35% |
| EMU same-role light | 7.06 | 7.36 | 128 | 35% |

All five exit0; both heavy overlap, third heavy waits, light other role completes while both heavy jobs active, same role serialized, nonroot and cgroup limits asserted. Intentional exit23 preserved and stdin pipe roundtrip PASS. No remaining transient jobs after test; RAM available3.4GiB, swap used0. These are scheduling/limit checks only, not simultaneous peak memory stress or actual heavy Ghidra + EMU qualification. Queue timeout path and actual reboot persistence not exercised to avoid wasted resources. Existing historical tests and GHIDRA rollback failure unchanged. No new source or technical gate qualification. ATL remains reserve, not used.

## Reproduction / rollback

Install exact launcher and worker from this directory as root-owned0755 at above paths after confirming no active work; back up previous version, check bash -n, hold exclusive compute.lock, apply recorded systemctl set-property (not --runtime), stage atomic replacement; do not reset role directories. Verify systemctl show and lightweight scheduling probes. If rollback is needed coordinate with active roles, ensure all transient services complete, restore backup under exclusive legacy lock; slice applies only to project transient jobs. Do not stop or change connector/services. This update adds no dependency on ATL or new packages. LEAD informed; no self-acceptance or scope expansion.
