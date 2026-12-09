#!/bin/bash
# ORICO project: root-only admission into bounded unprivileged systemd jobs.
set -euo pipefail
mode=auto
case "${1:-}" in --light) mode=light; shift;; --heavy) mode=heavy; shift;; esac
if [[ $# -lt 2 ]]; then echo 'usage: orico-run [--light|--heavy] ROLE COMMAND [ARGS...]' >&2; exit 64; fi
role=$1; shift
case "$role" in emulator|ghidra|w08|classic|w01|diag|infra|main) ;; *) echo 'unknown role' >&2; exit 64;; esac
if [[ ${1:-} == -- ]]; then shift; fi
[[ $# -ge 1 ]] || exit 64
[[ $(id -u) == 0 ]] || { echo 'Use the authorized Termalin root session; research is run as orico-lab, not root.' >&2; exit 77; }
if [[ "$mode" == auto ]]; then
  mode=heavy
  case "$1" in
    pwd|id|ls|stat|cat|head|tail|wc|true|/bin/true|/usr/bin/id|/usr/bin/pwd) mode=light;;
    git) case "${2:-}" in status|rev-parse|log|show|diff|ls-files|hash-object|branch) mode=light;; esac;;
  esac
fi
if [[ "$mode" == light ]]; then
  max=256M; high=192M; quota=100%; weight=25; swap=0; tasks=64
elif [[ "$role" == ghidra ]]; then
  max=3072M; high=2560M; quota=infinity; weight=100; swap=512M; tasks=256
else
  max=2048M; high=1536M; quota=infinity; weight=100; swap=512M; tasks=256
fi
cpu_args=()
[[ "$quota" == infinity ]] || cpu_args=(-p "CPUQuota=$quota")
read -r uuid < /proc/sys/kernel/random/uuid
exec /usr/bin/systemd-run --quiet --wait --pipe --collect --unit="orico-job-${role}-${uuid}" --slice=orico.slice \
  -p User=orico-lab -p Group=orico-lab -p NoNewPrivileges=yes -p UMask=0077 \
  -p "MemoryHigh=$high" -p "MemoryMax=$max" -p "MemorySwapMax=$swap" \
  "${cpu_args[@]}" -p "CPUWeight=$weight" -p "TasksMax=$tasks" \
  -p OOMPolicy=kill -p KillMode=control-group -p RuntimeMaxSec=1140 -p TimeoutStopSec=20 \
  /usr/local/libexec/orico-run-worker "$mode" "$role" "$@"
