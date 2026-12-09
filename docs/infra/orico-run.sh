#!/bin/bash
set -euo pipefail
root=/srv/orico-lab
if [[ $# -lt 2 ]]; then echo "usage: orico-run ROLE COMMAND [ARGS...]" >&2; exit 64; fi
role=$1; shift
case "$role" in emulator|ghidra|w08|classic|w01|diag|infra|main) ;; *) echo "unknown role" >&2; exit 64;; esac
work="$root/worktrees/$role"
if [[ "$role" = infra ]]; then work="$root/scratch/infra"; fi
scratch="$root/scratch/$role"
j="$root/toolchains/ghidra-12.2/jdk"
g="$root/toolchains/ghidra-12.2/ghidra_12.2_PUBLIC"
if [[ "$(id -u)" = 0 ]]; then
  exec runuser -u orico-lab -- "$0" "$role" "$@"
fi
[[ "$(id -un)" = orico-lab ]] || { echo "run as orico-lab" >&2; exit 77; }
umask 077
mkdir -p "$scratch/home" "$scratch/tmp"
cd "$work"
# Nonblocking shared cooperative lock; no unbounded queue or idle process.
exec flock -n -E 75 "$root/locks/compute.lock" env -i HOME="$scratch/home" USER=orico-lab LOGNAME=orico-lab TMPDIR="$scratch/tmp" LC_ALL=C.UTF-8 PATH="$j/bin:$root/toolchains/rust/cargo/bin:/usr/local/bin:/usr/bin:/bin" JAVA_HOME="$j" GHIDRA_HOME="$g" GHIDRA_HEADLESS_MAXMEM=1G JAVA_TOOL_OPTIONS="-Duser.home=$scratch/home" RUSTUP_HOME="$root/toolchains/rust/rustup" CARGO_HOME="$root/toolchains/rust/cargo" PYTHONDONTWRITEBYTECODE=1 ORICO_LAB_ROOT="$root" ORICO_SCRATCH="$scratch" ORICO_SDCC_CACHE="$root/cache/sdcc-4.5.0" nice -n 10 ionice -c 2 -n 7 timeout --signal=TERM --kill-after=20s 900 "$@"
