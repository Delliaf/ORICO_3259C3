#!/bin/bash
# Invoked inside a bounded service as the existing project user.
set -euo pipefail
umask 077
[[ $(id -un) == orico-lab && $# -ge 3 ]] || exit 77
mode=$1; role=$2; shift 2
case "$mode" in light|heavy) ;; *) exit 64;; esac
case "$role" in emulator|ghidra|w08|classic|w01|diag|infra|main) ;; *) exit 64;; esac
root=/srv/orico-lab
work="$root/worktrees/$role"
scratch="$root/scratch/$role"
[[ "$role" != infra ]] || work="$scratch"
test -d "$work"
mkdir -p "$scratch/home" "$scratch/tmp"
cd "$work"
# Share the legacy maintenance lock; exclusive maintenance still excludes all jobs.
# Each role owns its checkout for the entire command. Heavy jobs additionally reserve one of four slots.
deadline=$((SECONDS+180))
wait_lock() {
  local remaining=$((deadline-SECONDS))
  if (( remaining <= 0 )) || ! flock -E 75 -w "$remaining" "$@"; then
    echo 'ORICO_QUEUE_TIMEOUT: retry after current job finishes' >&2; exit 75
  fi
}
exec 9>"$root/locks/compute.lock"
wait_lock -s 9
exec 8>"$root/locks/role-$role.lock"
wait_lock -x 8
if [[ "$mode" == heavy ]]; then
  exec 6>"$root/locks/heavy-slot-1.lock"
  exec 7>"$root/locks/heavy-slot-2.lock"
  exec 10>"$root/locks/heavy-slot-3.lock"
  exec 11>"$root/locks/heavy-slot-4.lock"
  while :; do
    if flock -n 6; then exec 7>&- 10>&- 11>&-; break; fi
    if flock -n 7; then exec 6>&- 10>&- 11>&-; break; fi
    if flock -n 10; then exec 6>&- 7>&- 11>&-; break; fi
    if flock -n 11; then exec 6>&- 7>&- 10>&-; break; fi
    if (( SECONDS >= deadline )); then echo 'ORICO_QUEUE_TIMEOUT: four heavy slots busy' >&2; exit 75; fi
    sleep 1
  done
fi
j="$root/toolchains/ghidra-12.2/jdk"
g="$root/toolchains/ghidra-12.2/ghidra_12.2_PUBLIC"
exec /usr/bin/env -i HOME="$scratch/home" USER=orico-lab LOGNAME=orico-lab TMPDIR="$scratch/tmp" \
  LC_ALL=C.UTF-8 PATH="$j/bin:$root/toolchains/rust/cargo/bin:/usr/local/bin:/usr/bin:/bin" \
  JAVA_HOME="$j" GHIDRA_HOME="$g" GHIDRA_HEADLESS_MAXMEM=2G JAVA_TOOL_OPTIONS="-Duser.home=$scratch/home" \
  RUSTUP_HOME="$root/toolchains/rust/rustup" CARGO_HOME="$root/toolchains/rust/cargo" \
  PYTHONDONTWRITEBYTECODE=1 GIT_TERMINAL_PROMPT=0 ORICO_LAB_ROOT="$root" ORICO_SCRATCH="$scratch" \
  ORICO_SDCC_CACHE="$root/cache/sdcc-4.5.0" ORICO_JOBS=4 CMAKE_BUILD_PARALLEL_LEVEL=2 CARGO_BUILD_JOBS=2 nice -n 10 ionice -c 2 -n 7 timeout --signal=TERM --kill-after=20s 900 "$@"
