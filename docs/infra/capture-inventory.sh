#!/bin/bash
# Read-only project inventory plus root-owned recovery metadata. No file content or credentials exported.
set -euo pipefail
umask 077
root=/srv/orico-lab
dest=/srv/orico-recovery
install -d -m 0700 "$dest" "$dest/config"
for p in /usr/local/bin/orico-run /usr/local/libexec/orico-run-worker /usr/local/bin/orico-run.pre-parallel-20261203; do
  cp -p "$p" "$dest/config/"
done
(cd "$dest"; sha256sum config/orico-run config/orico-run-worker config/orico-run.pre-parallel-20261203 >config.sha256)
tmp=$(mktemp "$dest/inventory.XXXXXX")
{
  date -u +%FT%TZ
  . /etc/os-release; printf 'OS %s\n' "$PRETTY_NAME"
  uname -m; nproc; free -h; df -h /; swapon --show
  getent passwd orico-lab | cut -d: -f1,3,4,6
  dpkg-query -W -f='${Package}\t${Version}\n' git gcc g++ make libc6-dev python3 python3-jsonschema python3-venv sdcc sdcc-ucsim clang gdb cmake ninja-build rustc cargo unzip ca-certificates curl util-linux
  systemctl show orico.slice -p CPUQuotaPerSecUSec -p MemoryHigh -p MemoryMax -p MemorySwapMax -p TasksMax
  systemctl list-units 'orico-job-*' --state=running --no-pager --plain
  runuser -u orico-lab -- git --git-dir="$root/repo.git" worktree list --porcelain
  for p in "$root"/worktrees/*; do
    printf '%s ' "${p##*/}"; runuser -u orico-lab -- git -C "$p" rev-parse HEAD
    runuser -u orico-lab -- git -C "$p" status --porcelain --untracked-files=normal 2>/dev/null | awk '{n++; if(substr($0,1,2)=="??")u++}END{printf "tracked=%d untracked=%d\n",n-u,u}'
  done
  du -sh "$root"/* 2>/dev/null
} >"$tmp"
mv -T "$tmp" "$dest/inventory.txt"
echo INVENTORY_READY
