#!/bin/bash
# ORICO recovery after the owner has decrypted/restored the Termalin archive.
# Fresh Ubuntu 24.04 amd64 host, same /srv/orico-lab absolute path.
# Default read-only check; --activate installs only project prerequisites.
set -euo pipefail
mode=${1:---check}
case "$mode" in --check|--activate) ;; *) echo 'usage: bash restore-orico.sh [--check|--activate]' >&2; exit 64;; esac
[[ $(id -u) == 0 ]] || { echo 'Run from authorized root Connector' >&2; exit 77; }
root=/srv/orico-lab
recovery=/srv/orico-recovery
. /etc/os-release
[[ "$ID" == ubuntu && "$VERSION_ID" == 24.04 && $(uname -m) == x86_64 ]] || { echo 'Ubuntu 24.04 amd64 required; review compatibility first' >&2; exit 1; }
[[ -d "$root/repo.git" && -d "$root/worktrees" && -d "$root/scratch" && -d "$root/toolchains" && -d "$recovery/config" ]] || { echo 'Restore complete encrypted archive first, retaining absolute paths' >&2; exit 1; }
(cd "$recovery"; sha256sum -c config.sha256)
bash -n "$recovery/config/orico-run"
bash -n "$recovery/config/orico-run-worker"
if [[ "$mode" == --activate ]]; then
  # Fresh/replacement server only. Never take over active workers.
  if pgrep -u orico-lab >/dev/null 2>&1; then echo 'Active project processes: abort' >&2; exit 1; fi
  export DEBIAN_FRONTEND=noninteractive
  apt-get -o DPkg::Lock::Timeout=120 update
  apt-get -o DPkg::Lock::Timeout=120 install -y --no-install-recommends git gcc g++ make libc6-dev python3 python3-jsonschema python3-venv sdcc sdcc-ucsim clang gdb cmake ninja-build rustc cargo unzip ca-certificates curl util-linux
  if ! getent passwd orico-lab >/dev/null; then
    getent group orico-lab >/dev/null || groupadd --system orico-lab
    useradd --system -g orico-lab -d "$root" -s /bin/bash -M orico-lab
  fi
  [[ $(getent passwd orico-lab | cut -d: -f6) == "$root" ]] || { echo 'Existing account home mismatch' >&2; exit 1; }
  chown -hR orico-lab:orico-lab "$root"
  install -d -o orico-lab -g orico-lab -m 0750 "$root/locks"
  # Preserve any existing different launcher rather than overwriting silently.
  install_checked() {
    local src=$1 dest=$2
    if [[ -e "$dest" ]] && ! cmp -s "$src" "$dest"; then
      echo "Conflicting existing $dest; review manually" >&2; exit 1
    fi
    install -o root -g root -m 0755 "$src" "$dest"
  }
  install -d -m 0755 /usr/local/libexec
  install_checked "$recovery/config/orico-run" /usr/local/bin/orico-run
  install_checked "$recovery/config/orico-run-worker" /usr/local/libexec/orico-run-worker
  systemctl set-property orico.slice CPUAccounting=yes MemoryAccounting=yes CPUQuota=180% MemoryHigh=2900M MemoryMax=3200M MemorySwapMax=512M TasksMax=512
fi
printf 'Archive tool versions\n'
"$root/toolchains/ghidra-12.2/jdk/bin/javac" -version
grep '^application.version=' "$root/toolchains/ghidra-12.2/ghidra_12.2_PUBLIC/Ghidra/application.properties"
"$root/toolchains/sdcc-4.5.0/usr/bin/sdcc" --version | head -1
(cd "$root/cache/sdcc-4.5.0"; printf '%s  %s\n' 81dfc9e3d469b11c3465a6ebae7034679b845f4a7de4435afb3a2e974abc1ff3 sdcc_4.5.0+dfsg-1_amd64.deb 3693c67f573663d400d95a2bad8d41ba1047decb608f4ee61d9d2e2fa96046a7 sdcc-libraries_4.5.0+dfsg-1_all.deb | sha256sum -c -)
printf 'Worktree paths and commits (no reset)\n'
if getent passwd orico-lab >/dev/null; then
  runuser -u orico-lab -- git --git-dir="$root/repo.git" worktree list --porcelain | grep -E '^worktree |^HEAD '
  if [[ "$mode" == --activate ]]; then
    orico-run --light main id -un
    orico-run --light main git rev-parse HEAD
    orico-run --heavy ghidra javac -version
    orico-run --heavy infra rustc +1.91.1 --version
  fi
else
  echo 'Account not created yet; use --activate after owner restores archive'
fi
printf 'Swap (provision 2GiB separately if missing)\n'; swapon --show
df -h /
echo "RECOVERY_CHECK_COMPLETE mode=$mode; compare final snapshot manifest and verify role access before work"
