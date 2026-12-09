#!/bin/sh
# TASK-17-005: source-only Linux amd64 environment. No sandbox lifecycle, private input, CI dispatch or firmware export.
set -eu
umask 077
usage() { echo 'usage: sh prepare-emu-ghidra.sh --check|--restore /absolute/new-or-existing-root' >&2; exit 2; }
[ "$#" -eq 2 ] || usage
mode=$1; root=$2
case "$mode" in --check|--restore) ;; *) usage;; esac
case "$root" in /*) ;; *) usage;; esac
[ "$root" != / ] || usage
[ "$(uname -s)" = Linux ] && [ "$(uname -m)" = x86_64 ] || { echo 'Linux x86_64 required' >&2; exit 1; }
for t in git python3 gcc curl sha256sum tar; do command -v "$t" >/dev/null; done
EMU=4a51d5c241f683bfeff8e4289d0fa41a94910ad2
GH=84a6effa1644bb1a8d2471f6710d1f8f7454f523
MAIN=8b14fbff2c18f6a0a738ad2eaafa80e5a4ce239b
J="$root/toolchain/jdk"; G="$root/toolchain/ghidra_12.2_PUBLIC"
pin() { [ "$(git -C "$1" hash-object "$1/$2")" = "$3" ] || { echo "source identity mismatch: $2" >&2; exit 1; }; }
check_sources() {
  for pair in "emulator:$EMU" "ghidra:$GH" "main:$MAIN"; do
    dir=$root/${pair%%:*}; expected=${pair#*:}
    [ "$(git -C "$dir" rev-parse HEAD)" = "$expected" ]
    git -C "$dir" diff --quiet --; git -C "$dir" diff --cached --quiet --
  done
  pin "$root/main" coordination/guard.py 07bdbdc1c44ae6a24c92fd8d63f930a3026e8bcb
  pin "$root/emulator" emulator/tools/build.py f78025bf74fb290bd60e57eafdd868ac82ea5ffb
  pin "$root/emulator" emulator/core/cpu.c 9d415598e8aec1af21f6a8b890dcf1ed4c6e3820
  pin "$root/emulator" emulator/core/session.c 096b63efaf87b523e173a117f401b8eeb53f2ecc
  pin "$root/ghidra" tools/ghidra-jms56x/bootstrap-isolated.sh f9ede8587996bd90dd3a19b23803e199f7b5ef8c
  pin "$root/ghidra" tools/ghidra-jms56x/install.py a00f2264b494df4e7af3c866f4f6d9a131e34028
  pin "$root/ghidra" tools/ghidra-jms56x/install_sp_profiles.py b8c2ff34500363328c99fd99a46b8848e0d45e46
  pin "$root/ghidra" tools/ghidra-jms56x/install_alias_profiles.py 9f87290d49ba09e11c32c700cd7d32f1b57f2e88
  pin "$root/ghidra" tools/ghidra-jms56x/install_alu_profiles.py ececebb61f8aace1223bd928972670826cbae1ee
  pin "$root/ghidra" tools/ghidra-jms56x/install_b0_analysis.py 2b5b904946886dbd66126618cfef7c9926dcbb0b
  for name in emulator ghidra main; do (cd "$root/$name"; python3 -I -B "$root/main/coordination/guard.py"); done
}
check_tools() {
  test -x "$G/support/analyzeHeadless"; test -x "$J/bin/javac"
  "$J/bin/javac" -version 2>&1 | grep -Fx 'javac 25.0.5.1'
  grep -Fx 'application.version=12.2' "$G/Ghidra/application.properties"
  langdir="$G/Ghidra/Processors/8051/data/languages"
  for p in jms56x_w2_experimental jms56x_w1_sp_experimental jms56x_w2_sp_experimental jms56x_w1_alias_experimental jms56x_w2_alias_experimental jms56x_w1_alu_experimental jms56x_w2_alu_experimental jms56x_w2_b0_analysis; do
    test -s "$langdir/$p.sla" && test -s "$langdir/$p.ldefs" || exit 1
  done
  test -s "$root/emulator/emulator/build/liborico_cpu.so"
  git --version; python3 --version; gcc --version | head -1
  sha256sum "$root/emulator/emulator/build/liborico_cpu.so"
  echo 'ENVIRONMENT_READY: source identities, tools and eight compiled profiles; no behavioral test rerun'
}
if [ "$mode" = --restore ]; then
  # New directory only. Never reuse/reset an active developer checkout.
  mkdir -- "$root"
  git init --bare "$root/repo.git"
  git --git-dir="$root/repo.git" config core.autocrlf false
  git --git-dir="$root/repo.git" remote add origin https://github.com/Delliaf/ORICO_3259C3.git
  GIT_TERMINAL_PROMPT=0 git --git-dir="$root/repo.git" fetch --no-tags --depth=1 origin "$EMU" "$GH" "$MAIN"
  for pair in "emulator:$EMU" "ghidra:$GH" "main:$MAIN"; do git --git-dir="$root/repo.git" worktree add --detach "$root/${pair%%:*}" "${pair#*:}"; done
  check_sources
  sh "$root/ghidra/tools/ghidra-jms56x/bootstrap-isolated.sh" "$root/toolchain"
  export JAVA_HOME="$J" PATH="$J/bin:$PATH"
  export JAVA_TOOL_OPTIONS="-Duser.home=$root/toolchain/home" GHIDRA_HEADLESS_MAXMEM=768M
  for f in install_alias_profiles.py install_alu_profiles.py install_b0_analysis.py; do python3 -B "$root/ghidra/tools/ghidra-jms56x/$f" "$G"; done
  mkdir "$root/emu-home"
  (cd "$root/emulator"; env -i PATH=/usr/local/bin:/usr/bin:/bin HOME="$root/emu-home" TMPDIR=/tmp LC_ALL=C PYTHONDONTWRITEBYTECODE=1 python3 -B -m emulator.tools.build --cc gcc)
else
  check_sources
fi
check_tools
