#!/bin/sh
# Debian 13/x86_64; requires permission to install packages. No device I/O.
set -eu
export DEBIAN_FRONTEND=noninteractive
here=$(cd "$(dirname "$0")" && pwd)
root="${ORICO_LAB_ROOT:-/workspace/orico-lab}/toolchains"
name=ghidra_12.2_PUBLIC
sha=2c2cd776db3c1f6a097ba418922378ac3649cadd5e844a6f5f088ae628a7be67
apt-get update
apt-get install -y --no-install-recommends openjdk-25-jdk-headless curl ca-certificates unzip python3
mkdir -p "$root"
cd "$root"
if [ ! -x "$name/support/analyzeHeadless" ]; then
    tmp=$(mktemp -d "$root/.ghidra-install.XXXXXX")
    trap 'rm -rf "$tmp"' EXIT
    curl -fsSL --retry 2 https://github.com/NationalSecurityAgency/ghidra/releases/download/Ghidra_12.2_build/ghidra_12.2_PUBLIC_20261016.zip -o "$tmp/release.zip"
    printf '%s  %s\n' "$sha" "$tmp/release.zip" | sha256sum -c -
    unzip -q "$tmp/release.zip" -d "$tmp"
    # Never overwrite another installation.
    test ! -e "$root/$name"
    mv "$tmp/$name" "$root/$name"
fi
java -version
python3 "$here/install.py" "$root/$name"
printf '%s\n' "$root/$name/support/analyzeHeadless"
