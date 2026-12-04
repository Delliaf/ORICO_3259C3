#!/bin/sh
# Restore ORICO offline tools in a fresh Debian 13/x86_64 developer sandbox.
# No source checkout changes, device access, flashing, or proprietary inputs.
# Use --verify-only on a running shared environment; install only when idle/fresh.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
root="${ORICO_LAB_ROOT:-/workspace/orico-lab}"
G="$root/toolchains/ghidra_12.2_PUBLIC"
export ORICO_LAB_ROOT="$root"
mode="${1:-}"
case "$mode" in
    "") ;;
    --verify-only) ;;
    *) echo "usage: sh bootstrap-lab.sh [--verify-only]" >&2; exit 2 ;;
esac
test "$#" -le 1
if [ "$mode" != --verify-only ]; then
    export DEBIAN_FRONTEND=noninteractive
    command -v rustup >/dev/null || {
        echo "Use a Rust-image developer sandbox with rustup already installed." >&2; exit 1;
    }
    apt-get update
    apt-get install -y --no-install-recommends ca-certificates curl git python3 python3-venv gcc g++ make sdcc sdcc-ucsim gdb cmake ninja-build z3 pkg-config
    rustup component add --toolchain 1.91.1 clippy rustfmt
    sh "$here/bootstrap-ghidra.sh"
fi
# Check actual availability; report versions, not a fully locked apt snapshot.
for tool in rustc cargo gcc g++ make sdcc ucsim_51 gdb cmake ninja z3 pkg-config python3 git java javac; do
    command -v "$tool" >/dev/null
done
rustc +1.91.1 --version
cargo +1.91.1 --version
cargo +1.91.1 clippy -V
rustfmt +1.91.1 --version
gcc --version | head -1
sdcc --version | head -1
ucsim_51 -v
gdb --version | head -1
cmake --version | head -1
ninja --version
z3 -version
python3 --version
git --version
java -version
test -x "$G/support/analyzeHeadless"
python3 - "$here" "$G" <<'PY'
import importlib.util
import sys
import hashlib
from pathlib import Path
src, ghidra = map(Path, sys.argv[1:])
spec = importlib.util.spec_from_file_location("orico_install", src/"install.py")
m = importlib.util.module_from_spec(spec)
sys.dont_write_bytecode = True
spec.loader.exec_module(m)
lang = ghidra/"Ghidra/Processors/8051/data/languages"
base = {}
for name, digest in m.BASE.items():
    data = (lang/name).read_bytes()
    if hashlib.sha256(data).hexdigest() != digest:
        raise SystemExit("Upstream Ghidra mismatch: " + name)
    base[name] = data.decode()
for name, expected in m.generate(base).items():
    if (lang/name).read_text() != expected:
        raise SystemExit("Generated profile mismatch: " + name)
if not (lang/(m.PREFIX+".sla")).is_file():
    raise SystemExit("Compiled SLA missing")
print("ORICO_LAB_VERIFY_PASS", m.LANG)
PY
# Behavioral verification is separate: sh test.sh GHIDRA_HOME
