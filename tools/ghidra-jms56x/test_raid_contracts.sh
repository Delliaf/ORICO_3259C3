#!/bin/sh
# Owner-local W1b0 original only; generated traces/contract JSON stay private.
set -eu
[ "$#" -eq 4 ] || { echo "usage: sh test_raid_contracts.sh GHIDRA W1B0_CODE PINNED_NATIVE_CORE NEW_PRIVATE_OUT" >&2; exit 2; }
G=$(cd "$1" && pwd); C=$(realpath "$2"); N=$(cd "$3" && pwd)
D=$(cd "$(dirname "$0")" && pwd)
umask 077; mkdir "$4"; T=$(cd "$4" && pwd); mkdir "$T/projects"
printf '%s  %s\n' 1e29ef5e40ed9fb3a5573454978fed3a0f27862c315c8320b6b75d8a765f1dac "$C" | sha256sum -c -
for pair in "cpu.c 869e3277aa83a5784eafd71ac6482cec049865c9" "cpu.h 7b5c698ab8d9ae2db1d7fd9789f89308b749de8a" "w1_cpu.h 6531553378c6b952ba20e4a86b016140fcd49eb8"; do
 set -- $pair; test "$(git hash-object "$N/$1")" = "$2"
done
gcc -std=c11 -O2 -Wall -Wextra -Werror -pedantic -I"$N" "$N/cpu.c" "$D/native_raid_strict.c" -o "$T/strict"
"$T/strict" "$C" >"$T/strict.log"
grep -F 'RAID_STRICT_STOPS_PASS cases=96 successful_prefix_steps=38592 expected_sfr_traps=96' "$T/strict.log"
export GHIDRA_HEADLESS_MAXMEM=768M
python3 "$D/install_alu_profiles.py" "$G"
"$G/support/analyzeHeadless" "$T/projects" replay -import "$C" -loader BinaryLoader \
 -processor 8051:BE:16:JMS56x-W1-alu-experimental -cspec default -noanalysis -max-cpu 1 \
 -scriptPath "$D" -postScript RaidContractsReplay.java "$T/raid.tsv" -deleteProject >"$T/ghidra.log" 2>&1
grep -F 'RAID_CONTRACTS_GHIDRA_PASS cases=1152 steps=1101504 checks=2294501' "$T/ghidra.log"
grep -q 'REPORT: Import succeeded' "$T/ghidra.log"
python3 "$D/verify_raid_contracts.py" "$C" "$T/raid.tsv" "$T/contracts.json"
printf '%s  %s\n' e98e8c319a0eab3de374f853ba89307c5003585b9f1b542f9e2e62ee7cbaef13 "$T/raid.tsv" | sha256sum -c -
echo RAID_CONTRACTS_FULL_PASS
