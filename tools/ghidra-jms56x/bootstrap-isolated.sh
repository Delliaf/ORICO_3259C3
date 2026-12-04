#!/bin/sh
# Install only in an explicitly chosen private directory, not global apt/JDK.
set -eu
[ "$#" -eq 1 ] || { echo "usage: sh bootstrap-isolated.sh NEW_TOOLS_DIRECTORY" >&2; exit 2; }
umask 077
mkdir "$1"
T=$(cd "$1" && pwd)
D=$(cd "$(dirname "$0")" && pwd)
cd "$T"
curl -fsSL --retry 2 --max-time 180 'https://github.com/adoptium/temurin25-binaries/releases/download/jdk-25.0.5.1%2B2/OpenJDK25U-jdk_x64_linux_hotspot_25.0.5.1_2.tar.gz' -o jdk.tar.gz
printf '%s  %s\n' 760f91b22c3efc9bd1b64ff950598231be82928cc807e30691a0e7a2995a62c0 jdk.tar.gz | sha256sum -c -
mkdir jdk
tar -xzf jdk.tar.gz --strip-components=1 -C jdk
rm jdk.tar.gz
curl -fsSL --retry 2 --max-time 180 'https://github.com/NationalSecurityAgency/ghidra/releases/download/Ghidra_12.2_build/ghidra_12.2_PUBLIC_20261016.zip' -o ghidra.zip
printf '%s  %s\n' 2c2cd776db3c1f6a097ba418922378ac3649cadd5e844a6f5f088ae628a7be67 ghidra.zip | sha256sum -c -
python3 - <<'PY'
from pathlib import Path
import zipfile
with zipfile.ZipFile("ghidra.zip") as z:
    z.extractall()
    for i in z.infolist():
        p=Path(i.filename)
        if p.is_file():
            mode=(i.external_attr>>16)&0o700
            p.chmod(0o600|(mode&0o100))
PY
rm ghidra.zip
G="$T/ghidra_12.2_PUBLIC"
chmod +x "$G/support/analyzeHeadless" "$G/support/sleigh"
find "$G" -type f \( -name '*.sh' -o -name decompile -o -name sleigh -o -name demangler_gnu_v2_41 \) -exec chmod +x {} +
export JAVA_HOME="$T/jdk"
export PATH="$JAVA_HOME/bin:$PATH"
mkdir "$T/home"
export JAVA_TOOL_OPTIONS="-Duser.home=$T/home"
java -version
python3 "$D/install.py" "$G"
python3 "$D/install_sp_profiles.py" "$G"
echo "ISOLATED_GHIDRA_READY $G"
