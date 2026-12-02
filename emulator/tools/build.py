"""One-command native host build; no target firmware or device access."""
import argparse
import os
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[2]
BUILD = ROOT / 'emulator' / 'build'
LIBNAME = 'orico_cpu.dll' if os.name == 'nt' else 'liborico_cpu.dylib' if sys.platform == 'darwin' else 'liborico_cpu.so'

def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--cc', default=os.environ.get('CC', 'gcc' if os.name == 'nt' else 'cc'))
    p.add_argument('--test', action='store_true')
    a = p.parse_args(argv)
    BUILD.mkdir(exist_ok=True)
    flags = ['-std=c11', '-O2', '-Wall', '-Wextra', '-Werror', '-pedantic']
    shared = ['-shared'] if os.name == 'nt' else ['-dynamiclib', '-fPIC'] if sys.platform == 'darwin' else ['-shared', '-fPIC']
    core = ROOT / 'emulator' / 'core'
    subprocess.run([a.cc, *flags, *shared, str(core/'cpu.c'), str(core/'session.c'), '-o', str(BUILD/LIBNAME)], check=True)
    if a.test:
        test = BUILD / ('test_cpu.exe' if os.name == 'nt' else 'test_cpu')
        subprocess.run([a.cc, *flags, str(core/'cpu.c'), str(ROOT/'emulator/tests/test_cpu.c'), '-o', str(test)], check=True)
        subprocess.run([str(test)], check=True)
        subprocess.run([sys.executable, '-m', 'unittest', 'discover', '-s', 'emulator/tests', '-v'], cwd=ROOT, check=True)
    return 0

if __name__ == '__main__':
    sys.exit(main())
