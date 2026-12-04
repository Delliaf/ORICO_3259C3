"""Optional offline uCsim comparison for standard 8051 synthetic fragments."""
import argparse
import random
import re
import shutil
import subprocess
from dataclasses import replace
from emulator.runner import CpuSession

# Seeded explicit operands; PSW parity/carry/auxcarry/overflow compared.
def cases():
    rng=random.Random(565)
    for op in (0x24,0x34,0x94,0x44,0x54,0x64):
        for a,b,c in [(0,0,0),(255,1,1),(127,1,0),(128,1,0),(15,1,0)]+[(rng.randrange(256),rng.randrange(256),rng.randrange(2)) for _ in range(24)]:
            yield bytes([op,b]),a,c
    for op in (0x04,0x14,0x03,0x13,0x23,0x33,0xc4,0xe4,0xf4):
        for a in (0,1,127,128,255):
            for c in (0,1):
                yield bytes([op]),a,c

def compare(executable):
    fixtures=list(cases())
    commands=[]
    expected=[]
    for code,a,c in fixtures:
        psw=(c<<7)|(a.bit_count()&1)
        commands.extend(['pc 0','set mem sfr 0xe0 '+str(a),'set mem sfr 0xd0 '+str(psw),
                         'set mem rom 0 '+' '.join(str(x) for x in code+b'\0'),
                         'step 1'])
        with CpuSession(code+b'\0') as cpu:
            snap=cpu.snapshot()
            regs=bytearray(snap.sfr);regs[0x60]=a;regs[0x50]=psw
            cpu.restore(replace(snap,sfr=bytes(regs)))
            if cpu.step()['reason']!='ok':
                raise RuntimeError('unexpected native trap')
            s=cpu.state()['sfr']
            expected.append((cpu.pc,s[0x60],s[0x50]&0xc5))
    commands.append('quit')
    proc=subprocess.run([executable,'-b','-q','-R','1','-c','-'],input='\n'.join(commands)+'\n',
                        text=True,capture_output=True,timeout=120,check=True)
    # Extract register display emitted by step itself, not interleaved command echo.
    got=[]
    for match in re.finditer(r'Stop at 0x([0-9a-fA-F]+):[^\n]*\n(?:(?!Stop at).)*?ACC= 0x([0-9a-fA-F]+)[^\n]*\n[^\n]*PSW= 0x([0-9a-fA-F]+)',proc.stdout,re.S):
        got.append((int(match[1],16),int(match[2],16),int(match[3],16)&0xc5))
    if len(got)!=len(fixtures):
        raise RuntimeError(f'uCsim output parser got {len(got)} of {len(fixtures)} cases')
    for i,(native,reference) in enumerate(zip(expected,got)):
        if native!=reference:
            raise AssertionError(f'case {i} {fixtures[i]} native={native} uCsim={reference}')
    return len(got)

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--ucsim',default='ucsim_51')
    args=parser.parse_args()
    exe=shutil.which(args.ucsim)
    if not exe:
        parser.error('uCsim executable not found')
    print(f'PASS: {compare(exe)} independent synthetic instruction cases (PC/A/PSW mask 0xc5)')
if __name__=='__main__':
    main()
