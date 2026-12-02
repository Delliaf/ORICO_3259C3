"""Execute matching synthetic paged MOVX fixtures in Ghidra and native core."""
import argparse
import csv
from dataclasses import replace
import os
from pathlib import Path
import subprocess
import tempfile
from emulator.runner import CpuSession
from emulator.hardware.bus import Bus,Region

def native_rows(sfr):
    profile=f'page-{sfr:02x}-hypothesis'
    # Single immutable program: E2,E3,F2,F3.
    for page in (0,1,0x5a,0xff):
        for offset in range(256):
            for ri in range(2):
                target=(page<<8)|offset
                alt=((page^0x80)<<8)|offset
                bus=Bus([Region(target,target,'fixture',reset=0x12),Region(alt,alt,'fixture',reset=0x56)])
                with CpuSession(bytes.fromhex('e2 e3 f2 f3'),pc=2+ri,profile=profile,bus=bus) as cpu:
                    s=cpu.snapshot()
                    regs=bytearray(s.sfr); ram=bytearray(s.iram)
                    regs[sfr-128]=page;regs[0x60]=0x34;ram[ri]=offset;ram[ri^1]=offset^0x80
                    cpu.restore(replace(s,sfr=bytes(regs),iram=bytes(ram)))
                    for mode in ('W','R'):
                        if mode=='R':
                            bus.write(target,offset^page)
                            cpu.restore(replace(cpu.snapshot(),pc=ri))
                        result=cpu.step()
                        if result['reason']!='ok':
                            raise RuntimeError(result)
                        state=cpu.state()
                        yield tuple(map(str,(page,offset,ri,mode,cpu.pc,state['sfr'][0x60],state['iram'][ri],bus.values[target],bus.values[alt])))

def compare(ghidra):
    total=0
    scripts=Path(__file__).resolve().parent
    with tempfile.TemporaryDirectory(prefix='orico-pcode-') as d:
        root=Path(d);fixture=root/'synthetic.bin';fixture.write_bytes(bytes.fromhex('e2 e3 f2 f3'))
        projects=root/'projects';projects.mkdir()
        for sfr in (0xa0,0x96):
            output=root/f'{sfr:02x}.csv'
            cmd=[str(ghidra/'support/analyzeHeadless'),str(projects),f'page-{sfr:02x}',
                 '-import',str(fixture),'-loader','BinaryLoader',
                 '-processor',f'8051:BE:16:JMS56x-W2-page{sfr:02X}-hypothesis','-cspec','default',
                 '-scriptPath',str(scripts),'-postScript','PageCompare.java',hex(sfr),str(output),
                 '-noanalysis','-max-cpu','1','-deleteProject']
            env=dict(os.environ,GHIDRA_HEADLESS_MAXMEM='768M')
            p=subprocess.run(cmd,env=env,text=True,capture_output=True,timeout=180,check=True)
            if 'ORICO_PAGE_COMPARE_PASS rows=4096' not in p.stdout or not output.is_file():
                raise RuntimeError(p.stdout[-6000:]+p.stderr[-3000:])
            with output.open() as f:
                got=list(map(tuple,csv.reader(f)))
            expected=list(native_rows(sfr))
            if len(got)!=len(expected) or len(got)!=4096:
                raise RuntimeError(f'wrong row count {len(got)} / {len(expected)}')
            for i,(native,reference) in enumerate(zip(expected,got)):
                if native!=reference: raise AssertionError(f'page SFR {sfr:02x} case {i}: native={native}; p-code={reference}')
            print(f'PASS: page {sfr:02x} {len(got)} Ghidra/native cases',flush=True)
            total+=len(got)
    return total

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('ghidra',type=Path)
    print(f'PASS: {compare(p.parse_args().ghidra.resolve())} total P-code cases')
if __name__=='__main__':main()
