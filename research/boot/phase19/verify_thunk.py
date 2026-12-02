#!/usr/bin/env python3
"""Bounded native compiler fixture replay. Not a complete CPU or device emulator.
Build in a temp dir or replay a previously compiled owner-local Intel HEX fixture.
The byte interpreter intentionally supports only the instructions in the two
selected original/compiled arithmetic paths. No MMIO or firmware output.
"""
import argparse, hashlib, itertools, json, re, subprocess, tempfile, zipfile
from pathlib import Path
BASELINE='6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f'

def ihx(path):
    mem={};end=False
    for line in path.read_text().splitlines():
        assert line.startswith(':') and not end
        row=bytes.fromhex(line[1:]);assert len(row)==row[0]+5 and sum(row)%256==0
        addr=int.from_bytes(row[1:3],'big');typ=row[3]
        if typ==1:assert row[0]==0 and addr==0;end=True;continue
        assert typ==0 and addr+row[0]<=65536
        for i,v in enumerate(row[4:-1]):assert addr+i not in mem;mem[addr+i]=v
    assert end
    return mem

class Cpu:
    def __init__(self,code,pc,bank,base,offset,acc,psw,sp):
        self.code=code;self.pc=pc;self.ram=bytearray((i*37+base+offset)&255 for i in range(256));self.sfr=bytearray(128)
        self.sfr[0x50]=(psw&0xe6)|(bank<<3)|(acc.bit_count()&1);self.sfr[0x60]=acc;self.sfr[0x70]=0x9b
        self.sfr[1]=sp;self.dp=offset;self.ram[bank*8+1]=base&255;self.ram[bank*8+2]=base>>8;self.ram[bank*8+3]=1
        self.peak=sp;self.steps=0
    def get(self,a):return self.ram[a] if a<128 else self.sfr[a-128]
    def put(self,a,v):
        if a<128:self.ram[a]=v&255
        else:self.sfr[a-128]=v&255
    @property
    def a(self):return self.get(0xe0)
    @a.setter
    def a(self,v):self.put(0xe0,v)
    @property
    def sp(self):return self.get(0x81)
    @sp.setter
    def sp(self,v):self.put(0x81,v)
    @property
    def dp(self):return self.get(0x82)|(self.get(0x83)<<8)
    @dp.setter
    def dp(self,v):self.put(0x82,v);self.put(0x83,v>>8)
    def ra(self,r):return (self.get(0xd0)&0x18)+r
    def reg(self,r):return self.ram[self.ra(r)]
    def sr(self,r,v):self.ram[self.ra(r)]=v&255
    def byte(self):
        v=self.code[self.pc];self.pc=(self.pc+1)&65535;return v
    def push(self,v):
        assert self.sp<255,'stack wrap outside fixture';self.sp+=1;self.peak=max(self.peak,self.sp);self.ram[self.sp]=v
    def pop(self):
        v=self.ram[self.sp];assert self.sp>0;self.sp-=1;return v
    def add(self,b,c=0):
        a=self.a;n=a+b+c;v=n&255;self.a=v
        p=self.get(0xd0)&0x3b
        p|=(0x80 if n>255 else 0)|(0x40 if (a&15)+(b&15)+c>15 else 0)|(4 if (a^v)&(b^v)&0x80 else 0)
        self.put(0xd0,p)
    def step(self):
        pc=self.pc;op=self.byte();self.steps+=1
        if op==0xc0:self.push(self.get(self.byte()))
        elif op==0xd0:self.put(self.byte(),self.pop())
        elif op==0x85:a=self.byte();self.put(self.byte(),self.get(a))
        elif 0xa8<=op<=0xaf:self.sr(op-0xa8,self.get(self.byte()))
        elif 0x88<=op<=0x8f:self.put(self.byte(),self.reg(op-0x88))
        elif op==0xe5:self.a=self.get(self.byte())
        elif op==0xf5:self.put(self.byte(),self.a)
        elif op==0x24:self.add(self.byte())
        elif 0x28<=op<=0x2f:self.add(self.reg(op-0x28))
        elif 0x38<=op<=0x3f:self.add(self.reg(op-0x38),self.get(0xd0)>>7)
        elif 0xf8<=op<=0xff:self.sr(op-0xf8,self.a)
        elif 0xe8<=op<=0xef:self.a=self.reg(op-0xe8)
        elif op in (0xe6,0xe7):self.a=self.ram[self.reg(op-0xe6)]
        elif 0x08<=op<=0x0f:self.sr(op-8,self.reg(op-8)+1)
        elif op==0x53:a=self.byte();self.put(a,self.get(a)&self.byte())
        elif op==0x15:a=self.byte();self.put(a,self.get(a)-1)
        elif op==0x12:
            h=self.byte();l=self.byte();self.push(self.pc&255);self.push(self.pc>>8);self.pc=(h<<8)|l
        elif op==0x22:
            h=self.pop();l=self.pop();self.pc=(h<<8)|l
        elif 0xb8<=op<=0xbf:
            v=self.reg(op-0xb8);n=self.byte();rel=self.byte();self.put(0xd0,(self.get(0xd0)&0x7f)|(0x80 if v<n else 0))
            if v!=n:self.pc=(self.pc+(rel if rel<128 else rel-256))&65535
        else:raise AssertionError(f'unsupported {pc:04x}: {op:02x}')
        self.put(0xd0,(self.get(0xd0)&0xfe)|(self.a.bit_count()&1))
    def run(self,stop):
        for _ in range(100):
            if self.pc==stop:return
            self.step()
        raise AssertionError('step budget')

def build(here,td):
    def run(*cmd):return subprocess.check_output(cmd,cwd=td,text=True,stderr=subprocess.STDOUT)
    version=run('sdcc','--version').splitlines()[0]
    flags=('sdcc','-mmcs51','--model-small','--std-c11')
    run(*flags,'-c',str(here/'offset.c'),'-o','offset.rel')
    run('sdas8051','-plosgff','offset_thunk.rel',str(here/'offset_thunk.asm'))
    run('sdcc','-mmcs51','--model-small','--code-loc','0','--code-size','0x1000','--iram-size','0x100','-o','probe.ihx','offset.rel','offset_thunk.rel')
    m=(Path(td)/'probe.map').read_text()
    def sym(n):return int(re.search(r'^\s*(?:C:\s*)?([0-9a-fA-F]+)\s+'+re.escape(n)+r'\s',m,re.M)[1],16)
    return Path(td)/'probe.ihx',sym('_jm_offset_thunk'),sym('_main'),sym('_bp'),version

def main(root,baseline,out,fixture):
    with zipfile.ZipFile(baseline) as z:
        names=[n for n in z.namelist() if n.lower().endswith('.bin') and z.getinfo(n).file_size==524288]
        assert len(names)>=2;raw=z.read(names[0]);assert hashlib.sha256(raw).hexdigest()==BASELINE and all(z.read(n)==raw for n in names)
    w2=raw[0x10000:0x1df65];assert w2==raw[0x30000:0x3df65]
    with tempfile.TemporaryDirectory() as td:
        if fixture is None:hexpath,entry,done,bp,compiler=build(Path(__file__).resolve().parent,td);mode='fresh SDCC build'
        else:
            hexpath=fixture;entry,done,bp=0xc4,0xc2,8;compiler='SDCC 4.5.0 #15242 (recorded ATL compile)';mode='replay recorded ATL Intel HEX; not fresh build'
            assert hashlib.sha256(hexpath.read_bytes()).hexdigest()=='a3bcd7c2ec4da9fb2e32ccecf22d2affa4149b56f66358d0fff27bcb53238c5d'
        code=ihx(hexpath);count=steps=original_steps=0;peak_delta=0
        for bank,i,off,sp in itertools.product(range(4),range(256),(0,0x10,0x100,0xffff),(0x4d,0x61,0x71,0xf4)):
            base=((i*73+17)&255)<<8|i;acc=(i*19+off)&255;psw=(i*11)&0xe6
            v=Cpu(code,entry,bank,base,off,acc,psw,sp);v.ram[sp-1]=done&255;v.ram[sp]=done>>8
            before=bytes(v.ram);sfr=bytes(v.sfr)
            v.run(done)
            assert v.dp==(base+off)&65535 and v.sp==sp-2
            assert v.ram[:sp+1]==before[:sp+1] and v.ram[v.peak+1:]==before[v.peak+1:]
            assert v.get(0xd0)==sfr[0x50] and v.a==acc and v.get(0xf0)==sfr[0x70]
            assert all(v.sfr[j]==sfr[j] for j in range(128) if j not in (1,2,3))
            assert v.peak-sp==11
            orig=Cpu(w2,0x5a10,bank,base,off,acc,psw,sp);orig.run(0x5a1f)
            assert orig.dp==v.dp and orig.a==acc and orig.reg(0)==acc
            assert all(orig.reg(r)==v.reg(r) for r in (1,2,3))
            steps+=v.steps;original_steps+=orig.steps;count+=1;peak_delta=max(peak_delta,v.peak-sp)
        result={'baseline':BASELINE,'mode':mode,'compiler':compiler,'fixture_sha256':hashlib.sha256(hexpath.read_bytes()).hexdigest(),'initialized_code_bytes':len(code),'linked_code_span':max(code)+1,'entry':entry,'return_sentinel':done,'bp_address':bp,'cases':count,'compiled_steps':steps,'original_prefix_steps':original_steps,'peak_additional_stack':peak_delta,'safe_entry_sp_max_under_test':244,'ucsim':'NOT RUN (ATL stopped after successful build)' if fixture else 'NOT RUN (bounded local byte interpreter only)','scope':'isolated instruction subset, address result comparison with original W2 kind1 prefix, interrupts disabled; not complete original ABI or target firmware'}
    out.write_text(json.dumps(result,indent=2,sort_keys=True)+'\n');print(result)
if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('root',type=Path);p.add_argument('baseline',type=Path);p.add_argument('out',type=Path);p.add_argument('--fixture',type=Path);a=p.parse_args();main(a.root,a.baseline,a.out,a.fixture)
