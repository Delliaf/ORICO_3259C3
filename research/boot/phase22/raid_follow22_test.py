#!/usr/bin/env python3
"""Offline 9C3F/9FA5/9438; per-selector synthetic fixture, no real ATA."""
import argparse,ctypes as C,hashlib,json,random,subprocess,tempfile
from pathlib import Path
from itertools import product
from audit import load
from window1_codec import transform,verify_inner
from info22_test import VM
BASE="6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f"
ZIP="81c287b77dfb050ee8c3ea184bc5c863466ef1245a30c0f3fc4c08531e87c311"
u8=C.c_uint8;u16=C.c_uint16;p8=C.POINTER(u8)
class Write(C.Structure):
    _fields_=[("a",u16),("v",u8)]
class Trace(C.Structure):
    _fields_=[("w",Write*32),("n",C.c_uint),("next",u16),("fired",u8)]
class Aperture(VM):
    # Explicit fixture provides per-selector state, not hardware mapping.
    def __init__(self,*args,masks,fault,busy,**kw):
        self.masks=masks;self.fault=fault;self.busy=busy;self.sfr=[]
        super().__init__(*args,**kw)
    def get(self,a):
        if a==0xa6:return self.masks[super().get(0x96)]
        return super().get(a)
    def put(self,a,v):
        super().put(a,v)
        if a in (0x96,0xda,0xdb,0xaa):self.sfr.append((a,v&255))
    def run(self,*args,**kwargs):
        # VM's MOVX uses x.get; customize mapping using a read-only overlay.
        owner=self
        class X(dict):
            def get(self,k,default=None):
                i=VM.get(owner,0x96)
                if k in (0xfd38,0xfdcb):
                    return (owner.fault if k==0xfd38 else owner.busy)[i]
                return super().get(k,default)
        self.x=X(self.x)
        return super().run(*args,**kwargs)
def arr(x):
    a=(u8*65536)()
    for k,v in x.items():a[k]=v
    return a
def writes(t):return [(t.w[i].a,t.w[i].v) for i in range(t.n)]
def main():
    ap=argparse.ArgumentParser();ap.add_argument("baseline",type=Path);ap.add_argument("output",type=Path);a=ap.parse_args()
    assert hashlib.sha256(a.baseline.read_bytes()).hexdigest()==ZIP
    raw=load(a.baseline);assert len(raw)==524288 and hashlib.sha256(raw).hexdigest()==BASE
    enc=raw[0x1000:0xfffc];enc=enc[:(len(enc.rstrip(b'\0'))+3)&~3]
    c=transform(enc);assert verify_inner(c) and transform(c)==enc;c=c[:-4]
    with tempfile.TemporaryDirectory() as td:
        so=Path(td)/"test.so"
        subprocess.run(["gcc","-std=c11","-O2","-Wall","-Wextra","-Werror","-pedantic","-shared","-fPIC",str(Path(__file__).with_name("jm_raid_follow22.c")),"-o",str(so)],check=True)
        lib=C.CDLL(str(so));lib.jm_raid_issue_scan.argtypes=[p8,u8,u8,p8];lib.jm_raid_issue_scan.restype=Trace
        lib.jm_raid_finish_scan.argtypes=[p8,p8,p8,p8];lib.jm_raid_finish_scan.restype=Trace
        counts={"issue":0,"finish":0}
        zero=(0,)*4
        for stage,mask,busy,masks in product(range(2),range(256),(0,1,255),((1,2,4,8),(128,64,32,16),(1,1,1,1),(0,255,1,2))):
            entry=0x9fa5 if stage else 0x9c3f
            x={0xeb62:mask,0xea8d:mask}
            t=lib.jm_raid_issue_scan(arr(x),stage,busy,(u8*4)(*masks))
            vm=Aperture(c,x=x,d={0xe1:busy,0x56:entry>>8,0x57:entry&255},masks=masks,fault=zero,busy=zero)
            assert vm.run(entry)==("ret",0x9fd6 if stage else 0x9c77)
            assert vm.writes==writes(t)
            assert vm.get(0x56)*256+vm.get(0x57)==t.next
            expected=[]
            if not busy:
                for i in range(4):
                    expected.append((0x96,i))
                    if t.fired&(1<<i):expected.extend([(0xda,i),(0xdb,0),(0xaa,0xe1 if stage else 0xe5)])
                expected.append((0x96,4))
            assert vm.sfr==expected
            counts["issue"]+=1
        for mask,states in product(range(16),product(range(3),repeat=4)):
            masks=(1,2,4,8);fault=tuple(int(s==1) for s in states);busy=tuple(int(s==2) for s in states)
            x={0xea8d:mask,0xeb4e:1,0xeb77:128}
            t=lib.jm_raid_finish_scan(arr(x),*( (u8*4)(*v) for v in (masks,fault,busy)))
            vm=Aperture(c,x=x,d={0x56:0x94,0x57:0x38,0x58:0x55},masks=masks,fault=fault,busy=busy)
            assert vm.run(0x9438)==("ret",0x9475 if t.next==0xada7 else 0x9482)
            assert vm.writes==writes(t) and vm.get(0x56)*256+vm.get(0x57)==t.next
            assert vm.get(0x58)==(0 if t.next==0x8f5b else 0x55)
            counts["finish"]+=1
        result={"baseline_sha256":BASE,**counts,"total":sum(counts.values()),"scope":"offline original CPU vs host C; synthetic per-selector mask and status observations, no ATA execution"}
        a.output.write_text(json.dumps(result,sort_keys=True,indent=2)+"\n")
        print(json.dumps(result,sort_keys=True))
if __name__=="__main__":main()
