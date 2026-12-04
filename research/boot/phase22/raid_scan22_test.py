#!/usr/bin/env python3
"""A6d bounded descriptor generation and RAID scheduler start/status."""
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
    _fields_=[("w",Write*160),("n",C.c_uint),("next",u16),("result",u8)]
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
        subprocess.run(["gcc","-std=c11","-O2","-Wall","-Wextra","-Werror","-pedantic","-shared","-fPIC",str(Path(__file__).with_name("jm_raid_scan22.c")),"-o",str(so)],check=True)
        lib=C.CDLL(str(so))
        for name,types in (("jm_descriptor_text",[p8,u16,u16,u8,u8]),("jm_raid_scan_start",[p8,u8,u8,u16]),("jm_raid_scan_status",[p8,u8,u16])):
            f=getattr(lib,name);f.argtypes=types;f.restype=Trace
        rng=random.Random(2264);counts=dict(descriptor=0,scan_start=0,scan_status=0)
        strings=(b"",b"A\0B\0C\0D\0",b"MODEL\0FIRST\0SECOND\0THIRD\0",b"A"*39+b"\0"+b"B"*41+b"\0C\0",b"A"*40+b"\0B\0C\0",b"A"*123,b"\0"+b"X"*121+b"\0",b"\0\0\0\0")
        for i,k,sel,tailflag,data in product(range(3),range(8),range(4),(0,1),strings):
            x={0xec81:i,0xeb3d+i:k,0xeae4+i:sel}
            x.update({0xc800+j:v for j,v in enumerate(data.ljust(123,b'\0'))})
            x.update({0xc900+j:rng.randrange(256) for j in range(20)})
            fill=rng.randrange(256)
            m=arr(x);t=lib.jm_descriptor_text(m,0xc800,0xc900,fill,tailflag)
            d={0x43:0xc8,0x44:0,0x46:0xc9,0x47:0,0x92:fill,0x80:16*tailflag}
            vm=VM(c,x=x,d=d);assert vm.run(0x7857)==("ret",0x7929)
            assert vm.writes==writes(t),(i,k,sel,tailflag,data,vm.writes,writes(t))
            assert vm.x[0xec18]*256+vm.x[0xec19]==0xe5a4+60*k
            counts["descriptor"]+=1
        for n,busy,flags,a6 in product(range(7),(0,1,255),range(16),(0,1,0x80,255)):
            x={0xeb61:n,**{0xebc0+i:flags for i in range(n)},**{0xeb37+i:i%4 for i in range(n)}}
            t=lib.jm_raid_scan_start(arr(x),busy,a6,0x8311)
            vm=VM(c,x=x,d={0xc4:busy,0xa6:a6,0x56:0x83,0x57:0x11})
            end=0x831d if n==0 else 0x83af
            assert vm.run(0x8311)==("ret",end)
            assert vm.writes==writes(t)
            assert vm.get(0x56)*256+vm.get(0x57)==t.next
            assert vm.get(0xf5)==(15 if n and not busy else 0)
            counts["scan_start"]+=1
        for mask,a6,old,fd38,fdcb,fdc3,fdca,fdc9,fd24 in product((0,1,255),(0,1,128),(0,1),(0,1),(0,1),(0,1),(0,1),(0,1),(0,1)):
            x={0xeb62:mask,0xea8d:old,0xfd38:fd38,0xfdcb:fdcb,0xfdc3:fdc3,0xfdca:fdca,0xfdc9:fdc9,0xfd24:fd24}
            t=lib.jm_raid_scan_status(arr(x),a6,0x8ab9)
            vm=VM(c,x=x,d={0xa6:a6,0x56:0x8a,0x57:0xb9})
            if t.result==3:assert vm.run(0x8ab9,stop=0x8b25)==("stop",0x8b25)
            else:
                end={0:0x8b31,1:0x8b17,2:0x8b24}[t.result]
                assert vm.run(0x8ab9)==("ret",end)
                assert vm.get(0x56)*256+vm.get(0x57)==t.next
            assert vm.writes==writes(t)
            counts["scan_status"]+=1
        result={"baseline_sha256":BASE,**counts,"total":sum(counts.values()),"scope":"offline original W1 CPU vs host C; synthetic static aperture, bounded descriptor inputs; scheduler bit4 and deeper follow-up excluded"}
        a.output.write_text(json.dumps(result,sort_keys=True,indent=2)+"\n")
        print(json.dumps(result,sort_keys=True))
if __name__=="__main__":main()
