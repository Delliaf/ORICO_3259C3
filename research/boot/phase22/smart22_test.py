#!/usr/bin/env python3
"""Phase22B2: original SMART gates, sector checksum, IRQ selection; no device I/O."""
import argparse, ctypes as C, hashlib, json, subprocess, tempfile, random
from itertools import product
from pathlib import Path
from audit import load
from window1_codec import transform, verify_inner
from vm_w1 import VM
BASE="6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f"
ZIP="81c287b77dfb050ee8c3ea184bc5c863466ef1245a30c0f3fc4c08531e87c311"
u8=C.c_uint8;u16=C.c_uint16
class Smart(C.Structure):
    _fields_=[("exit_pc",u16),("callback",u16),("count",u8),("address",u16*2),("value",u8*2)]
class Trace(VM):
    def __init__(self,*args,**kw):
        self.context=[];super().__init__(*args,**kw)
    def put(self,a,v):
        super().put(a,v)
        if a==0x96:self.context.append(v&255)

def main():
    ap=argparse.ArgumentParser()
    ap.add_argument("baseline",type=Path);ap.add_argument("output",type=Path)
    args=ap.parse_args()
    assert hashlib.sha256(args.baseline.read_bytes()).hexdigest()==ZIP
    raw=load(args.baseline);assert len(raw)==524288 and hashlib.sha256(raw).hexdigest()==BASE
    codes=[]
    for base in (0,0x20000):
        enc=raw[base+0x1000:base+0xfffc];enc=enc[:(len(enc.rstrip(b'\0'))+3)&~3]
        c=transform(enc);assert verify_inner(c) and transform(c)==enc;codes.append(c[:-4])
    c,b=codes
    with tempfile.TemporaryDirectory() as td:
        libpath=Path(td)/"test.so"
        subprocess.run(["gcc","-std=c11","-O2","-Wall","-Wextra","-Werror","-pedantic","-shared","-fPIC",str(Path(__file__).with_name("jm_smart22.c")),"-o",str(libpath)],check=True)
        lib=C.CDLL(str(libpath))
        lib.jm_smart_gate.argtypes=[u8]*4;lib.jm_smart_gate.restype=Smart
        lib.jm_sector_checksum.argtypes=[C.POINTER(u8)];lib.jm_sector_checksum.restype=u8
        lib.jm_irq_contexts.argtypes=[u8]*5+[C.POINTER(u8)];lib.jm_irq_contexts.restype=C.c_size_t
        gates=0
        for mid,high,feature,flags in product((0x4f,0,255),(0xc2,0,255),range(256),(0,1,0x55,0xaa,255)):
            want=lib.jm_smart_gate(mid,high,feature,flags)
            vm=VM(c,x={0xf768:mid,0xf76a:high,0xf762:feature,0xf7d0:flags},d={0xb3:0x12,0xb2:0x34,0xc4:0x56})
            # For a scheduled path the original returns at 1784; all other
            # paths stop before shared completion routines, not their execution.
            end=vm.run(0x174f,stop=want.exit_pc)
            assert end==("stop",want.exit_pc)
            assert vm.writes==[(want.address[i],want.value[i]) for i in range(want.count)]
            assert (vm.get(0xb3)<<8|vm.get(0xb2))==(want.callback or 0x1234)
            assert vm.get(0xc4)==(1 if want.callback else 0x56)
            gates+=1
        # Both sum loops consume D000..D1FE exactly; first sets D1FE=A5.
        checksum=0; rng=random.Random(22)
        vectors=[bytes([v])*511 for v in (0,1,0x55,0x80,0xff)]+[bytes(rng.randrange(256) for _ in range(511)) for _ in range(11)]
        for block,entry in product(vectors,(0x34f3,0x3522)):
            data=bytearray(block)
            if entry==0x34f3:data[-1]=0xa5
            want=lib.jm_sector_checksum((u8*511)(*data))
            vm=VM(c,x={0xd000+i:v for i,v in enumerate(block)})
            assert vm.run(entry,stop=0x354a,limit=20000)==("stop",0x354a)
            assert vm.reads==list(range(0xd000,0xd1ff))
            assert vm.writes==([(0xd1fe,0xa5)] if entry==0x34f3 else [])+[(0xd1ff,want)]
            assert (sum(data)+want)&255==0
            checksum+=1
        irq=0
        for bank,f0,f1,f2,f3,e6,psw in product(range(2),(0,1),(0,1),(0,1),(0,1),(0,1,2,3,255),(0,8,16,24)):
            out=(u8*3)();n=lib.jm_irq_contexts(bank,f0,f1,f2,f3,out)
            want=list(out)[:n]
            x={0xf0f0:f0,0xf1f0:f1,0xf2f0:f2,0xf3f0:f3,0xfc3b:0,0xf7f0:0}
            d={0xe6:e6,0xe0:0x99,0xf0:0x88,0x82:0x77,0x83:0x66,0xd0:psw,0x96:0x55}
            vm=Trace(codes[bank],x=x,d=d)
            start,ret,stub=(0x9012,0x906a,0x59d3) if not bank else (0x1cbf,0x1d0d,0x0fb3)
            assert vm.run(start,stub=(stub,))==("reti",ret)
            assert vm.context==want and len(vm.calls)==n and all(t==stub for _,t,_ in vm.calls)
            assert vm.writes==[(0xfc17,e6 if not bank else 0)]
            assert all(vm.get(a)==d[a] for a in (0xe0,0xf0,0x82,0x83,0xd0,0xe6))
            assert vm.get(0x96)==(want[-1] if want else 0x55)
            assert not vm.stack
            irq+=1
        # Next callback path for SMART/IDENTIFY and READ BUFFER, other branches not modeled.
        follow=0
        for op in (0xb0,0xec,0xe4):
            for src in (0,1,2,3,255):
                vm=VM(c,x={0xf75a:src,0xf9e0:1},d={0xba:op})
                assert vm.run(0x88be,stop=0x8940)==("stop",0x8940)
                assert (vm.get(0xb3)<<8|vm.get(0xb2))==0x30f5
                assert vm.get(0xdb)==src and vm.get(0xda)==0x80
                assert vm.writes==[(0xf773,0x50),(0xf774,8),(0xf9f2,1)]
                follow+=1
    result={"baseline_sha256":BASE,"smart_gate_cases":gates,"checksum_cases":checksum,"irq_dispatch_cases":irq,"followup_cases":follow,"total":gates+checksum+irq+follow,
        "scope":"original bounded instructions vs independent host C; IRQ bodies stubbed, no physical bus or complete SMART payload generation"}
    args.output.write_text(json.dumps(result,sort_keys=True,indent=2)+"\n")
    print(json.dumps(result,sort_keys=True))
if __name__=="__main__":main()
