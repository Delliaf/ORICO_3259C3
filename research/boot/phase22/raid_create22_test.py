#!/usr/bin/env python3
"""Offline A6c original fragment and independent C comparisons."""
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
    _fields_=[("w",Write*256),("n",C.c_uint),("outcome",u8),("count",u8)]
class Serial(VM):
    def __init__(self,*args,fa=(),**kwargs):
        self.fa=iter(fa);self.stream=[];self.readstream=[]
        super().__init__(*args,**kwargs)
    def get(self,a):
        if a==0xfa:
            v=next(self.fa);self.readstream.append(v);return v
        return super().get(a)
    def put(self,a,v):
        super().put(a,v)
        if a in (0x8f,0xf9,0xfa):self.stream.append((a,v&255))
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
        subprocess.run(["gcc","-std=c11","-O2","-Wall","-Wextra","-Werror","-pedantic","-shared","-fPIC",str(Path(__file__).with_name("jm_raid_create22.c")),"-o",str(so)],check=True)
        lib=C.CDLL(str(so))
        for name,types in (("jm_raid_create_prepare",[p8,u16]),("jm_aux_prepare",[p8,u16,u8,p8])):
            f=getattr(lib,name);f.argtypes=types;f.restype=Trace
        rng=random.Random(2263)
        counts=dict(create=0,busy=0,terminal=0,aux=0,aux_wait=0)
        for base,m1,m2,fc31 in product((0xd200,0xd400),range(64),range(8),(0,8)):
            x={base+i:rng.randrange(256) for i in range(512)}
            for i in range(6):x[base+16+16*i]=int(bool(m1&(1<<i)))
            for i in range(3):
                off=base+0x150+32*i;x[off]=int(bool(m2&(1<<i)));x[off+4]=rng.randrange(4);x[off+5]=rng.randrange(2)
            for i in range(8):x[0xec10+i]=1
            x[0xfc31]=fc31
            root,node=0xe792,0xeae7
            x.update({root+2:root>>8,root+3:root&255,root+4:root>>8,root+5:root&255})
            t=lib.jm_raid_create_prepare(arr(x),base)
            d={0x1a:base>>8,0x1b:0,0x2c:root>>8,0x2d:root&255}
            vm=VM(c,x=x,d=d)
            if t.outcome==1:
                assert vm.run(0x4074,stop=0x8272)==("stop",0x8272)
                assert vm.writes==writes(t),(base,m1,m2,fc31,vm.writes,writes(t))
            else:
                assert t.outcome==2 and vm.run(0x4074)==("ret",0x4378)
                extra=[(0xea63,0),(0xea60,0),(0xeb60,1),(node+2,root>>8),(node+3,root&255),(node+4,root>>8),(node+5,root&255),(root+2,node>>8),(root+3,node&255),(root+4,node>>8),(root+5,node&255)]
                assert vm.writes==writes(t)+extra,(base,m1,m2,fc31,vm.writes,writes(t))
                assert vm.get(0x14)*256+vm.get(0x15)==0xa23f and vm.get(0x56)*256+vm.get(0x57)==0x8311
            assert vm.x[0xeb61]==t.count and not vm.stack
            counts["create"]+=1
        for busy in range(1,256):
            vm=VM(c,x={0xeb60:busy});assert vm.run(0x4074)==("ret",0x437c) and not vm.writes;counts["busy"]+=1
        for base,token in product((0xd200,0xd400),[0xad00+i for i in range(256)]+[0x00a6,0x00a7,0xffff,0x8311]):
            root,node=0xe792,0xeae7
            x={0xe785:1,0xeb60:1,root+2:node>>8,root+3:node&255,root+4:node>>8,root+5:node&255,node+2:root>>8,node+3:root&255,node+4:root>>8,node+5:root&255}
            vm=VM(c,x=x,d={0x1a:base>>8,0x1b:0,0x56:token>>8,0x57:token&255,0x2c:root>>8,0x2d:root&255})
            if token in (0xada6,0xada7):
                assert vm.run(0xa23f,stop=0x8272)==("stop",0x8272)
                assert vm.writes==[(0xe785,0),(0xeb60,0),(root+2,root>>8),(root+3,root&255),(root+4,root>>8),(root+5,root&255),(base+11,0 if token==0xada6 else 4)]
                assert vm.get(0xa8)&128
            else:
                assert vm.run(0xa23f)==("ret",0xa26b) and not vm.writes
            counts["terminal"]+=1
        for base,flag,extra,mode,fc03,seed in product((0xd200,0xd400),(0,1,2,3,255),(0,1,255),(0,2,3,255),(0,0x60),range(4)):
            x={base+i:rng.randrange(256) for i in range(512)}
            x.update({base+0x10:flag,base+0x14:extra,0xfc03:fc03})
            for k in (0xfa12,0xfa02,0xfa0a,0xfa0b,0xfa10):x[k]=rng.randrange(256)
            fa=bytes(rng.randrange(256) for _ in range(4))
            t=lib.jm_aux_prepare(arr(x),base,mode,(u8*4)(*fa))
            vm=Serial(c,x=x,d={0x1a:base>>8,0x1b:0,0xe6:mode},fa=fa)
            assert vm.run(0x792a,stop=0x8272)==("stop",0x8272)
            assert vm.writes==writes(t),(flag,extra,mode,fc03,vm.writes,writes(t))
            expected=[(0x8f,4)]+[(0xf9,x[base+0x1c+i]) for i in range(4)]+[(0x8f,8)]
            if flag&2:expected += [(0xfa,0x20),(0xfa,base>>8),(0xfa,x[base+0x1a]),(0xfa,x[base+0x1b])]
            else:expected += [(0xfa,x[base+0x20+i]) for i in range(4)]+[(0x8f,8)]
            assert vm.stream==expected and vm.readstream==([] if flag&2 else list(fa))
            assert all(vm.x[k]==x[k] for k in (0xfa12,0xfa02,0xfa0a,0xfa0b,0xfa10))
            counts["aux"]+=1
        for busy in (1,128,255):
            vm=VM(c,x={0xfb20:busy})
            try:vm.run(0x8d64,limit=300)
            except ValueError as exc:assert str(exc).startswith("limit ")
            else:raise AssertionError("unexpected progress")
            assert not vm.writes and set(vm.reads)=={0xfb20}
            counts["aux_wait"]+=1
        result={"baseline_sha256":BASE,**counts,"total":sum(counts.values()),"scope":"offline original W1 CPU vs host C; synthetic ordinary RAM and opaque streams; 03/04 conditional EC10 nonzero, no hardware"}
        a.output.write_text(json.dumps(result,sort_keys=True,indent=2)+"\n")
        print(json.dumps(result,sort_keys=True))
if __name__=="__main__":main()
