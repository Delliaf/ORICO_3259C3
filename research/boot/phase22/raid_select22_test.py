#!/usr/bin/env python3
"""A6k: original CPU vs independent C with scripted peripheral observations."""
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
    _fields_=[("w",Write*128),("n",C.c_uint),("stop",u16),("ptr",u16),("src",u16),("dst",u16),("ctx",u8),("idx",u8),("sub",u8),("e5",u8),("used87",u8),("used738",u8),("usedf8",u8),("usedfc",u8),("stream",u8*24),("ns",C.c_uint)]
class Scripted(VM):
    def __init__(self,*a,observed,**kw):
        self.obs={k:iter(v) for k,v in observed.items()};self.used={k:0 for k in observed};self.stream=[]
        super().__init__(*a,**kw)
        owner=self
        class X(dict):
            def get(self,k,default=None):
                if k in owner.obs:
                    owner.used[k]+=1
                    return next(owner.obs[k])
                return super().get(k,default)
        self.x=X(self.x)
    def put(self,a,v):
        if a in (0xf2,0xf3):self.stream.append((a,v&255))
        super().put(a,v)
def arr(x):
    m=(u8*65536)()
    for k,v in x.items():m[k]=v
    return m
def vec(v):return (u8*len(v))(*v)
def compare(vm,t,entry,key):
    res=vm.run(entry,stop=t.stop)
    assert res==("stop",t.stop),(key,res)
    assert vm.writes==[(t.w[j].a,t.w[j].v) for j in range(t.n)],(key,vm.writes,[(t.w[j].a,t.w[j].v) for j in range(t.n)])
    assert vm.get(0x9b)==t.ctx and vm.get(0xe5)==t.e5,(key,"ctx/e5",vm.get(0x9b),t.ctx,vm.get(0xe5),t.e5)
    if t.src:assert (vm.get(0xfc)|vm.get(0xfd)<<8)==t.src,(key,"src")
    assert vm.used.get(0xfc87,0)==t.used87 and vm.used.get(0xf738,0)==t.used738
    assert vm.used.get(0xfcf8,0)==t.usedf8 and vm.used.get(0xfcfc,0)==t.usedfc
    expected=[(0xf2 if j%8<4 else 0xf3,t.stream[j]) for j in range(t.ns)]
    assert vm.stream==expected,(key,vm.stream,expected)
def main():
    ap=argparse.ArgumentParser();ap.add_argument("baseline",type=Path);ap.add_argument("output",type=Path);a=ap.parse_args()
    assert hashlib.sha256(a.baseline.read_bytes()).hexdigest()==ZIP
    raw=load(a.baseline);assert len(raw)==524288 and hashlib.sha256(raw).hexdigest()==BASE
    enc=raw[0x1000:0xfffc];enc=enc[:(len(enc.rstrip(b'\0'))+3)&~3]
    c=transform(enc);assert verify_inner(c) and transform(c)==enc;c=c[:-4]
    with tempfile.TemporaryDirectory() as td:
        so=Path(td)/"test.so"
        subprocess.run(["gcc","-std=c11","-O2","-Wall","-Wextra","-Werror","-pedantic","-shared","-fPIC",str(Path(__file__).with_name("jm_raid_select22.c")),"-o",str(so)],check=True)
        lib=C.CDLL(str(so));lib.jm_select_existing.argtypes=[p8,p8,p8,u8,u8,u16];lib.jm_select_existing.restype=Trace
        lib.jm_select_compare.argtypes=[p8,p8,p8,p8,p8,u8];lib.jm_select_compare.restype=Trace
        rng=random.Random(2271);counts={"existing":0,"compare":0,"stream_bytes":0,"stops":{}}
        def count(name,t):
            counts[name]+=1;counts["stream_bytes"]+=t.ns
            k=format(t.stop,"04x");counts["stops"][k]=counts["stops"].get(k,0)+1
        for n,member,active,match,flags,ready in product(range(9),range(9),range(8),range(4),(0,8),(0,1)):
            if member>n:continue
            f738=[int(bool(active&(1<<i))) for i in range(3)]
            fc87=[int(j==member) for j in range(n)]
            if member<n:fc87=fc87[:member+1]+[int(j==match) for j in range(3) if f738[j]]
            x={0xd811:n,0xd816:flags,0xf75b:ready}
            t=lib.jm_select_existing(arr(x),vec(fc87),vec(f738),2,0x55,0xd200)
            vm=Scripted(c,x=x,d={0x9b:2,0xe5:0x55,0xfe:0,0xff:0xd2},observed={0xfc87:fc87,0xf738:f738})
            compare(vm,t,0x23d5,(n,member,active,match,flags,ready))
            assert vm.get(0x39)*256+vm.get(0x3a)==t.ptr
            assert vm.get(0x2b)==t.idx
            assert (vm.get(0xfe)|vm.get(0xff)<<8)==t.dst
            count("existing",t)
        for active,probe,f8,fc,ready in product(range(8),range(8),range(8),range(8),(0,1)):
            f738=[int(bool(active&(1<<i))) for i in range(3)]
            fc87=[int(bool(probe&(1<<i))) for i in range(3) if f738[i]]
            fcf8=[int(bool(f8&(1<<i))) for i in range(3) if f738[i] and probe&(1<<i)]
            fcfc=[int(bool(fc&(1<<i))) for i in range(3) if f738[i] and probe&(1<<i) and not f8&(1<<i)]
            x={0xf75b:ready,**{j:rng.randrange(256) for j in range(0xeab8,0xeac4)},**{j:rng.randrange(256) for j in range(0xd830,0xd834)}}
            t=lib.jm_select_compare(arr(x),vec(fc87),vec(f738),vec(fcf8),vec(fcfc),0x55)
            vm=Scripted(c,x=x,d={0x9b:0,0xe5:0x55},observed={0xfc87:fc87,0xf738:f738,0xfcf8:fcf8,0xfcfc:fcfc})
            compare(vm,t,0x24bc,(active,probe,f8,fc,ready))
            count("compare",t)
        result={"baseline_sha256":BASE,**counts,"total":counts["existing"]+counts["compare"],"scope":"offline original CPU vs C; scripted FC87/F738/FCF8/FCFC observations; stops before hardware-dependent continuation"}
        a.output.write_text(json.dumps(result,sort_keys=True,indent=2)+"\n")
        print(json.dumps(result,sort_keys=True))
if __name__=="__main__":main()
