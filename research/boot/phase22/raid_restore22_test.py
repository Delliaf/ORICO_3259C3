#!/usr/bin/env python3
"""A6j offline metadata restore, original CPU vs independent host C."""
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
    _fields_=[("w",Write*128),("n",C.c_uint),("src",u16),("dst",u16),("stop",u16),("ctx",u8),("slot",u8),("c9",u8),("ca",u8),("e5",u8),("mode",u8)]
class ObservedVM(VM):
    def __init__(self,*a,**kw):
        self.stream=[]
        super().__init__(*a,**kw)
    def put(self,a,v):
        if a in (0xcb,0xcd,0xce,0xcf):self.stream.append((a,v&255))
        super().put(a,v)
def main():
    ap=argparse.ArgumentParser();ap.add_argument("baseline",type=Path);ap.add_argument("output",type=Path);a=ap.parse_args()
    assert hashlib.sha256(a.baseline.read_bytes()).hexdigest()==ZIP
    raw=load(a.baseline);assert len(raw)==524288 and hashlib.sha256(raw).hexdigest()==BASE
    enc=raw[0x1000:0xfffc];enc=enc[:(len(enc.rstrip(b'\0'))+3)&~3]
    c=transform(enc);assert verify_inner(c) and transform(c)==enc;c=c[:-4]
    with tempfile.TemporaryDirectory() as td:
        so=Path(td)/"test.so"
        subprocess.run(["gcc","-std=c11","-O2","-Wall","-Wextra","-Werror","-pedantic","-shared","-fPIC",str(Path(__file__).with_name("jm_raid_restore22.c")),"-o",str(so)],check=True)
        lib=C.CDLL(str(so));lib.jm_metadata_restore.argtypes=[p8]+[u8]*7;lib.jm_metadata_restore.restype=Trace
        lib.jm_metadata_member_find.argtypes=[p8]+[u8]*4;lib.jm_metadata_member_find.restype=Trace
        rng=random.Random(2270);counts={"restore":0,"member":0,"stream_bytes":0}
        def arr(x):
            m=(u8*65536)()
            for k,v in x.items():m[k]=v
            return m
        def compare(vm,t,entry,stop,key):
            res=vm.run(entry,stop=stop)
            assert res==("stop",stop),(key,res)
            want=[(t.w[j].a,t.w[j].v) for j in range(t.n)]
            assert vm.writes==want,(key,vm.writes,want)
        for k,flags,n,nonzero1,nonzero2 in product((0,1,2,3,255),range(0,128,8),range(9),(0,1),(0,1)):
            x={j:rng.randrange(256) for j in range(0xd800,0xdc00)}
            x.update({0xf739:k,0xf7df:n,0xd816:flags,0xe788:12,0xe78c:16})
            if not nonzero1:x[0xd820]=x[0xd821]=0
            if not nonzero2:x[0xd82a]=x[0xd82b]=0
            b6,a6=[rng.randrange(256) for _ in range(2)]
            t=lib.jm_metadata_restore(arr(x),2,7,3,4,0x55,b6,a6)
            vm=ObservedVM(c,x=x,d={0x9b:2,0x9c:7,0xc9:3,0xca:4,0xe5:0x55,0xb6:b6,0xa6:a6})
            # For RET paths stop at the actual return after AD55.
            stop=0x28ee if t.stop==0x28ee else 0x29ad
            compare(vm,t,0x25f0,stop,(k,flags,n,nonzero1,nonzero2))
            assert vm.get(0x9b)==t.ctx and vm.get(0x9c)==t.slot
            assert vm.get(0xc9)==t.c9 and vm.get(0xca)==t.ca and vm.get(0xe5)==t.e5
            if k<3:
                assert vm.get(0xfc)|vm.get(0xfd)<<8==t.src
                assert vm.get(0xfe)|vm.get(0xff)<<8==t.dst
                stream=[(0xcd,x[j]) for j in (0xd82c,0xd82d,*range(0xd87c,0xd880))]
                if flags&0x50:stream += [(0xcb,x[j]) for j in range(0xd81a,0xd820)]
                assert vm.stream==stream,(vm.stream,stream)
                counts["stream_bytes"]+=len(stream)
            counts["restore"]+=1
        for n,match,busy,flags,slot,port,sub,f73c in product((0,1,4,8),(0,1,255),(0,1),(0,32),(0,1),range(4),range(2),(0,1)):
            x={j:rng.randrange(256) for j in range(0xd800,0xdc00)}
            x.update({0xf7df:n,0xfc87:match,0xf75b:busy,0xd816:flags,0xd819:slot,0xf73c:f73c,0xe788:12,0xe78c:16,0xfdd6:1,0xfdd7:2})
            b6,a6=[rng.randrange(256) for _ in range(2)]
            t=lib.jm_metadata_member_find(arr(x),port,sub,b6,a6)
            vm=ObservedVM(c,x=x,d={0x96:port,0x97:sub,0xb6:b6,0xa6:a6})
            res=vm.run(0x28ee)
            assert res[0]=="ret",(res,n,match)
            want=[(t.w[j].a,t.w[j].v) for j in range(t.n)]
            assert vm.writes==want,(n,match,busy,flags,slot,port,sub,f73c,vm.writes,want)
            if n and match:
                stream=[]
                if flags&32 and slot==0:stream += [(0xcb,x[j]) for j in range(0xd81a,0xd820)]
                stream += [(0xcf,x[j]) for j in range(0xd8bc,0xd8c0)]
                stream += [(0xce,x[j]) for j in range(0xd80c,0xd810)]
                assert vm.stream==stream,(vm.stream,stream)
                counts["stream_bytes"]+=len(stream)
            counts["member"]+=1
        result={"baseline_sha256":BASE,**counts,"total":counts["restore"]+counts["member"],"scope":"offline original CPU vs C, fixed FC87 and F7DF, synthetic streams, no DMA, allocation or physical device"}
        a.output.write_text(json.dumps(result,sort_keys=True,indent=2)+"\n")
        print(json.dumps(result,sort_keys=True))
if __name__=="__main__":main()
