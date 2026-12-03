#!/usr/bin/env python3
"""A6h: original CPU versus C for D8xx and DBxx metadata, no device I/O."""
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
    _fields_=[("w",Write*512),("n",C.c_uint),("src",u16),("dst",u16),("selector",u8),("ctx",u8),("slot",u8),("sub",u8)]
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
        subprocess.run(["gcc","-std=c11","-O2","-Wall","-Wextra","-Werror","-pedantic","-shared","-fPIC",str(Path(__file__).with_name("jm_raid_metadata22.c")),"-o",str(so)],check=True)
        lib=C.CDLL(str(so))
        for name,types in (("jm_metadata_config",[p8,u8,u8,u8]),("jm_metadata_live",[p8]+[u8]*8),("jm_metadata_unpack_prefix",[p8,u8,u8,u8])):
            f=getattr(lib,name);f.argtypes=types;f.restype=Trace
        rng=random.Random(2268);counts=dict(config=0,live=0,unpack=0)
        def fixture():
            x={k:rng.randrange(256) for k in range(0xea00,0xed00)}
            x.update({k:rng.randrange(256) for k in range(0xd800,0xda00)})
            x.update({k:rng.randrange(256) for k in range(0xdb00,0xdc00)})
            x.update({k:rng.randrange(256) for k in (0xe7d7,0xe7d8,0xf740,0xf74c,0xf74d,0xf74e,0xf74f,0xf794,0xf795,0xf7dc)})
            return x
        def compare(vm,t,entry,stop,key):
            res=vm.run(entry,stop=stop)
            assert res==("stop",stop),(key,res)
            want=writes(t);got=vm.writes
            if got!=want:
                j=next((j for j,(g,w) in enumerate(zip(got,want)) if g!=w),min(len(got),len(want)))
                raise AssertionError((key,j,got[max(j-3,0):j+5],want[max(j-3,0):j+5],len(got),len(want)))
            if t.src:assert vm.get(0xfc)|vm.get(0xfd)<<8==t.src,(key,"src")
            if t.dst:assert vm.get(0xfe)|vm.get(0xff)<<8==t.dst,(key,"dst")
        for idx,ctx,typ,short,flag1,n,active in product(range(6),range(3),(0,1,3,5,6,255),(0,1),(0,1),(0,1,3,6),(0,1)):
            x=fixture();port=rng.randrange(4);sub=rng.randrange(2);k=rng.randrange(8)
            x.update({0xeb4f+idx:ctx,0xeae4+ctx:typ,0xeafa+2*ctx:flag1,0xeb3d+ctx:k,0xeb61:n,0xeaa0+2*idx:2 if short else 0})
            for j in range(6):
                x.update({0xebc0+j:4 if active else 0,0xeb4f+j:ctx if j%2==0 else (ctx+1)%3,0xea98+j:j,0xeb37+j:j%4,0xeac6+j:j%2})
            x[0xeb4f+idx]=ctx;x[0xebc0+idx]=4
            t=lib.jm_metadata_config(arr(x),idx,port,sub)
            vm=VM(c,x=x,d={0x41:0xad,0x42:0xab,0x58:idx,0x96:port,0x97:sub})
            compare(vm,t,0x29e3,0x3090,("config",idx,ctx,typ,short,flag1,n,active))
            assert vm.get(0x45)==t.selector
            counts["config"]+=1
        for idx,ctx,short,mask,n,active in product(range(6),range(3),(0,1),(0,0x10,0x70),(0,1,3,6),(0,1)):
            x=fixture();port=rng.randrange(4);sub=rng.randrange(2);slot=rng.randrange(6);c9,ca,cd,cb,ce=[rng.randrange(256) for _ in range(5)]
            x.update({0xebc0+idx:2,0xeb4f+idx:ctx,0xea98+idx:slot,0xeaa0+2*idx:2 if short else 0,0xea44+2*ctx:mask,0xf7df:n,0xf780:active,0xf787:port,0xf786:rng.randrange(2)})
            t=lib.jm_metadata_live(arr(x),idx,port,sub,c9,ca,cd,cb,ce)
            vm=VM(c,x=x,d={0x41:0xad,0x42:0xab,0x58:idx,0x96:port,0x97:sub,0xc9:c9,0xca:ca,0xcd:cd,0xcb:cb,0xce:ce})
            compare(vm,t,0x29e3,0x3090,("live",idx,ctx,short,mask,n,active))
            assert vm.get(0x45)==t.selector and vm.get(0x9b)==ctx
            counts["live"]+=1
        for port,sub,a6,bank,v in product(range(4),range(2),(0,1,128,255),range(4),range(16)):
            x=fixture();x.update({0xeb55:v,0xe788:rng.randrange(256)})
            t=lib.jm_metadata_unpack_prefix(arr(x),port,sub,a6)
            vm=VM(c,x=x,d={0x96:port,0x97:sub,0xa6:a6,0xd0:bank*8})
            compare(vm,t,0x22c7,0x2375,("unpack",port,sub,a6,bank,v))
            assert vm.get(0x45)==t.selector and vm.get(0xa1)==2
            counts["unpack"]+=1
        result={"baseline_sha256":BASE,**counts,"total":sum(counts.values()),"scope":"offline original CPU vs host C; synthetic fixed aperture and logical bounds, stopped before 3090 tail and 2375 parser continuation, no DMA or device"}
        a.output.write_text(json.dumps(result,sort_keys=True,indent=2)+"\n")
        print(json.dumps(result,sort_keys=True))
if __name__=="__main__":main()
