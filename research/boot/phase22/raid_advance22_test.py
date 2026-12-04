#!/usr/bin/env python3
"""A6e: bounded original W1 CPU versus independent host C; synthetic fixtures."""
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
    _fields_=[("w",Write*160),("n",C.c_uint),("next",u16),("dst",u16),("root",u16),("index",u8),("flags",u8),("c4",u8),("a1",u8),("ea",u8)]
def arr(x):
    a=(u8*65536)()
    for k,v in x.items():a[k]=v
    return a
def writes(t):return [(t.w[i].a,t.w[i].v) for i in range(t.n)]
def links(x,nodes):
    for i,node in enumerate(nodes):
        for off,ptr in ((2,nodes[i-1]),(4,nodes[(i+1)%len(nodes)])):
            x[node+off]=ptr>>8;x[node+off+1]=ptr&255
def assert_links(x,root,nodes):
    p=root;seen=[]
    for _ in nodes:
        assert p not in seen;seen.append(p)
        nxt=x[p+4]*256+x[p+5];assert x[nxt+2]*256+x[nxt+3]==p;p=nxt
    assert p==root and set(seen)==set(nodes)
def main():
    ap=argparse.ArgumentParser();ap.add_argument("baseline",type=Path);ap.add_argument("output",type=Path);a=ap.parse_args()
    assert hashlib.sha256(a.baseline.read_bytes()).hexdigest()==ZIP
    raw=load(a.baseline);assert len(raw)==524288 and hashlib.sha256(raw).hexdigest()==BASE
    enc=raw[0x1000:0xfffc];enc=enc[:(len(enc.rstrip(b'\0'))+3)&~3]
    c=transform(enc);assert verify_inner(c) and transform(c)==enc;c=c[:-4]
    with tempfile.TemporaryDirectory() as td:
        so=Path(td)/"test.so"
        subprocess.run(["gcc","-std=c11","-O2","-Wall","-Wextra","-Werror","-pedantic","-shared","-fPIC",str(Path(__file__).with_name("jm_raid_advance22.c")),"-o",str(so)],check=True)
        lib=C.CDLL(str(so))
        for name,types in (("jm_raid_transfer_setup",[p8,u8,u8,u8]),("jm_raid_scan_bit4",[p8,u8,u8,u16,u8]),("jm_raid_cleanup",[p8,u16,u8]),("jm_raid_advance",[p8,u8,u8,u8,u16,u8])):
            f=getattr(lib,name);f.argtypes=types;f.restype=Trace
        rng=random.Random(2265);counts=dict(transfer_setup=0,scan_bit4=0,cleanup=0,advance=0)
        for ctx,slot,b6,bank,counter in product(range(3),range(8),(0,1,128,255),range(4),(0,1,255,65535,16777215,4294967295)):
            x={0xe78c:rng.randrange(256),**{0xeab8+4*ctx+i:v for i,v in enumerate(counter.to_bytes(4,"big"))}};r4,r5=(rng.randrange(256) for _ in range(2))
            t=lib.jm_raid_transfer_setup(arr(x),ctx,slot,b6)
            d={0x9b:ctx,0x9c:slot,0xb6:b6,0xd0:bank*8,bank*8+4:r4,bank*8+5:r5}
            vm=VM(c,x=x,d=d);assert vm.run(0x72c6,stop=0x72fa)==("stop",0x72fa)
            assert vm.writes==writes(t),(ctx,slot,vm.writes,writes(t))
            assert vm.get(0xfe)|vm.get(0xff)<<8==t.dst
            counts["transfer_setup"]+=1
        for n,a1,mask,fd5a,existing,ea in product((1,2,6),(0,1,2,3,4,255),(16,30,31,255),(0,1),(0,1),(0,128)):
            x={0xeb61:n,0xfd5a:fd5a,0xfd82:3,0xe7c9:existing}
            for i in range(n):x.update({0xebc0+i:mask,0xeb37+i:i%4,0xeac6+i:i%2})
            root=0xe792;nodes=[root]+([0xe7c2] if existing else []);links(x,nodes)
            t=lib.jm_raid_scan_bit4(arr(x),a1,0x12,root,ea>>7)
            d={0xa1:a1,0xa6:0x12,0xa8:ea,0x2c:root>>8,0x2d:root&255}
            vm=VM(c,x=x,d=d);res=vm.run(0x8311);assert res==("ret",0x83a3 if t.next==0xada7 else 0x83af),(n,a1,mask,fd5a,existing,ea,res,vm.writes,writes(t))
            assert vm.writes==writes(t),(n,a1,mask,fd5a,existing,ea,vm.writes,writes(t))
            assert vm.get(0x56)*256+vm.get(0x57)==t.next and vm.get(0xa8)>>7==t.ea
            if vm.x.get(0xe7c9):assert_links(vm.x,root,[root,0xe7c2])
            counts["scan_bit4"]+=1
        for ea60,ea63,c4,ea,rot in product((0,1,255),(0,1,255),(0,3,255),(0,128),range(3)):
            nodes=[0xe792,0xeae7]+([0xec20] if ea63 else [])+[0xea91]
            root=nodes[rot%len(nodes)]
            x={0xea60:ea60,0xea63:ea63,0xeb60:1,0xfda5:4,0xec84:1};links(x,nodes)
            t=lib.jm_raid_cleanup(arr(x),root,c4)
            vm=VM(c,x=x,d={0xc4:c4,0xa8:ea,0x2c:root>>8,0x2d:root&255})
            assert vm.run(0xa4a7)==("ret",0xa4cd) and vm.writes==writes(t)
            assert vm.get(0x2c)*256+vm.get(0x2d)==t.root and vm.get(0xc4)==t.c4 and vm.get(0xa8)>>7==t.ea
            assert_links(vm.x,t.root,[0xe792,0xea91]);counts["cleanup"]+=1
        for n,delta,phase,flag,restart,fd58,fd8d,kind,existing,ea in product((1,3,6),(0,1),(0,1),(0,128),(0,1),(0,1),(0,1),(0,128),(0,1),(0,128)):
            root=0xe792;nodes=[root]+([0xe7c2] if existing else [])
            x={0xeb61:n,0xeb4e:phase,0xeb77:flag,0xeba6:restart,0xfd58:fd58,0xfd8d:fd8d,0xe7c9:existing}
            for i in range(n):x.update({0xebc0+i:kind,0xeb37+i:i%4})
            links(x,nodes)
            idx=n-1 if not delta else 255
            t=lib.jm_raid_advance(arr(x),idx,2,0x12,root,ea>>7)
            vm=VM(c,x=x,d={0x58:idx,0xa1:2,0xa6:0x12,0x2c:root>>8,0x2d:root&255,0xa8:ea})
            assert vm.run(0x7fd2)==("ret",0x807d)
            assert vm.writes==writes(t),(n,delta,phase,flag,restart,fd58,fd8d,kind,existing,ea,vm.writes,writes(t))
            assert vm.get(0x56)*256+vm.get(0x57)==t.next and vm.get(0x58)==t.index and vm.get(0xa1)==t.a1
            assert vm.get(0xa8)>>7==t.ea
            if vm.x.get(0xe7c9):assert_links(vm.x,root,[root,0xe7c2])
            counts["advance"]+=1
        result={"baseline_sha256":BASE,**counts,"total":sum(counts.values()),"scope":"offline original CPU vs host C; fixed synthetic aperture; 857A restricted, no actual transfer or asynchronous event"}
        a.output.write_text(json.dumps(result,sort_keys=True,indent=2)+"\n")
        print(json.dumps(result,sort_keys=True))
if __name__=="__main__":main()
