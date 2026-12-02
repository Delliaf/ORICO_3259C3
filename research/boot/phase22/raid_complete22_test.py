#!/usr/bin/env python3
"""A6g: CPU-only successful completion paths and repeated submissions."""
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
    _fields_=[("w",Write*128),("n",C.c_uint),("next",u16),("dst",u16),("root",u16),("token",u16),("ctx",u8),("slot",u8),("port",u8),("sub",u8),("aa",u8),("ea",u8),("fb",u8)]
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
def compare(vm,t,entry,ret=None,stop=None):
    if stop is not None:assert vm.run(entry,stop=stop)==("stop",stop)
    else:assert vm.run(entry) in [("ret",v) for v in ret]
    assert vm.writes==writes(t),(hex(entry),vm.writes,writes(t))
    assert vm.get(0x41)*256+vm.get(0x42)==t.token
    if stop is None:assert vm.get(0x56)*256+vm.get(0x57)==t.next
    assert vm.get(0xaa)==t.aa and vm.get(0x97)==t.sub
    assert vm.get(0xa8)>>7==t.ea
    if t.dst:assert vm.get(0xfe)|vm.get(0xff)<<8==t.dst
def main():
    ap=argparse.ArgumentParser();ap.add_argument("baseline",type=Path);ap.add_argument("output",type=Path);a=ap.parse_args()
    assert hashlib.sha256(a.baseline.read_bytes()).hexdigest()==ZIP
    raw=load(a.baseline);assert len(raw)==524288 and hashlib.sha256(raw).hexdigest()==BASE
    enc=raw[0x1000:0xfffc];enc=enc[:(len(enc.rstrip(b'\0'))+3)&~3]
    c=transform(enc);assert verify_inner(c) and transform(c)==enc;c=c[:-4]
    with tempfile.TemporaryDirectory() as td:
        so=Path(td)/"test.so"
        subprocess.run(["gcc","-std=c11","-O2","-Wall","-Wextra","-Werror","-pedantic","-shared","-fPIC",str(Path(__file__).with_name("jm_raid_complete22.c")),"-o",str(so)],check=True)
        lib=C.CDLL(str(so))
        for name,types in (("jm_completion_chain",[p8,u8,u16,u8,u8,u8,u16,u8,u8,u8]),("jm_second_result",[p8,u16,u8,u8,u16,u8,u8,u8]),("jm_rewrite_tail",[p8,u8,u8,u8,u8,u8])):
            f=getattr(lib,name);f.argtypes=types;f.restype=Trace
        rng=random.Random(2267);counts=dict(first_result=0,flush_completion=0,final_cleanup=0,second_result=0,rewrite_tail=0,composed=0)
        def base(idx,flag,ec,eb77,ext,port):
            x={0xe7e4:1,0xebc0+idx:flag,0xeac5:ec,0xeb77:eb77,0xfdd6:ext,0xeb55:rng.randrange(2),0xebbf:rng.randrange(2),0xe788:rng.randrange(256),0xec84:1,0xea63:1}
            for i in range(4):x.update({0xfdd0+i:rng.randrange(256),0xebaa+4*idx-i:rng.randrange(256),0xec86+i:8+i,0xeca4+i:16+i})
            return x
        def state(entry,token,idx,port,sub,ea,a6,root):
            return {0x41:token>>8,0x42:token&255,0x56:entry>>8,0x57:entry&255,0x58:idx,0x96:port,0x97:sub,0xa8:ea<<7,0xa6:a6,0xaa:0x55,0x2c:root>>8,0x2d:root&255}
        for ec,eb77,flag,ext,fdc9,token,ea in product((0,1,128,129,255),(0,1,128),(0,12,64,76),(0,1),(0,1),(0xadab,0xad99,0xabe1),(0,1)):
            idx=rng.randrange(6);port=rng.randrange(4);sub=rng.randrange(2);a6=rng.randrange(256)
            x=base(idx,flag,ec,eb77,ext,port);x[0xfdc9]=fdc9
            root=0xe792;t=lib.jm_completion_chain(arr(x),0,token,idx,port,sub,root,ea,0x55,a6)
            vm=VM(c,x=x,d=state(0x75c1,token,idx,port,sub,ea,a6,root))
            compare(vm,t,0x75c1,ret=(0x75d3,0x7674,0x7694,0x76a5))
            counts["first_result"]+=1
        for stage,flags,ext,token,ea,rot in product((1,2),range(16),(0,1),(0xadab,0xad99,0xabe1),(0,1),range(3)):
            idx=rng.randrange(6);port=rng.randrange(4);sub=rng.randrange(2);a6=rng.randrange(256)
            x=base(idx,flags,0,0,ext,port);nodes=[0xe792,0xec20,0xeae7];links(x,nodes);root=nodes[rot]
            entry=0x9819 if stage==1 else 0x9b57
            t=lib.jm_completion_chain(arr(x),stage,token,idx,port,sub,root,ea,0x55,a6)
            vm=VM(c,x=x,d=state(entry,token,idx,port,sub,ea,a6,root))
            compare(vm,t,entry,ret=(0x982b,0x985a,0x9b69,0x9b90),stop=0x7fd2 if t.next==0x7fd2 else None)
            if t.next==0x7fd2:assert_links(vm.x,t.root,[0xe792,0xeae7])
            counts["flush_completion" if stage==1 else "final_cleanup"]+=1
        for ec,smart,fdc9,fd58,fd59,fd5d,fd86,fd87,existing,ea in product((0,1,128,129),(0,1),(0,1),(0,1),(0,1),(0,1),(0,1),(0,1),(0,1),(0,1)):
            idx=0;port=rng.randrange(4);sub=rng.randrange(2);a6=rng.randrange(256)
            x=base(idx,128,ec,0,rng.randrange(2),port)
            x.update({0xeb55:smart,0xfdc9:fdc9,0xfd58:fd58,0xfd59:fd59,0xfd5d:fd5d,0xfd86:fd86,0xfd87:fd87,0xe7c9:existing,0xd804:rng.choice((0,0x50,255))})
            nodes=[0xe792,0xec20,0xeae7]+([0xe7c2] if existing else []);links(x,nodes);root=0xe792
            t=lib.jm_second_result(arr(x),0xadab,port,sub,root,ea,0x55,a6)
            vm=VM(c,x=x,d=state(0x7782,0xadab,idx,port,sub,ea,a6,root))
            compare(vm,t,0x7782,ret=(0x7856,),stop=0x7fd2 if t.next==0x7fd2 else None)
            if t.next==0x7fd2:assert_links(vm.x,t.root,[0xe792,0xeae7]+([0xe7c2] if vm.x.get(0xe7c9) else []))
            if t.ctx:assert vm.get(0xa1)==t.ctx
            counts["second_result"]+=1
        for direct,flag,eb77,sub,ext in product(range(2),range(256),(0,128),(0,1),(0,1)):
            if not direct and flag&6:continue
            idx=rng.randrange(6);port=rng.randrange(4);fb=rng.randrange(256)
            x=base(idx,flag,0,eb77,ext,port);x[0xd816]=rng.randrange(256)
            t=lib.jm_rewrite_tail(arr(x),idx,sub,0x55,fb,direct)
            entry=0x3090 if direct else 0x29e3
            vm=VM(c,x=x,d={**state(entry,0xadab,idx,port,sub,0,0,0xe792),0xfb:fb})
            compare(vm,t,entry,ret=(0x30f4,))
            assert vm.get(0xfc)|vm.get(0xfd)<<8==0xd800 and vm.get(0x8f)==0x10
            counts["rewrite_tail"]+=1
        # Compose 75C1->9819->9B57, externally supplied successful completion tokens.
        # All original CPU writes, queue removal, and final original 7FD2 advancement.
        for idx,port,sub,ext,flag in product(range(6),range(4),range(2),(0,1),(64,76)):
            root=0xe792;x=base(idx,flag,128,0,ext,port);x.update({0xeb61:idx+2,0xeb4e:0,0xfdc9:0})
            links(x,[root,0xec20,0xeae7]);vm=VM(c,x=x,d=state(0x75c1,0xadab,idx,port,sub,0,1,root))
            for stage,entry in enumerate((0x75c1,0x9819,0x9b57)):
                vm.put(0x41,0xad);vm.put(0x42,0xab);vm.writes=[]
                t=lib.jm_completion_chain(arr(vm.x),stage,0xadab,idx,port,sub,root,vm.get(0xa8)>>7,vm.get(0xaa),1)
                compare(vm,t,entry,ret=(0x7674,0x985a),stop=0x7fd2 if stage==2 else None)
            assert vm.run(0x7fd2)==("ret",0x9b90)
            assert vm.get(0x58)==idx+1 and vm.get(0x56)*256+vm.get(0x57)==0x8f5b
            assert_links(vm.x,root,[root,0xeae7]);counts["composed"]+=1
        result={"baseline_sha256":BASE,**counts,"total":sum(counts.values()),"scope":"offline original CPU vs host C; synthetic fixed apertures and externally supplied completion tokens, 22A6 early return, no hardware"}
        a.output.write_text(json.dumps(result,sort_keys=True,indent=2)+"\n")
        print(json.dumps(result,sort_keys=True))
if __name__=="__main__":main()
