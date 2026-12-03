#!/usr/bin/env python3
"""Offline original W1 RAID validation, parameter masks and queue invariants."""
import argparse, ctypes as C, hashlib, json, random, subprocess, tempfile
from pathlib import Path
from itertools import product
from audit import load
from window1_codec import transform, verify_inner
from info22_test import VM
BASE="6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f"
ZIP="81c287b77dfb050ee8c3ea184bc5c863466ef1245a30c0f3fc4c08531e87c311"
u8=C.c_uint8;u16=C.c_uint16;p8=C.POINTER(u8)
class Write(C.Structure):
    _fields_=[("a",u16),("v",u8)]
class Trace(C.Structure):
    _fields_=[("w",Write*128),("n",C.c_uint),("ok",u8),("count",u8)]
def arr(x):
    a=(u8*65536)()
    for k,v in x.items():a[k]=v
    return a
def writes(t):return [(t.w[i].a,t.w[i].v) for i in range(t.n)]
def putbe(x,a,v):x[a]=v>>8;x[a+1]=v&255
def links(x,nodes):
    for i,node in enumerate(nodes):
        putbe(x,node+2,nodes[i-1]);putbe(x,node+4,nodes[(i+1)%len(nodes)])
def check_list(x,root,nodes):
    def rd(a):return x[a]*256+x[a+1]
    seen=[];p=root
    for _ in nodes:
        assert p not in seen;seen.append(p)
        nxt=rd(p+4);assert rd(nxt+2)==p;p=nxt
    assert p==root and set(seen)==set(nodes)
def main():
    ap=argparse.ArgumentParser()
    ap.add_argument("baseline",type=Path);ap.add_argument("output",type=Path)
    a=ap.parse_args();assert hashlib.sha256(a.baseline.read_bytes()).hexdigest()==ZIP
    raw=load(a.baseline);assert len(raw)==524288 and hashlib.sha256(raw).hexdigest()==BASE
    enc=raw[0x1000:0xfffc];enc=enc[:(len(enc.rstrip(b'\0'))+3)&~3]
    c=transform(enc);assert verify_inner(c) and transform(c)==enc;c=c[:-4]
    with tempfile.TemporaryDirectory() as td:
        so=Path(td)/"test.so"
        subprocess.run(["gcc","-std=c11","-O2","-Wall","-Wextra","-Werror","-pedantic","-shared","-fPIC",str(Path(__file__).with_name("jm_raid22.c")),"-o",str(so)],check=True)
        lib=C.CDLL(str(so))
        for name,types in (("jm_queue_insert",[p8,u16,u16]),("jm_queue_remove",[p8,C.POINTER(u16),u16]),("jm_raid_validate",[p8,u8,u8,u8]),("jm_raid_mask",[p8,u16,u8])):
            f=getattr(lib,name);f.argtypes=types;f.restype=Trace
        lib.jm_raid_terminal.argtypes=[u16];lib.jm_raid_terminal.restype=u8
        rng=random.Random(2262);counts=dict(insert=0,remove=0,validate=0,mask=0,submit=0,terminal=0,finish=0)
        # Ordinary circular lists, including root removal only with another node remaining.
        for n,root_index,bank in product(range(1,5),range(4),range(4)):
            if root_index>=n:continue
            nodes=[0xea91,0xec20,0xe792,0xeae7][:n];root=nodes[root_index];node=0xe6fc
            x={};links(x,nodes);d={0x2c:root>>8,0x2d:root&255,0x4c:node>>8,0x4d:node&255,0xd0:bank*8}
            m=arr(x);t=lib.jm_queue_insert(m,root,node);vm=VM(c,x=x,d=d)
            assert vm.run(0x97d7)==("ret",0x9818)
            assert vm.writes==writes(t)
            assert vm.get(0x2c)*256+vm.get(0x2d)==root
            check_list(vm.x,root,nodes+[node]);counts["insert"]+=1
            for rem in nodes+[node]:
                m=arr(vm.x);r=u16(root);t=lib.jm_queue_remove(m,C.byref(r),rem)
                q=VM(c,x=vm.x,d={0x2c:root>>8,0x2d:root&255,0x48:rem>>8,0x49:rem&255,0xd0:bank*8})
                assert q.run(0x9483)==("ret",0x94cb)
                assert q.writes==writes(t)
                assert q.get(0x2c)*256+q.get(0x2d)==r.value
                check_list(q.x,r.value,[v for v in nodes+[node] if v!=rem]);counts["remove"]+=1
        for ctx,n,mode,f786,dc,c9 in product(range(3),range(5),((1,0),(1,1),(0,1),(0,0)),(0,0xa5),(0,1,15),(0,2)):
            f780,f781=mode
            x={0xf7df:n,0xf780:f780,0xf781:f781,0xf7a3:0,0xf786:f786,0xf7dc:dc,0xf787:3,0xfda9:0x91}
            m=arr(x);t=lib.jm_raid_validate(m,ctx,0x12,c9)
            vm=VM(c,x=x,d={0x9b:ctx,0xbe:0x12,0xc9:c9})
            assert vm.run(0x7218)==("ret",0x7305)
            assert vm.writes==writes(t),(ctx,n,mode,f786,dc,c9,vm.writes,writes(t))
            assert vm.get(0x2a)==t.ok and vm.get(0x2b)==t.count and vm.get(0x9c)==n
            counts["validate"]+=1
        for base,ctx,mask in product((0xd200,0xd400),range(3),range(256)):
            x={base+i:rng.randrange(256) for i in range(512)};x[base+13]=mask
            t=lib.jm_raid_mask(arr(x),base,ctx)
            d={0x1a:base>>8,0x1b:0,0x9b:ctx,0xe5:0x55}
            vm=VM(c,x=x,d=d);assert vm.run(0x7073,stop=0x7118)==("stop",0x7118)
            assert vm.writes==writes(t),(mask,ctx,vm.writes,writes(t))
            if mask&1:assert vm.get(0xe5)==0x40 and vm.get(0xfc)|vm.get(0xfd)<<8==base+16
            else:assert vm.get(0xe5)==0x55
            counts["mask"]+=1
        # Compose the real 703A path with validation, mask and original queue insert.
        # n=0 or active static aperture with 1..2 records; reject fixture no active record.
        for base,ctx,mask,n,active,ea in product((0xd200,0xd400),range(3),(0,1,2,4,8,15,255),(0,1,2),(0,1),(0,128)):
            x={base+i:rng.randrange(256) for i in range(512)}
            x.update({base+12:ctx,base+13:mask,0xf7df:n,0xf780:active,0xf781:0,0xf7a3:0})
            root,node=0xe792,0xeae7;links(x,[root]);d={0x1a:base>>8,0x1b:0,0xb9:1,0x2c:root>>8,0x2d:root&255,0xa8:ea}
            m=arr(x);v=lib.jm_raid_validate(m,ctx,0,0);vm=VM(c,x=x,d=d)
            if v.ok:
                t=lib.jm_raid_mask(m,base,ctx)
                assert vm.run(0x703a)==("ret",0x7121)
                # A65E clears EA63/EA60, sets EB60, inserts fixed node, enables EA, schedules 8311.
                extra=[(0xea63,0),(0xea60,0),(0xeb60,1)]
                for ad,val in extra:m[ad]=val
                q=lib.jm_queue_insert(m,root,node)
                assert vm.writes==writes(v)+writes(t)+extra+writes(q)
                assert vm.get(0x14)*256+vm.get(0x15)==0x9dc7
                assert vm.get(0x56)*256+vm.get(0x57)==0x8311 and vm.get(0xa8)&128
                check_list(vm.x,root,[root,node])
            else:
                assert vm.run(0x703a,stop=0x8272)==("stop",0x8272)
                assert vm.writes==writes(v)+[(base+11,4)]
                assert vm.get(0xc6)==1
            counts["submit"]+=1
        # Terminal classifier: all 16-bit values (one base/context), no reset or teardown.
        for token in range(65536):
            base=0xd400;vm=VM(c,x={base+12:2},d={0x1a:base>>8,0x1b:0,0x56:token>>8,0x57:token&255})
            k=lib.jm_raid_terminal(token)
            if k:
                end=0x9ddd if k==1 else 0x9df3
                assert vm.run(0x9dc7,stop=end)==("stop",end)
            else:assert vm.run(0x9dc7)==("ret",0x9dfc)
            assert not vm.writes and vm.get(0x9b)==2
            counts["terminal"]+=1
        for base,ctx,ea,n in product((0xd200,0xd400),range(3),(0,128),range(1,4)):
            nodes=[0xe792,0xea91,0xec20][:n];root=nodes[0];node=0xeae7;x={base+12:ctx,0xeb60:1,0xea60:0,0xea63:0}
            links(x,nodes+[node]);d={0x1a:base>>8,0x1b:0,0x56:0xad,0x57:0xa6,0x2c:root>>8,0x2d:root&255,0xa8:ea}
            m=arr(x);r=u16(root);q=lib.jm_queue_remove(m,C.byref(r),node);vm=VM(c,x=x,d=d)
            assert vm.run(0x9dc7,stop=0x8272)==("stop",0x8272)
            assert vm.writes==[(0xeb60,0)]+writes(q)+[(base+11,0)]
            assert vm.get(0xc6)==1 and vm.get(0xa8)&128
            check_list(vm.x,r.value,nodes);counts["finish"]+=1
        result={"baseline_sha256":BASE,**counts,"total":sum(counts.values()),"scope":"bounded original W1 CPU vs host C; synthetic static aperture and valid list fixtures; no physical DMA, reset execution or concurrency"}
        a.output.write_text(json.dumps(result,sort_keys=True,indent=2)+"\n")
        print(json.dumps(result,sort_keys=True))
if __name__=="__main__":main()
