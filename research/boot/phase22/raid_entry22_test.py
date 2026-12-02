#!/usr/bin/env python3
"""A6f original fragment tests versus independent host C; synthetic state only."""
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
def main():
    ap=argparse.ArgumentParser();ap.add_argument("baseline",type=Path);ap.add_argument("output",type=Path);a=ap.parse_args()
    assert hashlib.sha256(a.baseline.read_bytes()).hexdigest()==ZIP
    raw=load(a.baseline);assert len(raw)==524288 and hashlib.sha256(raw).hexdigest()==BASE
    enc=raw[0x1000:0xfffc];enc=enc[:(len(enc.rstrip(b'\0'))+3)&~3]
    c=transform(enc);assert verify_inner(c) and transform(c)==enc;c=c[:-4]
    with tempfile.TemporaryDirectory() as td:
        so=Path(td)/"test.so"
        subprocess.run(["gcc","-std=c11","-O2","-Wall","-Wextra","-Werror","-pedantic","-shared","-fPIC",str(Path(__file__).with_name("jm_raid_entry22.c")),"-o",str(so)],check=True)
        lib=C.CDLL(str(so))
        for name,types in (("jm_detach_prepare",[p8,u8,u8,u8,u8,u8,u16,u8]),("jm_taskfile_prepare",[p8,u8,u8]),("jm_scan_entry",[p8,u8,u8,u8,u8,u8,u8,u16,u8,u16])):
            f=getattr(lib,name);f.argtypes=types;f.restype=Trace
        lib.jm_reset_gate.argtypes=[u8]*5;lib.jm_reset_gate.restype=u8
        rng=random.Random(2266);counts=dict(detach=0,taskfile=0,entry=0,reset_gate=0,token=0)
        # Match and mismatch slot, all context gates, nested selector-loop branches.
        for ctx,slot,trigger,df,ready,active,match,f73c,mode,fd56,fd57 in product((0,1,2,3),(0,2),(0,1,2,3),(0,4),(0,1),(0,1),(0,1),(0,1),(0,2,3),(0,1),(0,1)):
            port=rng.randrange(5);b6=rng.randrange(256)
            x={0xfd82:ctx,0xfd83:slot,0xfd59:int(trigger==1),0xfd5a:int(trigger==2),0xfd5f:int(trigger==3),0xf7df:df,0xf75b:ready,0xf781:active,0xf7dc:slot if match else slot+1,0xf73c:f73c,0xfd56:fd56,0xfd57:fd57,0xe7e4:1,0xe78c:rng.randrange(256)}
            for i in range(4):x.update({0xec86+i:8+i,0xeca4+i:16+i,0xebc6+i:rng.randrange(3)})
            t=lib.jm_detach_prepare(arr(x),2,3,port,b6,mode,0xd200,0x55)
            vm=VM(c,x=x,d={0x9b:2,0x9c:3,0x96:port,0xb6:b6,0xe6:mode,0xfe:0,0xff:0xd2,0xfb:0x55})
            assert vm.run(0x857a) in (("ret",0x8606),("ret",0x860f))
            assert vm.writes==writes(t),(ctx,slot,trigger,df,ready,active,match,f73c,mode,fd56,fd57,vm.writes,writes(t))
            assert (vm.get(0x9b),vm.get(0x9c),vm.get(0x96),vm.get(0xfe)|vm.get(0xff)<<8,vm.get(0xfb))==(t.ctx,t.slot,t.port,t.dst,t.fb)
            counts["detach"]+=1
        for flag,smart,write,ext,sub in product(range(256),(0,1,255),(0,1),(0,1,255),(0,1,2)):
            x={0xeac5:flag,0xeb55:smart,0xebbf:write,0xfdd6:ext}
            x.update({0xfdd0+j:rng.randrange(256) for j in range(4)})
            t=lib.jm_taskfile_prepare(arr(x),0x55,sub)
            vm=VM(c,x=x,d={0xaa:0x55,0x97:sub})
            assert vm.run(0x7f25)==("ret",0x7fcd if write else 0x7fd1)
            assert vm.writes==writes(t),(flag,smart,write,ext,sub,vm.writes,writes(t))
            assert vm.get(0xaa)==t.aa and vm.get(0x97)==sub
            counts["taskfile"]+=1
        for stage,flag,eb77,f69e,fdready,fd5a,fda7,busy in product(range(2),range(256),(0,128),(0,1),(0,1,2),(0,1),(0,1),(0,1)):
            root,node=0xe792,0xec20;idx=rng.randrange(6);port=rng.randrange(4);sub=rng.randrange(2);a6=rng.randrange(256);ea=rng.randrange(2)
            x={0xebc0+idx:flag,0xeb77:eb77,0xf69e:f69e,0xfd51:int(fdready==1),0xfd52:int(fdready==2),0xfd5a:fd5a,0xfda7:fda7,0xec84:busy,0xfdd6:rng.randrange(2),0xe788:0x55,root+2:root>>8,root+3:root&255,root+4:root>>8,root+5:root&255}
            x.update({0xfdd0+j:rng.randrange(256) for j in range(4)})
            entry=0x98df if stage else 0x8f5b
            t=lib.jm_scan_entry(arr(x),stage,idx,port,sub,0x55,a6,root,ea,0x1234)
            vm=VM(c,x=x,d={0x58:idx,0x96:port,0x97:sub,0xaa:0x55,0xa6:a6,0xa8:ea<<7,0x2c:root>>8,0x2d:root&255,0x41:0x12,0x42:0x34,0x56:entry>>8,0x57:entry&255})
            if t.next==0x7fd2:assert vm.run(entry,stop=0x7fd2)==("stop",0x7fd2)
            else:
                end=(0x98f4 if stage else 0x8f9a) if t.next==0xada7 else (0x991f if stage else 0x8fb6)
                assert vm.run(entry)==("ret",end)
                assert vm.get(0x56)*256+vm.get(0x57)==t.next
            assert vm.writes==writes(t),(stage,flag,eb77,f69e,fdready,fd5a,fda7,busy,vm.writes,writes(t))
            assert vm.get(0x41)*256+vm.get(0x42)==t.token and vm.get(0xaa)==t.aa and vm.get(0xa8)>>7==t.ea
            counts["entry"]+=1
        for f69e,fcf3,fc32,fc33,e7ae in product((0,1,255),repeat=5):
            x=dict(zip((0xf69e,0xfcf3,0xfc32,0xfc33,0xe7ae),(f69e,fcf3,fc32,fc33,e7ae)))
            vm=VM(c,x=x)
            if lib.jm_reset_gate(f69e,fcf3,fc32,fc33,e7ae):assert vm.run(0xa4ce,stop=0xa4ea)==("stop",0xa4ea)
            else:assert vm.run(0xa4ce)==("ret",0xa4f4)
            assert not vm.writes
            counts["reset_gate"]+=1
        for stage,token in product(range(2),range(65536)):
            entry=0x7782 if stage else 0x29e3
            vm=VM(c,x={0xe7e4:1},d={0x41:token>>8,0x42:token&255,0x56:entry>>8,0x57:entry&255})
            if token==0xadab:assert vm.run(entry,stop=0x77a4 if stage else 0x2a22)==("stop",0x77a4 if stage else 0x2a22)
            else:
                end=(0x7794 if stage else 0x2a12) if token==0xad99 else (0x7856 if stage else 0x30f4)
                assert vm.run(entry)==("ret",end)
                assert vm.get(0x56)*256+vm.get(0x57)==(0xada7 if token==0xad99 else entry)
            assert not vm.writes
            counts["token"]+=1
        result={"baseline_sha256":BASE,**counts,"total":sum(counts.values()),"scope":"offline original CPU vs C, fixed synthetic apertures, gated logger, reset branch not executed, ADAB branches stopped"}
        a.output.write_text(json.dumps(result,sort_keys=True,indent=2)+"\n")
        print(json.dumps(result,sort_keys=True))
if __name__=="__main__":main()
