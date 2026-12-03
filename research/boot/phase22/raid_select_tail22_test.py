#!/usr/bin/env python3
"""A6l: bounded continuation tests using original CPU and independent C."""
import argparse,ctypes as C,hashlib,json,random,subprocess,tempfile
from pathlib import Path
from itertools import product
from audit import load
from window1_codec import transform,verify_inner
from raid_select22_test import Scripted,arr,vec
from info22_test import VM
BASE="6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f"
ZIP="81c287b77dfb050ee8c3ea184bc5c863466ef1245a30c0f3fc4c08531e87c311"
u8=C.c_uint8;u16=C.c_uint16;p8=C.POINTER(u8)
class Write(C.Structure):
    _fields_=[("a",u16),("v",u8)]
class Trace(C.Structure):
    _fields_=[("w",Write*256),("n",C.c_uint),("ptr",u16),("src",u16),("dst",u16),("selector",u8),("ctx",u8),("slot",u8),("sub",u8),("e5",u8),("used87",u8),("stop",u16)]
def compare(vm,t,entry,key):
    res=vm.run(entry) if t.stop==0x9d21 else vm.run(entry,stop=t.stop)
    assert res==("ret" if t.stop==0x9d21 else "stop",t.stop),(key,res)
    want=[(t.w[j].a,t.w[j].v) for j in range(t.n)]
    assert vm.writes==want,(key,vm.writes,want)
    if t.src:assert (vm.get(0xfc)|vm.get(0xfd)<<8)==t.src,(key,"src")
    if t.dst:assert (vm.get(0xfe)|vm.get(0xff)<<8)==t.dst,(key,"dst")
def main():
    ap=argparse.ArgumentParser();ap.add_argument("baseline",type=Path);ap.add_argument("output",type=Path);a=ap.parse_args()
    assert hashlib.sha256(a.baseline.read_bytes()).hexdigest()==ZIP
    raw=load(a.baseline);assert len(raw)==524288 and hashlib.sha256(raw).hexdigest()==BASE
    enc=raw[0x1000:0xfffc];enc=enc[:(len(enc.rstrip(b'\0'))+3)&~3]
    c=transform(enc);assert verify_inner(c) and transform(c)==enc;c=c[:-4]
    with tempfile.TemporaryDirectory() as td:
        so=Path(td)/"test.so"
        subprocess.run(["gcc","-std=c11","-O2","-Wall","-Wextra","-Werror","-pedantic","-shared","-fPIC",str(Path(__file__).with_name("jm_raid_select_tail22.c")),"-o",str(so)],check=True)
        lib=C.CDLL(str(so))
        for name,types in (("jm_metadata_route",[p8]+[u8]*5),("jm_metadata_match_continue",[p8,p8,u8,u8,u8]),("jm_metadata_replace_prepare",[p8]+[u8]*6),("jm_metadata_old_context",[p8]+[u8]*4),("jm_metadata_reject",[p8]+[u8]*4),("jm_metadata_special_exit",[p8,u8])):
            f=getattr(lib,name);f.argtypes=types;f.restype=Trace
        rng=random.Random(2272);counts={"route":0,"match":0,"replace":0,"old_context":0,"reject":0,"special":0,"stops":{}}
        def count(name,t):
            counts[name]+=1;k=format(t.stop,"04x");counts["stops"][k]=counts["stops"].get(k,0)+1
        for acc,flag,ea5b,d816,port,sub in product((0,2,253,255),(0,4),(0,128),(0,8),range(4),range(2)):
            sel=(2*port)|sub;a6=rng.randrange(256)
            x={0xebcf+2*sel:flag,0xea5b:ea5b,0xd816:d816,0xe788:12,**{j:rng.randrange(256) for j in range(0xd834,0xd838)}}
            t=lib.jm_metadata_route(arr(x),acc,port,sub,a6,sel)
            vm=VM(c,x=x,d={0xe0:acc,0x45:sel,0x96:port,0x97:sub,0xa6:a6})
            compare(vm,t,0x2375,(acc,flag,ea5b,d816,port,sub));count("route",t)
        for n,match,port,sub in product(range(9),range(9),range(4),range(2)):
            if match>n:continue
            obs=[int(i==match) for i in range(n)];a6=rng.randrange(256)
            x={0xf7df:n,0xe788:12,**{j:rng.randrange(256) for j in range(0xd880,0xda80)}}
            t=lib.jm_metadata_match_continue(arr(x),vec(obs),port,sub,a6)
            vm=Scripted(c,x=x,d={0x96:port,0x97:sub,0xa6:a6},observed={0xfc87:obs})
            compare(vm,t,0x2525,(n,match,port,sub));assert vm.used[0xfc87]==t.used87
            assert vm.get(0x2b)==t.slot and vm.get(0x39)*256+vm.get(0x3a)==t.ptr
            count("match",t)
        for ctx,n,active,port,sub,old in product(range(3),range(9),(0,1),range(4),range(2),(0,1)):
            a6,b6,cf=[rng.randrange(256) for _ in range(3)]
            x={0xf7df:n,0xf780:active,0xf787:port,0xf786:sub,0xe788:12,0xe78c:16,0xf738:1}
            if old:t=lib.jm_metadata_old_context(arr(x),ctx,1-sub,a6,b6)
            else:t=lib.jm_metadata_replace_prepare(arr(x),ctx,port,1-sub,cf,a6,b6)
            vm=VM(c,x=x,d={0xe0:0,0x9b:ctx,0x96:port,0x97:1-sub,0xa6:a6,0xb6:b6,0xcf:cf})
            compare(vm,t,0x2463 if old else 0x2592,(ctx,n,active,port,sub,old))
            assert vm.get(0x9c)==t.slot and vm.get(0x9b)==t.ctx and vm.get(0x97)==t.sub
            count("old_context" if old else "replace",t)
        for missing,port,sub,a6 in product(range(2),range(4),range(2),(0,1,128,255)):
            x={0xe7e4:1,0xe788:12,0xec86+port:8+port,0xeca4+port:16+port}
            t=lib.jm_metadata_reject(arr(x),missing,port,sub,a6)
            vm=VM(c,x=x,d={0x96:port,0x97:sub,0xa6:a6})
            compare(vm,t,0x2406 if missing else 0x23ac,(missing,port,sub,a6))
            count("reject",t)
        for a6,old in product(range(256),(0,255)):
            x={0xe788:old};t=lib.jm_metadata_special_exit(arr(x),a6)
            vm=VM(c,x=x,d={0xa6:a6});compare(vm,t,0x248b,(a6,old));count("special",t)
        result={"baseline_sha256":BASE,**counts,"total":sum(counts[k] for k in ("route","match","replace","old_context","reject","special")),"scope":"offline original CPU vs C, scripted FC87, fixed F780/CF aperture, stops at branch boundaries, no DMA or device"}
        a.output.write_text(json.dumps(result,sort_keys=True,indent=2)+"\n")
        print(json.dumps(result,sort_keys=True))
if __name__=="__main__":main()
