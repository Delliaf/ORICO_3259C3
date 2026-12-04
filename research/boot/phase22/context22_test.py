#!/usr/bin/env python3
"""Phase22B1 original W1 bounded context/dispatcher projections; offline only."""
import argparse, ctypes as C, hashlib, json, subprocess, tempfile
from pathlib import Path
from itertools import product
from audit import load
from window1_codec import transform, verify_inner
from vm_w1 import VM

BASE="6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f"
ZIP="81c287b77dfb050ee8c3ea184bc5c863466ef1245a30c0f3fc4c08531e87c311"
u8=C.c_uint8;u16=C.c_uint16
class Sel(C.Structure):
    _fields_=[("context",u8),("difference",u8),("cleanup",u8)]
class Dispatch(C.Structure):
    _fields_=[("context",u8),("permit",u8),("target",u16)]
class Write(C.Structure):
    _fields_=[("address",u16),("value",u8)]
def main():
    ap=argparse.ArgumentParser()
    ap.add_argument("baseline",type=Path);ap.add_argument("output",type=Path)
    args=ap.parse_args()
    assert hashlib.sha256(args.baseline.read_bytes()).hexdigest()==ZIP
    raw=load(args.baseline);assert len(raw)==524288 and hashlib.sha256(raw).hexdigest()==BASE
    enc=raw[0x1000:0xfffc];enc=enc[:(len(enc.rstrip(b'\0'))+3)&~3]
    c=transform(enc);assert verify_inner(c) and transform(c)==enc;c=c[:-4]
    with tempfile.TemporaryDirectory() as td:
        libpath=Path(td)/"test.so"
        subprocess.run(["gcc","-std=c11","-O2","-Wall","-Wextra","-Werror","-pedantic","-shared","-fPIC",str(Path(__file__).with_name("jm_context22.c")),"-o",str(libpath)],check=True)
        lib=C.CDLL(str(libpath))
        lib.jm_select_context.argtypes=[u8]*6;lib.jm_select_context.restype=Sel
        lib.jm_dispatch_context.argtypes=[u8]*4;lib.jm_dispatch_context.restype=Dispatch
        lib.jm_cleanup_context.argtypes=[u8,u8,u8,C.POINTER(Write)];lib.jm_cleanup_context.restype=u8
        sel=0
        for flags,pending,busy,bound,aperture,status in product((0,1,2,255),(0,1),(0,1),(0,1,2,3,4,127,254,255),(0,1),(0,1)):
            want=lib.jm_select_context(flags,pending,busy,bound,aperture,status)
            vm=VM(c,x={0xfcd5:flags,0xfd52:pending,0xf70b:busy,0xe7b6:bound,0xf6e0:aperture,0xf650:status})
            assert vm.run(0x8f22)==("ret",0x8f2b)
            assert vm.get(0x94)==want.context and vm.a==want.difference
            assert vm.writes==([(0xf6f4,15),(0xf6f6,0)] if want.cleanup else [])
            sel+=1
        dispatch=0
        for context,entry,jump in ((0,0xab27,0xab37),(1,0xab39,0xab49),(2,0xab4b,0xab5b)):
            for addr in (hi*256+lo for hi in range(256) for lo in (0,1,127,255)):
                for inhibit in (0,1):
                    want=lib.jm_dispatch_context(context,inhibit,addr>>8,addr&255)
                    vm=VM(c,x={0xea5b:inhibit},d={0xb3:addr>>8,0xb2:addr&255,0x9b:255})
                    assert vm.run(entry,stop=jump)==(("stop",jump) if want.permit else ("ret",jump+1))
                    assert vm.get(0x9b)==want.context and not vm.writes
                    if want.permit:assert vm.dp==want.target and vm.a==0
                    dispatch+=1
        clean=0
        for saved,notification,mask in product(range(256),(0,1,0x0f,0x55,0x80,0xaa,0xfe,255),(0,1,0x55,0xaa,255)):
            want=(Write*9)();expected=lib.jm_cleanup_context(saved,notification,mask,want)
            vm=VM(c,x={0xfd1a:saved,0xe788:notification},d={0xa6:mask})
            assert vm.run(0x3c3c,stop=0x3ce6)==("stop",0x3ce6)
            assert vm.get(0x94)==expected
            assert vm.writes==[(w.address,w.value) for w in want]
            assert vm.reads==[0xfd1a,0xe788]
            clean+=1
    result={"baseline_sha256":BASE,"selection_cases":sel,"dispatch_cases":dispatch,"cleanup_cases":clean,
        "total":sel+dispatch+clean,"configuration_bound_candidate": [raw[0x417],raw[0x20417]],
        "scope":"original bounded instructions vs independent host C projection; no physical port/IRQ/bus mapping"}
    args.output.write_text(json.dumps(result,sort_keys=True,indent=2)+"\n")
    print(json.dumps(result,sort_keys=True))
if __name__=="__main__":main()
