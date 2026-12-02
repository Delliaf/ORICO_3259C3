#!/usr/bin/env python3
"""Offline original W1 service packet receiver projection; no device I/O."""
import argparse,ctypes as C,hashlib,json,random,subprocess,tempfile
from pathlib import Path
from itertools import product
from audit import load
from window1_codec import transform,verify_inner
from vm_w1 import VM
BASE="6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f"
ZIP="81c287b77dfb050ee8c3ea184bc5c863466ef1245a30c0f3fc4c08531e87c311"
u8=C.c_uint8;u16=C.c_uint16
class Route(C.Structure):
    _fields_=[("target",u16),("deferred",u8),("error",u8)]
class Choice(C.Structure):
    _fields_=[("base",u16),("state",u8)]
class Task(C.Structure):
    _fields_=[("fields",u8*11),("opcode",u8)]
def main():
    ap=argparse.ArgumentParser()
    ap.add_argument("baseline",type=Path);ap.add_argument("output",type=Path)
    a=ap.parse_args()
    assert hashlib.sha256(a.baseline.read_bytes()).hexdigest()==ZIP
    raw=load(a.baseline);assert len(raw)==524288 and hashlib.sha256(raw).hexdigest()==BASE
    enc=raw[0x1000:0xfffc];enc=enc[:(len(enc.rstrip(b'\0'))+3)&~3]
    c=transform(enc);assert verify_inner(c) and transform(c)==enc;c=c[:-4]
    with tempfile.TemporaryDirectory() as td:
        so=Path(td)/"test.so"
        subprocess.run(["gcc","-std=c11","-O2","-Wall","-Wextra","-Werror","-pedantic","-shared","-fPIC",str(Path(__file__).with_name("jm_service22.c")),"-o",str(so)],check=True)
        lib=C.CDLL(str(so));lib.jm_service_route.argtypes=[u8,u8];lib.jm_service_route.restype=Route
        lib.jm_service_buffer.argtypes=[u8]*3;lib.jm_service_buffer.restype=Choice
        lib.jm_service_taskfile.argtypes=[C.POINTER(u8)];lib.jm_service_taskfile.restype=Task
        lib.jm_response_trailer.argtypes=[C.POINTER(u8),C.POINTER(u8),u8,u8];lib.jm_response_trailer.restype=None
        routes=0;valid={}
        for base in (0xd200,0xd400):
            # All minors for each defined major; all majors for representative minors.
            pairs=sorted(set(product(range(1,5),range(256)))|set(product(range(256),(0,1,2,3,4,5,6,7,255))))
            for major,minor in pairs:
                want=lib.jm_service_route(major,minor)
                vm=VM(c,x={base+9:major,base+10:minor},d={0x1a:base>>8,0x1b:0,0x14:0xaa,0x15:0xbb})
                if want.deferred:
                    assert vm.run(0x7ac4)==("ret",{0xa340:0x7b2a,0xa51c:0x7b59,0x4074:0x7b60,0xaa63:0x7b67,0xaa78:0x7b6e,0x792a:0x7b82}[want.target])
                    assert vm.get(0x14)*256+vm.get(0x15)==want.target
                elif want.error:
                    assert vm.run(0x7ac4,stop=0x8272)==("stop",0x8272)
                    assert vm.writes==[(base+11,want.error)]
                else:
                    assert vm.run(0x7ac4,stop=want.target)==("stop",want.target)
                if not want.error:
                    assert not vm.writes
                    valid[f"{major:02X}/{minor:02X}"]={"target":f"{want.target:04X}","deferred":bool(want.deferred)}
                assert vm.reads==([base+9] if major not in (1,2,3,4) else [base+9,base+10])
                routes+=1
        arbitration=0
        for p4,p2,occupied in product((0,1,255),repeat=3):
            want=lib.jm_service_buffer(p4,p2,occupied)
            vm=VM(c,x={0xe799:p4,0xe798:p2,0xe787:occupied},d={0x1a:0x11,0x1b:0x22})
            if want.base:
                assert vm.run(0x99a2,stop=0x7ac4)==("stop",0x7ac4)
                assert vm.get(0x1a)*256+vm.get(0x1b)==want.base
                assert vm.writes==[(0xe79d,want.state),(0xe787,1)]
            else:
                assert vm.run(0x99a2,stub=(0xaadd,))==("ret",0x99e1)
                assert not vm.writes and vm.get(0x1a)==0x11 and vm.get(0x1b)==0x22
                assert bool(vm.calls)==(not p4 and not p2)
            arbitration+=1
        task=0; rng=random.Random(22)
        for base,opcode,feature in product((0xd200,0xd400),(0xb0,0x2f,0xec,0x25,0x00,0xff),range(256)):
            p=bytearray(rng.randrange(256) for _ in range(32));p[0x12]=feature;p[0x1e]=opcode
            want=lib.jm_service_taskfile((u8*32)(*p))
            for start,end,addr,sfr in ((0x6f61,0x6fef,0xf762,0xba),(0x74ef,0x757d,0xfd22,0xaa)):
                vm=VM(c,x={base+i:v for i,v in enumerate(p)},d={0x1a:base>>8,0x1b:0})
                assert vm.run(start,stop=end)==("stop",end)
                assert vm.writes==[(addr+i,v) for i,v in enumerate(want.fields)]
                assert vm.get(sfr)==want.opcode and vm.reads==[base+i for i in range(0x12,0x1d)]+[base+0x1e]
                task+=1
        trailer=0
        for base,seed in product((0xd200,0xd400),range(256)):
            p=bytearray(rng.randrange(256) for _ in range(512));s=bytes((seed+i*17)&255 for i in range(10));v9b=seed;v9a=seed^255
            out=(u8*512)(*p);lib.jm_response_trailer(out,(u8*10)(*s),v9b,v9a)
            vm=VM(c,x={**{base+i:v for i,v in enumerate(p)},**{0xe788+i:v for i,v in enumerate(s)},0xe79b:v9b,0xe79a:v9a},d={0x1a:base>>8,0x1b:0})
            assert vm.run(0x8272,stop=0x82a6)==("stop",0x82a6)
            assert vm.writes==[(base+i,out[i]) for i in range(0x1f0,0x1fc)]
            assert bytes(vm.x[base+i] for i in range(512))==bytes(out)
            trailer+=1
        result={"baseline_sha256":BASE,"valid_routes":valid,"route_cases":routes,"arbitration_cases":arbitration,"taskfile_cases":task,"trailer_cases":trailer,"total":routes+arbitration+task+trailer,
        "scope":"original bounded instructions vs independent host C; packet routing and taskfile copy only, no hardware integrity, authentication or actual ATA execution"}
        a.output.write_text(json.dumps(result,sort_keys=True,indent=2)+"\n")
        print(json.dumps({k:v for k,v in result.items() if k!="valid_routes"},sort_keys=True))
if __name__=="__main__":main()
