#!/usr/bin/env python3
"""Phase22A4: five service bodies, integrity gate, response lifecycle (offline)."""
import argparse,ctypes as C,hashlib,json,random,subprocess,tempfile
from pathlib import Path
from itertools import product
from audit import load
from window1_codec import transform,verify_inner
from vm_w1 import VM
BASE="6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f"
ZIP="81c287b77dfb050ee8c3ea184bc5c863466ef1245a30c0f3fc4c08531e87c311"
u8=C.c_uint8;u16=C.c_uint16
class Write(C.Structure):
    _fields_=[("address",u16),("value",u8)]
class Writes(C.Structure):
    _fields_=[("n",u8),("w",Write*12)]
class Trace(VM):
    def __init__(self,*args,fb=(),**kwargs):
        self.fb=iter(fb);self.fb_reads=0;self.ports=[]
        super().__init__(*args,**kwargs)
    def get(self,a):
        if a==0xfb:
            self.fb_reads+=1;return next(self.fb)
        return super().get(a)
    def put(self,a,v):
        super().put(a,v)
        if a in (0x8f,0xf2,0xf3):self.ports.append((a,v&255))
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
        subprocess.run(["gcc","-std=c11","-O2","-Wall","-Wextra","-Werror","-pedantic","-shared","-fPIC",str(Path(__file__).with_name("jm_service_body22.c")),"-o",str(so)],check=True)
        lib=C.CDLL(str(so));p8=C.POINTER(u8)
        lib.jm_integrity_gate.argtypes=[u8]*3;lib.jm_integrity_gate.restype=u8
        lib.jm_finish_response.argtypes=[u16,u8,p8];lib.jm_finish_response.restype=Writes
        lib.jm_chip_info.argtypes=[p8,p8];lib.jm_chip_info.restype=None
        lib.jm_set_trailer_tags.argtypes=[p8,p8];lib.jm_set_trailer_tags.restype=None
        lib.jm_clear_event_masks.argtypes=[p8,p8];lib.jm_clear_event_masks.restype=None
        lib.jm_info_byte.argtypes=[u8];lib.jm_info_byte.restype=u8
        lib.jm_register_copy.argtypes=[p8,p8,u8];lib.jm_register_copy.restype=u8
        rng=random.Random(2204)
        counts={}
        # Check concrete accepted configuration pointers using original init tail.
        for fc03 in (0,0x60,255):
            vm=VM(c,x={0xfc03:fc03})
            assert vm.run(0x62f1)==("ret",0x635b)
            for hi,lo,address in ((0x23,0x24,0xe9f0),(0x21,0x22,0xe9f6),(0x10,0x11,0xe8e0),(0x16,0x17,0xe900),(0x12,0x13,0xe8d8),(0x18,0x19,0xe8d4)):
                assert vm.get(hi)*256+vm.get(lo)==address
        counts["configuration_pointer_cases"]=3
        gates=0
        for fcf8,fcfc,fe,seed in product((0,1,128,255),(0,1,128,255),(0,1,255),range(32)):
            block=bytes((seed*13+i*19)&255 for i in range(4))
            key=bytes((seed*7+i*31)&255 for i in range(4))
            x={**{0xd400+i:v for i,v in enumerate(block)},**{0xe8d4+i:v for i,v in enumerate(key)},0xfcf8:fcf8,0xfcfc:fcfc}
            vm=Trace(c,x=x,d={0x18:0xe8,0x19:0xd4,0xfe:fe})
            want=lib.jm_integrity_gate(fcf8,fcfc,fe)
            end=0x6e0a if want else 0x6e1e
            assert vm.run(0x6dc7,stop=end)==("stop",end)
            assert vm.ports==[(0x8f,3)]+[(0xf2,v) for v in block]+[(0xf3,v) for v in key]
            assert vm.writes==[(0xfc84,0),(0xfc85,2),(0xfcf7,0x40)]
            assert vm.reads==list(range(0xd400,0xd404))+list(range(0xe8d4,0xe8d8))+[0xfcf8]+([0xfcfc] if not fcf8 else [])
            gates+=1
        counts["integrity_gate_cases"]=gates
        finish=0
        for base,state,seed in product((0xd200,0xd400),range(256),range(8)):
            fb=bytes((seed*29+i*53+state)&255 for i in range(4))
            want=lib.jm_finish_response(base,state,(u8*4)(*fb))
            vm=Trace(c,x={0xe79d:state,0xe798:0x55,0xe799:0xaa,0xe787:1},d={0x1a:base>>8,0x1b:0,0xfe:0x12,0xff:0x34},fb=fb)
            assert vm.run(0x82a6)==("ret",0x8310)
            assert vm.fb_reads==4 and vm.ports==[(0x8f,0x10)]
            assert vm.writes==[(want.w[i].address,want.w[i].value) for i in range(want.n)]
            assert vm.get(0x14)*256+vm.get(0x15)==0x99a2
            assert vm.get(0xfc)==(0 if state==1 else 3) and vm.get(0xfd)==base>>8
            assert vm.get(0xfe)==(0 if state==1 else 0x12) and vm.get(0xff)==(base>>8 if state==1 else 0x34)
            finish+=1
        counts["response_finish_cases"]=finish
        counts["chip_info_cases"]=0
        for base,seed in product((0xd200,0xd400),range(128)):
            p=bytes(rng.randrange(256) for _ in range(512));x={}
            for start,n in ((0xe9f0,8),(0xfbff,1),(0xfc03,1),(0xfa44,4),(0xf720,8),(0xe8e0,32),(0xe900,32),(0xe7cb,8),(0xe8d8,4)):
                for i in range(n):x[start+i]=rng.randrange(256)
            source=(u8*65536)()
            for k,v in x.items():source[k]=v
            want=(u8*512)(*p);lib.jm_chip_info(want,source)
            d={0x1a:base>>8,0x1b:0,0x23:0xe9,0x24:0xf0,0x21:0xe9,0x22:0xf6,0x10:0xe8,0x11:0xe0,0x16:0xe9,0x17:0,0x12:0xe8,0x13:0xd8}
            vm=VM(c,x={**x,**{base+i:v for i,v in enumerate(p)}},d=d)
            assert vm.run(0x68d9,stop=0x8272)==("stop",0x8272)
            assert bytes(vm.x[base+i] for i in range(512))==bytes(want)
            offsets=list(range(12,18))+[19]+list(range(20,96))+list(range(160,170))+list(range(172,176))+[11]
            assert vm.writes==[(base+i,want[i]) for i in offsets]
            counts["chip_info_cases"]+=1
        counts["tag_cases"]=counts["event_mask_cases"]=counts["info_byte_cases"]=counts["register_copy_cases"]=0
        for base,v in product((0xd200,0xd400),range(256)):
            p=bytearray(rng.randrange(256) for _ in range(512));p[12]=v;p[13]=v^255
            arr=(u8*512)(*p);out=(u8*2)();lib.jm_set_trailer_tags(arr,out)
            d={0x1a:base>>8,0x1b:0}
            vm=VM(c,x={base+i:b for i,b in enumerate(p)},d=d)
            assert vm.run(0xa8b6,stop=0x8272)==("stop",0x8272)
            assert vm.writes==[(0xe79b,out[0]),(0xe79a,out[1]),(base+11,0)]
            counts["tag_cases"]+=1
            old=bytes((v+i*17)&255 for i in range(10));events=(u8*10)(*old)
            lib.jm_clear_event_masks(arr,events)
            vm=VM(c,x={**{base+i:b for i,b in enumerate(p)},**{0xe788+i:b for i,b in enumerate(old)}},d=d)
            assert vm.run(0xa2ee,stop=0x8272)==("stop",0x8272)
            assert vm.writes==[(0xe788+i,b) for i,b in enumerate(events)]+[(base+11,0)]
            assert not vm.stack
            counts["event_mask_cases"]+=1
            vm=VM(c,x={0xe7e3:v},d=d)
            assert vm.run(0xaaa2,stop=0x8272)==("stop",0x8272)
            assert vm.writes==[(base+12,lib.jm_info_byte(v)),(base+11,0)]
            counts["info_byte_cases"]+=1
            # Deliberately synthetic byte address; no actual device operations.
            for direction in (0,1,255):
                addr=0xc000+v;p[12]=direction;p[13]=v;p[14]=addr&255;p[15]=addr>>8
                packet=u8(v);target=u8(v^255)
                assert lib.jm_register_copy(C.byref(packet),C.byref(target),direction)==0
                vm=VM(c,x={**{base+i:b for i,b in enumerate(p)},addr:v^255},d=d)
                assert vm.run(0x9d91,stop=0x8272)==("stop",0x8272)
                assert vm.writes==([(addr,target.value)] if direction else [(base+13,packet.value)])+[(base+11,0)]
                counts["register_copy_cases"]+=1
    result={"baseline_sha256":BASE,**counts,"total":sum(counts.values()),"scope":"offline original bounded instruction paths vs host C; synthetic F2/F3/FB, no physical integrity or hardware I/O"}
    a.output.write_text(json.dumps(result,sort_keys=True,indent=2)+"\n")
    print(json.dumps(result,sort_keys=True))
if __name__=="__main__":main()
