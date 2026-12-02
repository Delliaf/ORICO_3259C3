#!/usr/bin/env python3
"""Offline W1 deferred service fragments. Never sends a command to a device."""
import argparse, ctypes as C, hashlib, json, random, subprocess, tempfile
from pathlib import Path
from itertools import product
from audit import load
from window1_codec import transform, verify_inner
from info22_test import VM
BASE="6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f"
ZIP="81c287b77dfb050ee8c3ea184bc5c863466ef1245a30c0f3fc4c08531e87c311"
u8=C.c_uint8;u16=C.c_uint16
class Decision(C.Structure):
    _fields_=[("next",u16),("status",u8),("scheduled",u8)]
class Setup(C.Structure):
    _fields_=[("source",u16),("dest",u16),("flag",u16),("index",u8)]
def main():
    ap=argparse.ArgumentParser()
    ap.add_argument("baseline",type=Path);ap.add_argument("output",type=Path)
    args=ap.parse_args()
    assert hashlib.sha256(args.baseline.read_bytes()).hexdigest()==ZIP
    raw=load(args.baseline);assert len(raw)==524288 and hashlib.sha256(raw).hexdigest()==BASE
    enc=raw[0x1000:0xfffc];enc=enc[:(len(enc.rstrip(b'\0'))+3)&~3]
    c=transform(enc);assert verify_inner(c) and transform(c)==enc;c=c[:-4]
    with tempfile.TemporaryDirectory() as td:
        so=Path(td)/"test.so"
        subprocess.run(["gcc","-std=c11","-O2","-Wall","-Wextra","-Werror","-pedantic","-shared","-fPIC",str(Path(__file__).with_name("jm_deferred22.c")),"-o",str(so)],check=True)
        lib=C.CDLL(str(so));p8=C.POINTER(u8)
        lib.jm_ata_service_gate.argtypes=[u8]*4;lib.jm_ata_service_gate.restype=Decision
        lib.jm_raid_parameter_gate.argtypes=[u8]*2;lib.jm_raid_parameter_gate.restype=Decision
        lib.jm_sata_param_setup.argtypes=[u16,u8,u8];lib.jm_sata_param_setup.restype=Setup
        lib.jm_completion_kind.argtypes=[u8,u16];lib.jm_completion_kind.restype=u8
        lib.jm_ata_readback.argtypes=[p8,p8,u8,u8];lib.jm_ata_readback.restype=None
        counts={k:0 for k in ("ata_gate","raid_gate","sata_setup","completion_token","readback","raid_modify_precondition")}
        rng=random.Random(2206)
        for base,path,i,first,second,busy in product((0xd200,0xd400),range(2),(0,1,2,3,255),(0,1,255),(0,1,255),(0,1,255)):
            want=lib.jm_ata_service_gate(path,first,second,busy)
            x={base+12:i};d={0x1a:base>>8,0x1b:0,0x14:0xaa,0x15:0xbb,0xf5:0x55}
            if path==0:
                x.update({0xfd1b:first,0xfd11:second});d[0xc4]=busy;entry=0xa340
            else:
                x[0xf75b]=second;d.update({0xb9:first,0xc5:busy});entry=0xa51c
            vm=VM(c,x=x,d=d)
            if want.status:
                assert vm.run(entry,stop=0x8272)==("stop",0x8272)
                assert vm.writes==[(base+11,4)]
            else:
                end=(0xa363 if want.scheduled else 0xa367) if not path else (0xa53d if want.scheduled else 0xa541)
                assert vm.run(entry)==("ret",end)
                assert not vm.writes
            assert vm.get(0x14)*256+vm.get(0x15)==(want.next or 0xaabb)
            assert vm.get(0xf5)==((15 if not path else 4) if want.scheduled else 0x55)
            assert vm.get(0x96 if not path else 0x9b)==i
            if path:assert vm.get(0x9a)==1
            counts["ata_gate"]+=1
        for base,variant,i,busy in product((0xd200,0xd400),range(2),range(256),(0,1,255)):
            want=lib.jm_raid_parameter_gate(variant,busy)
            vm=VM(c,x={base+12:i},d={0x1a:base>>8,0x1b:0,0x14:0xaa,0x15:0xbb,0xc6:busy})
            if variant and want.scheduled:
                assert vm.run(0xaa78,stop=0x8272)==("stop",0x8272)
                assert vm.writes==[(base+11,0)] and vm.get(0xc6)==1
            else:
                entry=0xaa78 if variant else 0xaa63
                assert vm.run(entry)==("ret",0xaa8c if variant else 0xaa77)
                assert not vm.writes and vm.get(0xc6)==busy
            assert vm.get(0x9b)==i and vm.get(0x14)*256+vm.get(0x15)==(want.next or 0xaabb)
            counts["raid_gate"]+=1
        # Legal synthetic fixture selectors only, no claim about actual hardware mapping.
        for base,i,k in product((0xd200,0xd400),range(4),range(2)):
            want=lib.jm_sata_param_setup(base,i,k)
            vm=VM(c,x={base+12:i,base+13:k},d={0x1a:base>>8,0x1b:0})
            assert vm.run(0x926b,stop=0x8272)==("stop",0x8272)
            assert vm.get(0x45)==want.index
            assert vm.get(0xfc)|vm.get(0xfd)<<8==want.source
            assert vm.get(0xfe)|vm.get(0xff)<<8==want.dest
            assert vm.writes==[(0xec18,0xe5),(0xec19,0xa4),(0xec19,want.dest&255),(0xec18,want.dest>>8),(0xfc84,60),(0xfc85,0),(want.flag,1),(base+11,0)]
            counts["sata_setup"]+=1
        tokens=(0xad99,0xadab,0xada9,0xada8,0x0000,0xffff,0xad00,0x0099,0x00ab,0x00a9,0x00a8)
        for base,path,i,token in product((0xd200,0xd400),range(2),(0,1,2,3,255),tokens):
            kind=lib.jm_completion_kind(path,token)
            d={0x1a:base>>8,0x1b:0}
            if not path:d.update({0x41:token>>8,0x42:token&255})
            else:d.update({0x54:token>>8,0x55:token&255})
            vm=VM(c,x={base+12:i},d=d)
            entry=0x76a6 if not path else 0x73f4
            if kind:
                end=({1:0x76bc,2:0x76d4} if not path else {1:0x740a,2:0x7431})[kind]
                assert vm.run(entry,stop=end)==("stop",end)
            else:
                assert vm.run(entry)==("ret",0x7781 if not path else 0x74db)
            assert not vm.writes and vm.get(0x96 if not path else 0x9b)==i
            counts["completion_token"]+=1
        # Readback branch only, stop before shared queue removal.
        for base,path,mode,seed,length,index in product((0xd200,0xd400),range(2),(0,1,2,3,255),range(4),(0,1,127,255),(0,1,255)):
            p=bytearray(rng.randrange(256) for _ in range(512));p[14]=index;p[15]=length
            block=bytes(rng.randrange(256) for _ in range(10));status=rng.randrange(256);final=rng.randrange(256)
            want=(u8*512)(*p);lib.jm_ata_readback(want,(u8*10)(*block),status,final)
            reg=0xfd00 if not path else 0xf700;modeaddr=0xec83 if not path else 0xeb29
            x={**{base+i:v for i,v in enumerate(p)},**{reg+0x24+i:v for i,v in enumerate(block)},reg+0x21:status,modeaddr:mode}
            if path:x.update({reg+0x61:status,**{reg+0x64+i:v for i,v in enumerate(block)}})
            vm=VM(c,x=x,d={0x1a:base>>8,0x1b:0,0xab:final,0xbb:final})
            entry,end=(0x76d4,0x7778) if not path else (0x7431,0x74d5)
            assert vm.run(entry,stop=end)==("stop",end)
            assert bytes(vm.x[base+i] for i in range(512))==bytes(want)
            expected=[(base+i,want[i]) for i in [0x11,*range(0x14,0x1d),0x1f]]
            if mode==2:
                expected += [(0xfc84,(length*2)&255),(0xfc85,(length*2)>>8)]
                assert vm.get(0xfc)|vm.get(0xfd)<<8==(0xd800 if not path else 0xd600)+index*2
                assert vm.get(0xfe)|vm.get(0xff)<<8==base+32
            assert vm.writes==expected
            counts["readback"]+=1
        for base,a,b,d,b9 in product((0xd200,0xd400),(0,1,255),(0,1,255),(0,1,255),(0,1,255)):
            vm=VM(c,x={0xfca2:a,0xe7c9:b,0xeb60:d,base+12:2},d={0x1a:base>>8,0x1b:0,0xf1:0xff,0xb9:b9})
            if a or b or d:
                assert vm.run(0x703a)==("ret",0x7128) and not vm.writes
            elif not b9:
                assert vm.run(0x703a,stop=0x8272)==("stop",0x8272)
                assert vm.writes==[(base+11,4)] and vm.get(0xc6)==1
            else:
                assert vm.run(0x703a,stop=0x7218)==("stop",0x7218) and not vm.writes
            assert vm.get(0xf1)==0
            counts["raid_modify_precondition"]+=1
    result={"baseline_sha256":BASE,**counts,"total":sum(counts.values()),"scope":"offline original bounded instruction fragments, synthetic state only, no ATA execution or physical DMA"}
    args.output.write_text(json.dumps(result,sort_keys=True,indent=2)+"\n")
    print(json.dumps(result,sort_keys=True))
if __name__=="__main__":main()
