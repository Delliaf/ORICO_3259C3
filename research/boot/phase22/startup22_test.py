#!/usr/bin/env python3
"""W1 A6BC -> 93C3 startup, independent C with explicit MMIO observations.
No hardware execution, no real flash transfer or active diagnostic output."""
import argparse,ctypes as C,hashlib,json,random,subprocess,tempfile
from pathlib import Path
from itertools import product
from audit import load
from window1_codec import transform,verify_inner
from info22_test import VM
from raid_ingress22_test import ADAPTER
BASE="6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f"
ZIP="81c287b77dfb050ee8c3ea184bc5c863466ef1245a30c0f3fc4c08531e87c311"
u8=C.c_uint8;u16=C.c_uint16
def main():
    ap=argparse.ArgumentParser();ap.add_argument("baseline",type=Path);ap.add_argument("output",type=Path);a=ap.parse_args()
    assert hashlib.sha256(a.baseline.read_bytes()).hexdigest()==ZIP
    raw=load(a.baseline);assert len(raw)==524288 and hashlib.sha256(raw).hexdigest()==BASE
    enc=raw[0x1000:0xfffc];enc=enc[:(len(enc.rstrip(b'\0'))+3)&~3]
    c=transform(enc);assert verify_inner(c) and transform(c)==enc;c=c[:-4]
    with tempfile.TemporaryDirectory() as td:
        td=Path(td);so=td/"test.so";adapter=td/"adapter.c";adapter.write_text(ADAPTER)
        src=Path(__file__).resolve().parent
        subprocess.run(["gcc","-std=c11","-O2","-Wall","-Wextra","-Werror","-pedantic","-shared","-fPIC","-I",str(src),str(src/"jm_w1_startup.c"),str(adapter),"-o",str(so)],check=True)
        lib=C.CDLL(str(so));lib.jm_w1_start_main.argtypes=[];lib.jm_w1_start_main.restype=u8
        xm=(u8*65536).in_dll(lib,"xm");direct=(u8*256).in_dll(lib,"direct")
        wa=(u16*2048).in_dll(lib,"wa");wv=(u8*2048).in_dll(lib,"wv");wn=C.c_uint.in_dll(lib,"wn")
        rng=random.Random(2275);counts={"main_loop":0,"config_reject":0,"pad_id_reject":0,"pad_status_reject":0,"writes":0}
        for mode,chip,alt,port,fe,bad in product((0,2,3),(0x60,0x62),(0,1),(0,1,2,3),(0,1),range(8)):
            # Input is a read-only private configuration snapshot, not an
            # emulated SPI transfer. Altered fields are synthetic cases.
            x={0xe800+i:v for i,v in enumerate(raw[0x400:0x600])}
            x.update({0xe7e4:1,0xfbff:port,0xfc03:chip,0xe808:port,0xfcd6:alt,0xfaa6:0,0xfab3:0})
            for ad in (0xfa06,0xfa13,0xfa12,0xfa02,0xfa0a,0xfa0b,0xfa10,0xf041,0xf141,0xf047,0xf147,0xfd05,0xf33b,0xe9e0,0xe9e1,0xe9e2):x[ad]=rng.randrange(256)
            if bad in (1,2,3,4):x[0xe9f7+bad]^=1
            if bad==5:x[0xe808]^=1
            if bad==6:x[0xfaa6]=1
            if bad==7:x[0xfab3]=1
            d={0xfe:fe,0x81:0x5f,0xe6:mode,0x97:rng.randrange(2)}
            C.memset(xm,0,65536);C.memset(direct,0,256);wn.value=0
            for k,v in x.items():xm[k]=v
            for k,v in d.items():direct[k]=v
            result=lib.jm_w1_start_main()
            stop=(0x93c3,0x635c,0x849e,0x84d4)[result]
            vm=VM(c,x=x,d=d)
            assert vm.run(0xa6bc,stop=stop,limit=100000)==("stop",stop),(mode,chip,alt,port,fe,bad,result)
            want=[(wa[i],wv[i]) for i in range(wn.value)]
            if vm.writes!=want:
                j=next((i for i,(g,w) in enumerate(zip(vm.writes,want)) if g!=w),min(len(want),len(vm.writes)))
                raise AssertionError(((mode,chip,alt,port,fe,bad),j,vm.writes[max(0,j-2):j+5],want[max(0,j-2):j+5],len(vm.writes),len(want)))
            assert all(xm[k]==v for k,v in vm.x.items())
            if result==0:
                for k in (0x10,0x11,0x12,0x13,0x16,0x17,0x18,0x19,0x21,0x22,0x23,0x24,0x25,0x26,0x27,0x28,0x2c,0x2d,0x3f,0x40,0x43,0x44,0x46,0x47,0x4c,0x4d,0x52,0x53,0x80,0x81,0x90,0xa0,0xa4,0xa6,0xa7,0xa8,0xb4,0xb6,0xb7,0x96,0x97,0xfc,0xfd,0xfe,0xff):
                    assert direct[k]==vm.get(k),(hex(k),direct[k],vm.get(k))
                assert vm.get(0xa8)==5
                assert vm.x[0xe7d9]*256+vm.x[0xe7da]==0xada0
                assert vm.x[0xec1a]*256+vm.x[0xec1b]==0xad44
                for a1,b1 in ((0xe7db,0xec1a),(0xe7dd,0xec1a),(0xec1c,0xe7d9),(0xec1e,0xe7d9)):
                    assert vm.x[a1]*256+vm.x[a1+1]==b1
                assert not vm.ret
            counts[("main_loop","config_reject","pad_id_reject","pad_status_reject")[result]]+=1
            counts["writes"]+=wn.value
        result={"baseline_sha256":BASE,**counts,"total":sum(counts[k] for k in ("main_loop","config_reject","pad_id_reject","pad_status_reject")),"scope":"W1b0 A6BC entry, actual original calls, preloaded config and external FE, gated logger, static MMIO; fatal stops before loops; host C comparison, not cold boot"}
        a.output.write_text(json.dumps(result,sort_keys=True,indent=2)+"\n")
        print(json.dumps(result,sort_keys=True))
if __name__=="__main__":main()
