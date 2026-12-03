#!/usr/bin/env python3
"""A6i: compose already independently checked metadata and completion models.
One shared synthetic XDATA/CPU state; explicit externally supplied ATA tokens.
No real hardware or autonomous DMA. Compare entire CPU write sequences."""
import argparse,ctypes as C,hashlib,json,random,subprocess,tempfile
from pathlib import Path
from itertools import product
from audit import load
from window1_codec import transform,verify_inner
from info22_test import VM
from raid_metadata22_test import Trace as MetaTrace
from raid_complete22_test import Trace,links,assert_links,writes
BASE="6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f"
ZIP="81c287b77dfb050ee8c3ea184bc5c863466ef1245a30c0f3fc4c08531e87c311"
u8=C.c_uint8;u16=C.c_uint16;p8=C.POINTER(u8)
def main():
    ap=argparse.ArgumentParser();ap.add_argument("baseline",type=Path);ap.add_argument("output",type=Path);a=ap.parse_args()
    assert hashlib.sha256(a.baseline.read_bytes()).hexdigest()==ZIP
    raw=load(a.baseline);assert len(raw)==524288 and hashlib.sha256(raw).hexdigest()==BASE
    enc=raw[0x1000:0xfffc];enc=enc[:(len(enc.rstrip(b'\0'))+3)&~3]
    c=transform(enc);assert verify_inner(c) and transform(c)==enc;c=c[:-4]
    with tempfile.TemporaryDirectory() as td:
        libs=[]
        for file in ("jm_raid_metadata22.c","jm_raid_complete22.c"):
            so=Path(td)/(file+".so")
            subprocess.run(["gcc","-std=c11","-O2","-Wall","-Wextra","-Werror","-pedantic","-shared","-fPIC",str(Path(__file__).with_name(file)),"-o",str(so)],check=True)
            libs.append(C.CDLL(str(so)))
        meta,comp=libs
        for lib,name,types,ret in (
          (meta,"jm_metadata_config",[p8,u8,u8,u8],MetaTrace),
          (meta,"jm_metadata_live",[p8]+[u8]*8,MetaTrace),
          (comp,"jm_rewrite_tail",[p8,u8,u8,u8,u8,u8],Trace),
          (comp,"jm_completion_chain",[p8,u8,u16,u8,u8,u8,u16,u8,u8,u8],Trace)):
            f=getattr(lib,name);f.argtypes=types;f.restype=ret
        rng=random.Random(2269);counts=dict(config=0,live=0,plain=0,physical_events_injected=0)
        # One full record lifecycle. Data streams have constant synthetic values.
        # EB77=0, sub=0/1, choose two EAC5 bit7 phases by supplied ADAB.
        for mode,idx,ctx,ext,sub,extra in product((0,2,4),range(4),range(3),range(2),range(2),range(2)):
            port=rng.randrange(4);a6=1<<port;root=0xe792
            x={k:rng.randrange(256) for k in range(0xea00,0xed00)}
            x.update({k:rng.randrange(256) for k in range(0xd800,0xda00)})
            x.update({k:rng.randrange(256) for k in range(0xdb00,0xdc00)})
            x.update({k:rng.randrange(256) for k in (0xe7d7,0xe7d8,0xf740,0xf74c,0xf74d,0xf74e,0xf74f,0xf794,0xf795,0xf7dc,0xfdd0,0xfdd1,0xfdd2,0xfdd3)})
            x.update({0xeb61:idx+2,0xeb4e:0,0xeb77:0,0xebc0+idx:mode|0x40|extra,0xeb4f+idx:ctx,0xea98+idx:idx,0xeae4+ctx:3,0xeb3d+ctx:2*port+sub,0xeaa0+2*idx:0,0xfdd6:ext,0xfdc9:0,0xf7df:2,0xf780:1,0xf787:port,0xf786:sub,0xe7e4:1,0xea63:1,0xec84:1,0xe788:0})
            for j in range(6):
                x[0xebc0+j]=0
                x[0xeb4f+j]=ctx;x[0xea98+j]=j;x[0xeb37+j]=j%4;x[0xeac6+j]=0
            x[0xebc0+idx]=mode|0x40|extra
            links(x,[root,0xec20,0xeae7])
            m=(u8*65536)()
            for k,v in x.items():m[k]=v
            fb,c9,ca,cd,cb,ce=[rng.randrange(256) for _ in range(6)]
            d={0x41:0xad,0x42:0xab,0x56:0x29,0x57:0xe3,0x58:idx,0x96:port,0x97:sub,0xa6:a6,0xc9:c9,0xca:ca,0xcd:cd,0xcb:cb,0xce:ce,0xfb:fb,0x2c:root>>8,0x2d:root&255,0xaa:0x55}
            vm=VM(c,x=x,d=d)
            if mode:
                t=meta.jm_metadata_config(m,idx,port,sub) if mode==4 else meta.jm_metadata_live(m,idx,port,sub,c9,ca,cd,cb,ce)
                assert vm.run(0x29e3,stop=0x3090)==("stop",0x3090)
                assert vm.writes==writes(t)
                vm.writes=[]
            t=comp.jm_rewrite_tail(m,idx,sub,0x55,fb,int(bool(mode)))
            assert vm.run(0x3090 if mode else 0x29e3)==("ret",0x30f4)
            assert vm.writes==writes(t)
            assert vm.get(0x56)*256+vm.get(0x57)==0x75c1
            assert vm.get(0x41)*256+vm.get(0x42)==0xabe1
            # 75C1 first success toggles phase and resubmits; second success
            # advances to write/flush; 9819 success schedules final flush;
            # 9B57 success removes EC20 and advances.
            for stage,entry in ((0,0x75c1),(0,0x75c1),(1,0x9819),(2,0x9b57)):
                vm.put(0x41,0xad);vm.put(0x42,0xab);vm.writes=[]
                assert vm.get(0x56)*256+vm.get(0x57)==entry
                t=comp.jm_completion_chain(m,stage,0xadab,idx,port,sub,root,vm.get(0xa8)>>7,vm.get(0xaa),a6)
                if stage==2:assert vm.run(entry,stop=0x7fd2)==("stop",0x7fd2)
                else:assert vm.run(entry) in (("ret",0x76a5),("ret",0x7674),("ret",0x985a))
                assert vm.writes==writes(t)
                if stage!=2:
                    assert vm.get(0x56)*256+vm.get(0x57)==t.next
                    assert vm.get(0x41)*256+vm.get(0x42)==t.token
                    assert vm.get(0xaa)==t.aa
            assert vm.run(0x7fd2)==("ret",0x9b90)
            assert vm.get(0x58)==idx+1 and vm.get(0x56)*256+vm.get(0x57)==0x8f5b
            assert_links(vm.x,root,[root,0xeae7])
            # Compare entire retained XDATA except final 7FD2 writes (F69E).
            for k,v in vm.x.items():
                if k!=0xf69e:assert m[k]==v,(mode,idx,ctx,hex(k),m[k],v)
            counts[{0:"plain",2:"live",4:"config"}[mode]]+=1
            counts["physical_events_injected"]+=5 # initial ADAB plus four later tokens
        result={"baseline_sha256":BASE,**counts,"total":counts["config"]+counts["live"]+counts["plain"],"scope":"composed CPU lifecycle; one retained XDATA; explicit ADAB events; opaque transfers and synthetic FB; next record not entire RAID transaction"}
        a.output.write_text(json.dumps(result,sort_keys=True,indent=2)+"\n")
        print(json.dumps(result,sort_keys=True))
if __name__=="__main__":main()
