#!/usr/bin/env python3
"""Staged ATA IDENTIFY geometry -> original W2 table/RC16 projection.
No claim of actual media fetch, peripheral arithmetic, or wire response."""
import argparse,ctypes as C,hashlib,json,subprocess,tempfile
from pathlib import Path
from itertools import product
from audit import load
from w2_queue23_test import W2,BASE,ZIP
from raid_ingress22_test import ADAPTER
def main():
    a=argparse.ArgumentParser();a.add_argument("baseline",type=Path);a.add_argument("output",type=Path);a.add_argument("capacity_source",type=Path);a=a.parse_args()
    assert hashlib.sha256(a.baseline.read_bytes()).hexdigest()==ZIP
    raw=load(a.baseline);assert len(raw)==524288 and hashlib.sha256(raw).hexdigest()==BASE
    code=raw[0x10000:0x1df65];assert code==raw[0x30000:0x3df65]
    assert hashlib.sha256(a.capacity_source.read_bytes()).hexdigest()=="b75c166f0387317f7b2562831e921d78d1f6450971ceab083f94e90f6ac6adc4"
    root=Path(__file__).resolve().parent
    with tempfile.TemporaryDirectory() as td:
        td=Path(td);so=td/"ref.so";adapter=td/"adapter.c";adapter.write_text(ADAPTER)
        subprocess.run(["gcc","-std=c11","-O2","-Wall","-Wextra","-Werror","-pedantic","-shared","-fPIC","-I",str(root),str(root/"jm_w2_identify23.c"),str(root/"jm_w2_capacity_tables23.c"),str(a.capacity_source),str(adapter),"-o",str(so)],check=True)
        lib=C.CDLL(str(so));u8=C.c_uint8;u16=C.c_uint16
        for n in ("jm_identify_geometry","jm_identify_publish","jm_capacity_init"):
            f=getattr(lib,n);f.argtypes=[];f.restype=None
        lib.jm_w2_capacity_response.argtypes=[];lib.jm_w2_capacity_response.restype=u8
        xm=(u8*65536).in_dll(lib,"xm");direct=(u8*256).in_dll(lib,"direct")
        wa=(u16*2048).in_dll(lib,"wa");wv=(u8*2048).in_dll(lib,"wv");wn=C.c_uint.in_dll(lib,"wn")
        counts=dict(geometry=0,publish=0,extended=0,legacy=0,sector_large=0,sector_physical_flag=0,provision_flag=0,init=0,response=0,bench_pattern=0,ordered_writes=0,negative=0)
        def compare(v,name,entry,stop=None,regs=()):
            C.memset(xm,0,65536);C.memset(direct,0,256);wn.value=0
            for k,val in v.x.items():xm[k]=val
            for k,val in v.d.items():direct[k]=val
            getattr(lib,name)()
            v.pcs=[];v.writes=[];v.reads=[]
            result=v.run(entry,stop=stop)
            assert result[0]==("stop" if stop else "ret"),result
            assert v.writes==list(zip(wa[:wn.value],wv[:wn.value])),(name,v.writes,list(zip(wa[:wn.value],wv[:wn.value])))
            assert all(xm[k]==val for k,val in v.x.items())
            for k in regs:assert v.get(k)==direct[k],(hex(k),v.get(k),direct[k])
            assert v.get(0x81)==v.entry_sp and v.get(0x86)==0
            counts["ordered_writes"]+=wn.value
        def fixture(mode,ctx,valid,ext,sector,wordhi,bank,active=0,udma=0,trim=0):
            x={0x3513:ctx,0x3450:3,0x36af:valid,0x36ad:ext,0x36b0:udma,0x36b1:active,
               0x36d5:sector,0x36eb:wordhi,0x3752:trim}
            x.update({0x3678+i:0x11+i for i in range(4)})
            x.update({0x36c8+i:0x91+i for i in range(6)})
            x.update({0x7a07+8*i:0xa4 for i in range(3)})
            return W2(code,x=x,d={0x81:0x6f,0xd0:bank<<3,0x47:mode,0x35:0,0x43:ctx,0x40:ctx,0x41:3})
        def geom(v):
            compare(v,"jm_identify_geometry",0x1992,0x1baf)
            counts["geometry"]+=1
            ctx=v.x[0x3513]
            counts["extended"]+=v.x[0x3ef8+ctx]!=0
            counts["legacy"]+=v.x[0x3ef8+ctx]==0
            counts["sector_large"]+=v.x[0x3f00+ctx]!=0
            counts["sector_physical_flag"]+=v.x[0x3f08+ctx]!=0
            counts["provision_flag"]+=v.x[0x3fa9+ctx]!=0
        def publish(v):
            compare(v,"jm_identify_publish",0x1baf,0x1bb2)
            counts["publish"]+=1
        for mode,ctx,valid,ext,sector,wordhi in product((0,1,14),range(3),(0,0x40,0xc0),(0,4),(0,0x40,0x50,0x60,0x70,0xd0),(0,2,4,8,255)):
            v=fixture(mode,ctx,valid,ext,sector,wordhi,ctx&3,active=0x81,udma=0x25,trim=1)
            geom(v);publish(v)
        # Exact byte mask/priority on speed selection, all possible capability
        # bytes; separate active flag is not an inferred SATA speed.
        for udma,active in product(range(256),(0,0x80,1,0x81)):
            v=fixture(14,0,0x40,4,0x40,0,0,active,udma)
            geom(v)
            expected=(udma&127).bit_length()-1 if udma&127 else 255
            assert v.x[0x345e]==expected
            assert v.x[0x345d]==int(bool(udma&127) and bool(active&127))
        # Compose parsed ATA fields, actual1BB4 caller, original4C67 init,
        # and local48EA RC16. Readback samples are deliberately explicit.
        for ctx,ext,exp,bank in product(range(3),(False,True),range(4),range(2)):
            blocks=7814037168 if ext else 0x12345678
            v=fixture(14,ctx,0x40,4 if ext else 0,0x50 if exp else 0x40,(1<<exp) if exp else 0,bank)
            for i,b in enumerate(blocks.to_bytes(6 if ext else 4,"little")):v.x[(0x36c8 if ext else 0x3678)+i]=b
            geom(v);publish(v)
            assert bytes(v.x[0x3e08+6*ctx+i] for i in range(6))==blocks.to_bytes(6,"little")
            assert bytes(v.x[0x4cfe+120*ctx+i] for i in range(6))==blocks.to_bytes(6,"little")
            assert v.x[0x3f10+ctx]==exp
            compare(v,"jm_capacity_init",0x4c67,0x4c84,regs=(0x35,))
            counts["init"]+=1
            v.x.update({0x35df:0x9e,0x35e0:16,0x35ec:32})
            for i,b in enumerate((blocks-1).to_bytes(6,"little")):v.x[0x70c0+i]=b
            compare(v,"jm_w2_capacity_response",0x48ea,regs=(0x41,0x42,0x54,0x55))
            assert int.from_bytes(bytes(v.x[0x3a00+i] for i in range(8)),"big")==blocks-1
            assert int.from_bytes(bytes(v.x[0x3a08+i] for i in range(4)),"big")==512<<exp
            counts["response"]+=1;counts["bench_pattern"]+=ext
        for addr,mask in ((0x19b1,1),(0x1b2d,1)):
            v=fixture(14,0,0x40,4,0x50,4,0)
            bad=bytearray(code);bad[addr]^=mask;v.code=bad
            try:compare(v,"jm_identify_geometry",0x1992,0x1baf)
            except AssertionError:counts["negative"]+=1
            else:raise AssertionError("mutation escaped")
        out={"baseline_sha256":BASE,**counts,"scope":"original staged IDENTIFY fields to geometry tables and local RC16, explicit arithmetic observations, no physical fetch or LUN ownership proof"}
        a.output.write_text(json.dumps(out,sort_keys=True,indent=2)+"\n");print(json.dumps(out,sort_keys=True))
if __name__=="__main__":main()
