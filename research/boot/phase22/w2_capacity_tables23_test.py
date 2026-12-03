#!/usr/bin/env python3
"""W2 capacity source propagation, original instructions vs independent C.
Explicit arithmetic readback, not physical media geometry."""
import argparse,ctypes as C,hashlib,json,subprocess,tempfile
from pathlib import Path
from itertools import product
from audit import load
from w2_queue23_test import W2,BASE,ZIP
from raid_ingress22_test import ADAPTER
CAPACITY_C_SHA="b75c166f0387317f7b2562831e921d78d1f6450971ceab083f94e90f6ac6adc4"
def main():
    a=argparse.ArgumentParser();a.add_argument("baseline",type=Path);a.add_argument("output",type=Path);a.add_argument("capacity_source",type=Path);a=a.parse_args()
    assert hashlib.sha256(a.baseline.read_bytes()).hexdigest()==ZIP
    raw=load(a.baseline);assert len(raw)==524288 and hashlib.sha256(raw).hexdigest()==BASE
    code=raw[0x10000:0x1df65];assert code==raw[0x30000:0x3df65]
    assert hashlib.sha256(a.capacity_source.read_bytes()).hexdigest()==CAPACITY_C_SHA
    root=Path(__file__).resolve().parent
    with tempfile.TemporaryDirectory() as td:
        td=Path(td);so=td/"ref.so";adapter=td/"adapter.c";adapter.write_text(ADAPTER)
        subprocess.run(["gcc","-std=c11","-O2","-Wall","-Wextra","-Werror","-pedantic","-shared","-fPIC","-I",str(root),str(root/"jm_w2_capacity_tables23.c"),str(a.capacity_source),str(adapter),"-o",str(so)],check=True)
        lib=C.CDLL(str(so));u8=C.c_uint8;u16=C.c_uint16
        for n in ("export","compare_select","apply"):
            f=getattr(lib,"jm_capacity_"+n);f.argtypes=[u8];f.restype=None
        for n in ("sources","snapshot","init"):
            f=getattr(lib,"jm_capacity_"+n);f.argtypes=[];f.restype=None
        lib.jm_w2_capacity_response.argtypes=[];lib.jm_w2_capacity_response.restype=u8
        xm=(u8*65536).in_dll(lib,"xm");direct=(u8*256).in_dll(lib,"direct")
        wa=(u16*2048).in_dll(lib,"wa");wv=(u8*2048).in_dll(lib,"wv");wn=C.c_uint.in_dll(lib,"wn")
        counts=dict(export=0,snapshot=0,compare_select=0,selected=0,sources=0,init=0,apply=0,response=0,bench_pattern=0,ordered_writes=0,negative=0)
        def fixture(mode=14,num=3,mask=0,obs=0,bank=0,initial=0,seed=1):
            x={0x3450:num,0x70c0:obs}
            for i in range(3):
                x[0x4c13+i]=(mask>>i)&1
                x[0x4c9a+120*i]=(seed+i)&255
                x[0x3f10+i]=(seed+4+i)&255
                for j in range(6):
                    x[0x4cfe+120*i+j]=(seed+11*i+j)&255
                    x[0x3e08+6*i+j]=(seed+31*i+2*j)&255
                    x[0x4c79+7*i+j]=(seed+61*i+j)&255
                    x[0x7a00+8*i+j]=0xe0+i
                x[0x4c7f+7*i]=(seed+2*i+1)&255
                x[0x7a07+8*i]=0xdf-i
            x.update({0x3f98+j:(seed+71+j)&255 for j in range(6)})
            return W2(code,x=x,d={0x81:0x6f,0xd0:bank<<3,0x47:mode,0x35:initial,0x43:0,0x41:3})
        def compare(v,name,entry,stop=None,args=(),regs=()):
            C.memset(xm,0,65536);C.memset(direct,0,256);wn.value=0
            for k,val in v.x.items():xm[k]=val
            for k,val in v.d.items():direct[k]=val
            getattr(lib,name)(*args)
            v.pcs=[];v.writes=[];v.reads=[]
            result=v.run(entry,stop=stop)
            assert result[0]==("stop" if stop else "ret"),result
            assert v.writes==list(zip(wa[:wn.value],wv[:wn.value])),(name,v.writes,list(zip(wa[:wn.value],wv[:wn.value])))
            assert all(xm[k]==val for k,val in v.x.items())
            for k in regs:assert v.get(k)==direct[k],(hex(k),v.get(k),direct[k])
            assert v.get(0x81)==v.entry_sp and v.get(0x86)==0
            counts["ordered_writes"]+=wn.value
        for ctx,bank,exp in product(range(3),range(4),range(256)):
            v=fixture(bank=bank,seed=exp);v.x[0x4c9a+120*ctx]=exp;v.setr(7,ctx)
            compare(v,"jm_capacity_export",0x666a,args=(ctx,))
            assert v.x[0x7a07+8*ctx]==((0xdf-ctx)&31)|((exp<<5)&255)
            counts["export"]+=1
        for ctx in (3,255):
            v=fixture();v.setr(7,ctx);compare(v,"jm_capacity_export",0x666a,args=(ctx,));assert not v.writes
            counts["export"]+=1
        for bank,seed in product(range(4),(0,1,255)):
            v=fixture(bank=bank,seed=seed);compare(v,"jm_capacity_snapshot",0xaf77);counts["snapshot"]+=1
        for ctx,mode,obs,bank in product(range(3),(0,14),(0,1,2,255),range(4)):
            v=fixture(mode=mode,obs=obs,bank=bank);v.setr(7,ctx)
            compare(v,"jm_capacity_compare_select",0x98b4,args=(ctx,));counts["compare_select"]+=1;counts["selected"]+=obs==1
        for mode,num,mask,obs,initial in product((0,14),range(4),(0,1,2,3,7),(0,1,255),(0,2)):
            v=fixture(mode,num,mask,obs,initial=initial)
            compare(v,"jm_capacity_sources",0x7868,regs=(0x35,));counts["sources"]+=1
            v=fixture(mode,num,mask,obs,initial=initial)
            compare(v,"jm_capacity_init",0x4c67,0x4c84,regs=(0x35,));counts["init"]+=1
        for ctx,bank,seed in product(range(3),range(4),(0,1,255)):
            v=fixture(bank=bank,seed=seed);v.put(0x43,ctx)
            compare(v,"jm_capacity_apply",0x3fed,0x403b,args=(ctx,));counts["apply"]+=1
        # Actual source->init->RC16, including DIAG selected capacity value.
        # The observed result is explicitly supplied; no calculation claim.
        for ctx,blocks,exp,bank in product(range(3),(1,0x100000000,7814037168),(0,3,6),range(2)):
            v=fixture(mode=14,num=3,bank=bank)
            for i,b in enumerate(blocks.to_bytes(6,"little")):v.x[0x3e08+6*ctx+i]=b
            v.x[0x3f10+ctx]=exp
            compare(v,"jm_capacity_init",0x4c67,0x4c84,regs=(0x35,))
            assert bytes(v.x[0x4cfe+120*ctx+i] for i in range(6))==blocks.to_bytes(6,"little")
            assert bytes(v.x[0x4c79+7*ctx+i] for i in range(6))==blocks.to_bytes(6,"little")
            assert bytes(v.x[0x7a00+8*ctx+i] for i in range(6))==blocks.to_bytes(6,"little")
            v.put(0x43,ctx);v.put(0x40,ctx);v.put(0x46,0)
            v.x.update({0x35df:0x9e,0x35e0:16,0x35ec:32})
            for i,b in enumerate((blocks-1).to_bytes(6,"little")):v.x[0x70c0+i]=b
            compare(v,"jm_w2_capacity_response",0x48ea,regs=(0x41,0x42,0x54,0x55))
            assert int.from_bytes(bytes(v.x[0x3a00+i] for i in range(8)),"big")==blocks-1
            assert int.from_bytes(bytes(v.x[0x3a08+i] for i in range(4)),"big")==512<<exp
            counts["response"]+=1;counts["init"]+=1;counts["bench_pattern"]+=blocks==7814037168
        # Mutate transient exponent shift and compare-select guard only.
        for addr,fn,entry,args in ((0x669c,"jm_capacity_export",0x666a,(0,)),(0x9902,"jm_capacity_compare_select",0x98b4,(0,))):
            v=fixture(obs=1);v.setr(7,0);bad=bytearray(code);bad[addr]^=(0x20 if addr==0x669c else 1);v.code=bad
            try:compare(v,fn,entry,args=args)
            except AssertionError:counts["negative"]+=1
            else:raise AssertionError("mutation escaped")
        out={"baseline_sha256":BASE,**counts,"scope":"bounded W2 666A/AF77/98B4/7868/4C67/3FED and RC16, explicit arithmetic readback; no physical media or producer ownership proof"}
        a.output.write_text(json.dumps(out,sort_keys=True,indent=2)+"\n");print(json.dumps(out,sort_keys=True))
if __name__=="__main__":main()
