#!/usr/bin/env python3
"""Actual W2 registered record ingress through original scheduler.
Explicit hardware-supplied record buffer and count observations, not wire USB."""
import argparse,ctypes as C,hashlib,json,subprocess,tempfile
from pathlib import Path
from itertools import product
from audit import load
from w2_queue23_test import W2,BASE,ZIP
from raid_ingress22_test import ADAPTER
def main():
    a=argparse.ArgumentParser();a.add_argument("baseline",type=Path);a.add_argument("output",type=Path);a=a.parse_args()
    assert hashlib.sha256(a.baseline.read_bytes()).hexdigest()==ZIP
    raw=load(a.baseline);assert len(raw)==524288 and hashlib.sha256(raw).hexdigest()==BASE
    code=raw[0x10000:0x1df65];assert code==raw[0x30000:0x3df65]
    root=Path(__file__).resolve().parent
    with tempfile.TemporaryDirectory() as td:
        td=Path(td);so=td/"ref.so";adapter=td/"adapter.c";adapter.write_text(ADAPTER)
        subprocess.run(["gcc","-std=c11","-O2","-Wall","-Wextra","-Werror","-pedantic","-shared","-fPIC","-I",str(root),str(root/"jm_w2_ingress23.c"),str(root/"jm_w2_queue23.c"),str(adapter),"-o",str(so)],check=True)
        lib=C.CDLL(str(so));u8=C.c_uint8;u16=C.c_uint16
        for f in (lib.jm_w2_register_record,lib.jm_w2_response_retire_prefix,lib.jm_w2_queue_stage):
            f.argtypes=[];f.restype=u8
        xm=(u8*65536).in_dll(lib,"xm");direct=(u8*256).in_dll(lib,"direct")
        wa=(u16*2048).in_dll(lib,"wa");wv=(u8*2048).in_dll(lib,"wv");wn=C.c_uint.in_dll(lib,"wn")
        counts=dict(ingress=0,accepted=0,rejected=0,ignored=0,busy_registered=0,staged=0,headers=0,retired=0,retire_wait=0,retire_poll=0,repeat_sessions=0,ordered_writes=0,compared_instructions=0)
        def ref(v,f):
            C.memset(xm,0,65536);C.memset(direct,0,256);wn.value=0
            for k,val in v.x.items():xm[k]=val
            for k,val in v.d.items():direct[k]=val
            return f()
        def execute(v,entry,stop=None):
            v.pcs=[];v.writes=[];v.reads=[]
            result=v.run(entry,stop=stop)
            assert result[0]==("stop" if stop else "ret"),result
        def compare(v,regs):
            expected=list(zip(wa[:wn.value],wv[:wn.value]))
            assert v.writes==expected,(v.writes,expected)
            assert all(xm[k]==val for k,val in v.x.items())
            for k in regs:assert v.get(k)==direct[k],(hex(k),v.get(k),direct[k])
            counts["ordered_writes"]+=wn.value;counts["compared_instructions"]+=len(v.pcs)-int(bool(v.pcs))
        def payload(v,slot,lane,kind,length=32,tag=0x1234,bad=0):
            p=bytearray(31);p[1:4]=bytes((tag>>8,tag&255,kind));p[8]=lane
            if bad:p[7]=1
            r=bytearray(32);r[1:3]=p[1:3];r[15]=0
            v.x.update({0x7026:0,0x502a:0x80,0x5029:0,0x5028:length,0x5340:1,0x3487:6 if bad else 7,
              0x7806:slot,0x780c:0,0x780d:(lane<<5)|0x1b,0x78e0:0,0x78e2:0,0x7036:0,0x7037:0,
              0x5082:255,0x78e5:0,0x7019:255,0x5056:128,0x4c43:0,0x50e5:1,0x50e6:8,0x50e2:0,0x4b0c:0x80,
              0x41e3+lane:3,0x41ea:3})
            v.x.update({0x5341+i:b for i,b in enumerate(p)})
            # The original code stages the 7900 packet; it does not fill the
            # 3000 slot here. That record is a separate explicit fixture.
            v.x.update({0x3000+32*slot+i:b for i,b in enumerate(r)})
            return r
        def fixture(slot,lane,kind,**kw):
            d={0x81:0x6f,0xa8:0x85,0xe8:3,0x34:3,0x47:0,0x44:8}
            d.update({0x4a+i:i^3 for i in range(8)})
            v=W2(code,x={0x3fae:31,0x3fad:31},d=d)
            v.setbit(0,1);v.setbit(0x0f,1)
            assert v.run(0xd600)==("ret",0xd612)
            return v,payload(v,slot,lane,kind,**kw)
        def ingress(v):
            rc=ref(v,lib.jm_w2_register_record)
            assert rc!=255
            execute(v,0x6a76,0xc044)
            assert 0x6595 in v.pcs and 0x9cdf in v.pcs
            compare(v,(0x22,0x24,0xa8,0xe8))
            assert v.x[0x4233]==rc
            counts["ingress"]+=1
            return rc
        def complete(v,r,kind,lane):
            assert v.bit(0x23)
            assert v.run(0xc044,stop=0x6a83)==("stop",0x6a83)
            assert v.get(0x81)==v.entry_sp
            # Hardware counter readbacks supplied, not inferred from writes.
            v.x.update({0x78e0:1,0x78e2:int(kind==1),0x502a:0,0x7026:1})
            assert ref(v,lib.jm_w2_queue_stage)==0
            execute(v,0x6a83);compare(v,(0x40,0x43,0x48,0x49,0x54,0x55,0x5c,0x5d,0x24))
            assert v.pair(0x54)==0x7b0d and v.pair(0x5c)==0x7710
            assert v.get(0x40)==lane and bytes(v.x[0x35d0+i] for i in range(32))==r
            counts["staged"]+=1
            for token in (0x7b0d,0x8aae,0x48ea,0x5db6,0xdf45):
                assert v.pair(0x54)==token
                v.foreground()
            assert v.pair(0x5c)==0xa58d
            v.x[0x7026]=0 # explicit status aperture no longer busy
            v.foreground()
            assert v.pair(0x5c)==0xb974,(hex(v.pair(0x5c)),[(hex(k),hex(v.x.get(k,0))) for k in (0x7026,0x50e5,0x50e6,0x78e0,0x4b0c,0x502a)],v.pcs[-35:])
            assert bytes(v.x[0x4b10+i] for i in range(16))==bytes((3,0,r[1],r[2],0,0,0,0,0,0,0,0,0,0,0,0))
            counts["headers"]+=1
            # B974 actual later callback, no forced retirement token.
            v.x.update({0x7026:1,0x50e5:0,0x78e0:0,0x78e2:0})
            v.foreground();assert v.pair(0x5c)==0xb974 and v.bit(0x24)
            v.x[0x50e5]=1
            assert v.run(0x6a76,stop=0x6a83)==("stop",0x6a83)
            assert ref(v,lib.jm_w2_response_retire_prefix)==0
            execute(v,0x6a83);compare(v,(0x24,0x5c,0x5d))
            assert v.pair(0x5c)==0x551c and not v.bit(0x23) and not v.bit(0x24) and v.x[0x3fcf]==255
            counts["retired"]+=1
        for slot,lane,kind in product((0,7,31),(0,3,7),(0,1,2)):
            v,r=fixture(slot,lane,kind)
            assert ingress(v)==0
            assert 0x541d in v.pcs and 0x5511 in v.pcs and (0x54d0 in v.pcs)==(kind==1)
            assert v.x[0x3fcf]==slot and v.x[0x41e3+lane]==4
            counts["accepted"]+=1
            complete(v,r,kind,lane)
            # A second actual registration with a different tag/slot, after
            # local cleanup. Same CPU state, not reset/reconstructed callback.
            slot2=(slot+1)&31;lane2=(lane+1)&7
            r=payload(v,slot2,lane2,kind,tag=0x5678)
            assert ingress(v)==0 and v.x[0x3fcf]==slot2
            counts["accepted"]+=1
            complete(v,r,kind,lane2);counts["repeat_sessions"]+=1
        for kind,n,tag,field,count,ready in (
            (3,32,0x1234,0,0,1),(7,32,0x1234,0,0,1),(1,31,0x1234,0,0,1),
            (1,32,0x1234,4,0,1),(1,32,0x1234,0,32,1),(1,32,0x1234,0,33,1),(1,32,0x1234,0,31,0),
            (1,32,0x1234,0,31,1),(1,3,0x1234,0,0,1),(1,32,0,0,0,1),
            (1,32,0xfff1,0,0,1)):
            v,r=fixture(31,7,kind,length=n,tag=tag)
            v.x.update({0x5346:field,0x78e0:count,0x50e5:ready})
            rc=ingress(v)
            if rc:counts["rejected"]+=1;assert not v.bit(0x23)
            elif v.bit(0x23):counts["accepted"]+=1
            else:counts["ignored"]+=1
        # Fallback lane is 3487+1, not physical port mapping.
        for slot,kind in product((0,31),(0,1,2)):
            v,r=fixture(slot,2,kind,bad=1)
            assert ingress(v)==0 and v.x[0x3518]==7 and v.x[0x780d]>>5==7
            counts["accepted"]+=1
        # D7AC rejects immediate staging when another flag is active, but
        # still publishes the new slot. Never overwrite the active record.
        for flag in (0x20,0x21,0x23,0x24):
            v,r=fixture(31,7,1);v.setbit(flag,1);v.x[0x3fcf]=5
            assert ingress(v)==0 and v.x[0x3fcf]==5 and v.x[0x3fce]==31
            counts["busy_registered"]+=1
        # Standalone B974 bounded paths, both bit00 modes, independent ready,
        # direction, pending count and repeat-poll prefix.
        for mode,ready,di,pending,poll in product((0,1),(0,1),(0,1),(0,1),(0,1)):
            v=W2(code,x={0x78e0:pending,0x50e2:poll,0x50e5:ready,0x006b:ready<<7,0x502f:0x25,0x3fcf:5},d={0x81:0x6f,0xa8:0x85,0x5c:0xb9,0x5d:0x74})
            for b,val in ((0,mode),(2,di),(0x23,1),(0x24,1),(0x26,1)):v.setbit(b,val)
            rc=ref(v,lib.jm_w2_response_retire_prefix)
            execute(v,0xb974,0xb9a1 if rc==2 else None)
            compare(v,(0x24,0x5c,0x5d))
            if rc==1:counts["retire_wait"]+=1;assert v.pair(0x5c)==0xb974,(hex(v.pair(0x5c)),[(hex(k),hex(v.x.get(k,0))) for k in (0x7026,0x50e5,0x50e6,0x78e0,0x4b0c,0x502a)],v.pcs[-35:])
            elif rc==2:
                counts["retire_poll"]+=1
                try:v.run(0xb9a1,limit=60)
                except ValueError as ex:assert str(ex).startswith("limit ")
                else:raise AssertionError("unbounded poll returned")
            else:counts["retired"]+=1
        out={"baseline_sha256":BASE,**counts,"scope":"original C041/6595/9CDF/541D/54D0 and 551C/TUR/A58D/B974; explicit independent slot, readbacks and ready; local retirement, no physical USB/ATA transfer or port ownership proof"}
        a.output.write_text(json.dumps(out,sort_keys=True,indent=2)+"\n");print(json.dumps(out,sort_keys=True))
if __name__=="__main__":main()
