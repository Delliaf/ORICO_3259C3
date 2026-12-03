#!/usr/bin/env python3
"""Integrated original W2 received records, deferred selection, RW and retire.
Readback samples explicitly supplied; no physical wire/DMA claim."""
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
        subprocess.run(["gcc","-std=c11","-O2","-Wall","-Wextra","-Werror","-pedantic","-shared","-fPIC","-I",str(root),*[str(root/n) for n in ("jm_w2_ingress23.c","jm_w2_queue23.c","jm_w2_pending23.c")],str(adapter),"-o",str(so)],check=True)
        lib=C.CDLL(str(so));u8=C.c_uint8;u16=C.c_uint16
        for n in ("register_record","queue_stage","rw_prepare","rw_validate","rw_descriptor","response_retire_prefix","pending_select"):
            f=getattr(lib,"jm_w2_"+n);f.argtypes=[];f.restype=u8
        xm=(u8*65536).in_dll(lib,"xm");direct=(u8*256).in_dll(lib,"direct")
        wa=(u16*2048).in_dll(lib,"wa");wv=(u8*2048).in_dll(lib,"wv");wn=C.c_uint.in_dll(lib,"wn")
        counts=dict(rw=0,descriptor=0,good=0,error=0,changed_good=0,zero=0,retired=0,deferred=0,second=0,guards=0,ordered_writes=0,compared_turns=0,ordered_status_reads=0,selector=0,selector_polls=0,registration_slot_writes=0)
        def ref(v,n):
            C.memset(xm,0,65536);C.memset(direct,0,256);wn.value=0
            for k,val in v.x.items():xm[k]=val
            for k,val in v.d.items():direct[k]=val
            return getattr(lib,"jm_w2_"+n)()
        def execute(v,entry,stop=None):
            v.pcs=[];v.writes=[];v.reads=[]
            result=v.run(entry,stop=stop)
            assert result[0]==("stop" if stop else "ret"),result
        def compare(v,regs):
            expected=list(zip(wa[:wn.value],wv[:wn.value]))
            assert v.writes==expected,(v.writes,expected)
            assert all(xm[k]==val for k,val in v.x.items())
            for k in regs:assert v.get(k)==direct[k],(hex(k),v.get(k),direct[k])
            counts["ordered_writes"]+=wn.value;counts["compared_turns"]+=1
        def fixture():
            d={0x81:0x6f,0xa8:0x85,0xe8:3,0x34:3,0x47:0,0x44:8}
            d.update({0x4a+i:i for i in range(8)})
            v=W2(code,x={0x3fae:31,0x3fad:31,0x78e0:0,0x78e2:0,0x78e1:0,0x50e5:1,0x50e6:8,0x50e2:0,0x5082:255,0x7019:255,0x5056:128,0x4c43:0},d=d)
            v.setbit(0,1);v.setbit(0x0f,1);v.setbit(0x7b,1)
            assert v.run(0xd600)==("ret",0xd612)
            return v
        def arrival(v,slot,lane,op,tag,existing=0):
            p=bytearray(31);p[1:4]=bytes((tag>>8,tag&255,1));p[8]=lane
            r=bytearray(32);r[1:3]=p[1:3];r[15]=op
            if op:
                r[16:31]=bytes(range(16,31));r[16]&=0xfe
            v.x.update({0x7026:0,0x502a:0x80,0x5029:0,0x5028:32,0x5340:1,0x3487:7,
              0x7806:slot,0x780c:0,0x780d:(lane<<5)|0x1b,0x78e0:existing,0x78e2:0,
              0x7036:0x40 if op in (8,0x28,0x88) else 0x80 if op else 0,0x7037:0,
              0x78e5:0,0x4b0c:0,0x4c9a+120*lane:9,0x70b7:1,
              **{0x70c0+i:i+1 for i in range(6)}})
            v.x.update({0x5341+i:b for i,b in enumerate(p)})
            # No software producer for this record claimed.
            v.x.update({0x3000+32*slot+i:b for i,b in enumerate(r)})
            return r
        def register(v):
            assert ref(v,"register_record")==0
            execute(v,0x6a76,0xc044);compare(v,(0x22,0x24,0xa8,0xe8))
            assert 0x54d0 in v.pcs
            assert not any(0x3000<=a<0x3400 for a,b in v.writes)
            counts["registration_slot_writes"]+=sum(0x3000<=a<0x3400 for a,b in v.writes)
            assert v.run(0xc044,stop=0x6a83)==("stop",0x6a83)
            assert v.get(0x81)==v.entry_sp
            v.x.update({0x502a:0,0x7026:1})
        def stage(v,slot,lane,r,pending):
            v.x.update({0x78e0:pending,0x78e2:1,0x7806:slot,0x780c:0x21,0x780d:lane<<5})
            assert ref(v,"queue_stage")==0
            execute(v,0x6a83);compare(v,(0x40,0x43,0x48,0x49,0x54,0x55,0x5c,0x5d,0x24))
            assert bytes(v.x[0x35d0+i] for i in range(32))==r and v.get(0x40)==lane
        def rw(v,op,scenario):
            assert v.run(0x6a76,stop=0x6a83)==("stop",0x6a83)
            assert ref(v,"rw_prepare")==0
            execute(v,0x6a83,0x7779);compare(v,(0x41,0x42,0x54,0x55,0x20,0x21,0x22))
            v.x.update({0x7060:0,0x7061:0,0x7062:0,0x7063:0 if scenario=="zero" else 8})
            assert ref(v,"rw_validate")==0
            execute(v,0x7779);compare(v,(0x41,0x42,0x5c,0x5d,0x20))
            if scenario=="zero":
                assert v.pair(0x5c)==0xa58d and v.get(0x42)==1;counts["zero"]+=1
                return 4
            v.foreground();assert v.pair(0x5c)==0x673b
            assert v.run(0x6a76,stop=0x6a83)==("stop",0x6a83)
            assert ref(v,"rw_descriptor")==0
            execute(v,0x6a83);compare(v,(0x5c,0x5d,0x21,0x6f,0xa8,0xe8))
            assert v.pair(0x5c)==0xabd3 and v.x[0x6313]==0x27
            counts["descriptor"]+=1
            v.x[0x7098]=0;v.foreground();assert v.pair(0x5c)==0xabd3
            # Device observations, explicitly not a completed DMA model.
            v.x[0x7098]=1
            if scenario=="good":
                v.x[0x7096]=0x40;v.foreground();assert v.pair(0x5c)==0xa58d
                counts["good"]+=1;return 0
            initial=0x41;later={"changed":0x40,"changed_error":0x80}.get(scenario,0x41)
            # Record the two actual reads; don't change the PC or status latch.
            class Samples(dict):
                def __init__(self,x):super().__init__(x);self.samples=[]
                def get(self,k,default=0):
                    if k==0x7096:
                        value=initial if not self.samples else later
                        self.samples.append(value);return value
                    return super().get(k,default)
            v.x=Samples(v.x);v.x[0x7097]=0x40
            v.foreground();assert v.pair(0x5c)==0xa58d
            assert v.x.samples==[initial,later] and v.reads.count(0x7096)==2
            assert 0xb085 in v.pcs and 0xa178 in v.pcs
            counts["ordered_status_reads"]+=2
            v.x=dict(v.x)
            if scenario=="changed":
                assert v.get(0x42)==0;counts["changed_good"]+=1;return 0
            assert v.get(0x42)==1;counts["error"]+=1
            return 0x2c if scenario=="changed_error" else 0x15 if v.bit(2) else 0x23
        def retire(v,r,slot,lane,error,pending):
            # A58D cannot run while 6387.bit0 or 7026.bit0 is set.
            # Supply separate observed readiness, including DMA engine idle.
            v.x.update({0x7026:0,0x6387:0,0x714c:0,0x50e5:1,0x50e6:8,0x781b:0x20,0x7806:slot,0x780d:lane<<5,0x780c:0x21})
            old=v.x.get(0x41e3+lane,0)
            v.foreground()
            assert v.pair(0x5c)==0xb974
            assert bytes(v.x[0x4b10+i] for i in range(16))==bytes((3,0,r[1],r[2],0,0,2 if error else 0,0,0,0,0,0,0,0,0,18 if error else 0))
            if error:
                at=0x5beb+((3*error)&255)
                assert [v.x[0x4b20+i] for i in (0,2,7,12,13)]==[0x70,code[at],0x0a,code[at+1],code[at+2]]
            assert v.x[0x41e3+lane]==(old-1)&255
            v.x.update({0x7026:1,0x50e5:0,0x78e0:pending,0x78e2:pending,0x502a:0})
            v.foreground();assert v.pair(0x5c)==0xb974
            v.x[0x50e5]=1
            assert v.run(0x6a76,stop=0x6a83)==("stop",0x6a83)
            assert ref(v,"response_retire_prefix")==0
            execute(v,0x6a83);compare(v,(0x24,0x5c,0x5d))
            assert v.pair(0x5c)==0x551c and not v.bit(0x23) and not v.bit(0x24) and v.bit(0x20)==bool(pending)
            counts["retired"]+=1
        for op,scenario in product((8,10,0x28,0x2a,0x88,0x8a),("good","error","changed","changed_error","zero")):
            v=fixture();r=arrival(v,31,3,op,0x1234)
            register(v);stage(v,31,3,r,1)
            error=rw(v,op,scenario);retire(v,r,31,3,error,0)
            counts["rw"]+=1
        # Two outstanding queued records, actual pending selection after
        # retirement. The selector result is an explicit observation.
        for first,second,lanes in product((0x28,0x2a),(0x28,0x2a),((0,7),(7,0))):
            lane1,lane2=lanes;v=fixture();r1=arrival(v,31,lane1,first,0x1234)
            register(v);stage(v,31,lane1,r1,1)
            # Original first callback accepts a new record while bit24 set.
            r2=arrival(v,0,lane2,second,0x5678,existing=1)
            register(v);assert v.x[0x3fcf]==31 and v.bit(0x24)
            assert v.x[0x3faf]==0 and v.x[0x3fae]==1
            assert bytes(v.x[0x35d0+i] for i in range(32))==r1
            # Separate hardware selector observation for first command.
            v.x.update({0x7806:31,0x780d:lane1<<5,0x780c:0x2d})
            error=rw(v,first,"good");retire(v,r1,31,lane1,error,1)
            v.x.update({0x7026:0,0x502a:0,0x78e0:1,0x78e1:0,0x78e2:1})
            assert v.run(0x6a76,stop=0x6a83)==("stop",0x6a83)
            assert v.pair(0x58)==0x5215
            assert v.run(0x6a83)==("ret",0x6b43)
            # At the 7818 selection, slot0/lane2 is observed. No inferred
            # 7818 side effect; C and original use the same observation.
            v.x.update({0x7806:0,0x780d:lane2<<5,0x780c:0x21})
            assert ref(v,"pending_select")==0
            execute(v,0x6a76,0x6a83);compare(v,(0x24,0x58,0x59))
            assert v.bit(0x23) and v.x[0x3fcf]==0
            counts["deferred"]+=1
            stage(v,0,lane2,r2,1)
            error=rw(v,second,"good");retire(v,r2,0,lane2,error,0)
            counts["second"]+=1
        for flag,busy in ((0x23,0),(0x24,0),(0,1)):
            v=fixture();v.x[0x7026]=busy
            if flag:v.setbit(flag,1)
            assert ref(v,"pending_select")==1
            execute(v,0x5215);compare(v,(0x24,0x58,0x59));counts["guards"]+=1
        # CE64 deferred index restoration (bit21) and equality of count
        # observations; independent initial fixtures, no physical selector claim.
        for saved,rank,equal in product((0,1),(0,31),(0,1)):
            v=fixture();v.x.update({0x7026:0,0x7806:7,0x4234:31,0x780d:(3<<5)|rank,0x780c:0x29,0x78e0:1,0x78e1:equal})
            v.setbit(0x20,1);v.setbit(0x21,saved)
            assert ref(v,"pending_select")==0
            execute(v,0x5215);compare(v,(0x24,0x58,0x59))
            assert v.x[0x7819]==(rank if saved else 0) and v.x[0x3fcf]==(31 if saved else 7)
            assert v.bit(0x23) and not v.bit(0x20) and not v.bit(0x21)
            counts["selector"]+=1
        # The real 5255 loop polls a hardware observation, not an iteration
        # count. Supply two busy samples then a clear; separately hold busy.
        for hold in (False,True):
            v=fixture();v.x.update({0x7026:0,0x7806:7,0x780d:0,0x780c:0x21,0x78e0:1});v.setbit(0x20,1)
            class Poll(dict):
                reads=0
                def get(self,k,default=0):
                    if k==0x7818:
                        self.reads+=1;return 5 if hold or self.reads<3 else 4
                    return super().get(k,default)
            v.x=Poll(v.x)
            if hold:
                try:v.run(0x5215,limit=90)
                except ValueError as ex:assert str(ex).startswith("limit ")
                else:raise AssertionError("selector poll returned")
                assert not v.bit(0x23) and v.x.reads>3
            else:
                execute(v,0x5215);assert v.x.reads==3 and v.bit(0x23)
            counts["selector_polls"]+=1
        out={"baseline_sha256":BASE,**counts,"scope":"received-record registration to original READ/WRITE descriptor and local response/retirement; two outstanding records with deferred selector; explicit readbacks, no physical DMA/USB/port proof"}
        a.output.write_text(json.dumps(out,sort_keys=True,indent=2)+"\n");print(json.dumps(out,sort_keys=True))
if __name__=="__main__":main()
