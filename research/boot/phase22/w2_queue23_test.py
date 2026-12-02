#!/usr/bin/env python3
"""Actual W2 queue publish, record staging, foreground dispatch and TUR.
Synthetic logical aperture, no USB wire ingress, no physical DMA."""
import argparse,ctypes as C,hashlib,json,subprocess,tempfile
from pathlib import Path
from itertools import product
from audit import load
from completion23_test import Machine,ns,BASE,ZIP
from raid_ingress22_test import ADAPTER
# Reuse the pinned bounded stack VM, adding only MOV A,@Ri needed at 55E1.
# W2 bit-addressable RAM aliases direct bytes in this local replay.
from completion23_test import s as source
anchor="            elif op==0xe5:self.a=self.get(b())"
assert source.count(anchor)==1
source=source.replace(anchor,anchor+"\n            elif op in (0xe6,0xe7):self.a=self.get(self.r(op-0xe6))")
space={};exec(compile(source,"<w2-stack-fragment>", "exec"),space)
class W2(Machine):
    run=space["VM"].run
    def __init__(self,*args,scan_slot=None,**kw):
        super().__init__(*args,**kw)
        if scan_slot is not None:
            class Aperture(dict):
                def get(self,k,default=0):
                    if k==0x780c:return 0x21 if super().get(0x7806)==scan_slot else 0
                    if k==0x780d:return 0
                    return super().get(k,default)
            self.x=Aperture(self.x)
    def bit(self,k):
        if k<128:return (self.get(0x20+(k>>3))>>(k&7))&1
        return super().bit(k)
    def setbit(self,k,v):
        if k<128:
            a=0x20+(k>>3);self.put(a,(self.get(a)&~(1<<(k&7)))|((v&1)<<(k&7)))
        else:super().setbit(k,v)
    def foreground(self):
        self.pcs=[];self.writes=[];self.reads=[]
        assert self.run(0x6a76)==("ret",0x6b43)
        assert self.get(0x81)==self.entry_sp
    def pair(self,a):return self.get(a)*256+self.get(a+1)
def main():
    p=argparse.ArgumentParser();p.add_argument("baseline",type=Path);p.add_argument("output",type=Path);a=p.parse_args()
    assert hashlib.sha256(a.baseline.read_bytes()).hexdigest()==ZIP
    raw=load(a.baseline);assert len(raw)==524288 and hashlib.sha256(raw).hexdigest()==BASE
    code=raw[0x10000:0x1df65];assert code==raw[0x30000:0x3df65]
    assert code[0xde75:0xde7d]==bytes(1<<i for i in range(8))
    root=Path(__file__).resolve().parent
    with tempfile.TemporaryDirectory() as td:
        td=Path(td);adapter=td/"adapter.c";adapter.write_text(ADAPTER.replace("uint8_t jm_xread(uint16_t a){","uint8_t scan_on,scan_slot;\nuint8_t jm_xread(uint16_t a){\n    if(scan_on && a==0x780c)return xm[0x7806]==scan_slot?0x21:0;\n    if(scan_on && a==0x780d)return 0;"));so=td/"ref.so"
        subprocess.run(["gcc","-std=c11","-O2","-Wall","-Wextra","-Werror","-pedantic","-shared","-fPIC","-I",str(root),str(root/"jm_w2_queue23.c"),str(adapter),"-o",str(so)],check=True)
        lib=C.CDLL(str(so));u8=C.c_uint8;u16=C.c_uint16
        for name,args in (("jm_w2_queue_publish",[u8]),("jm_w2_queue_stage",[]),("jm_w2_tur_step",[]),("jm_w2_queue_rescan",[]),("jm_w2_rw_prepare",[]),("jm_w2_rw_validate",[]),("jm_w2_rw_descriptor",[]),("jm_w2_rw_finish",[])):
            f=getattr(lib,name);f.argtypes=args;f.restype=u8
        xm=(u8*65536).in_dll(lib,"xm");direct=(u8*256).in_dll(lib,"direct")
        wa=(u16*2048).in_dll(lib,"wa");wv=(u8*2048).in_dll(lib,"wv");wn=C.c_uint.in_dll(lib,"wn")
        scan_on=u8.in_dll(lib,"scan_on");scan_slot=u8.in_dll(lib,"scan_slot")
        counts=dict(rw_wait=0,rw_finish=0,rw_error_boundary=0,rw_valid=0,rw_zero=0,descriptor=0,rescan=0,rw_prepare=0,publish=0,staging=0,stage_rejected=0,foreground=0,tur=0,status=0,status_wait=0,write_count=0,wraps=0,steps=0)
        def ref(v,name,*args):
            C.memset(xm,0,65536);C.memset(direct,0,256);wn.value=0
            for k,val in v.x.items():xm[k]=val
            for k,val in v.d.items():direct[k]=val
            return getattr(lib,name)(*args)
        def compare(v,regs):
            expected=[(wa[i],wv[i]) for i in range(wn.value)]
            assert v.writes==expected,(v.pcs,v.writes,expected)
            assert all(xm[k]==val for k,val in v.x.items())
            for k in regs:assert v.get(k)==direct[k],(hex(k),v.get(k),direct[k])
            counts["write_count"]+=wn.value;counts["steps"]+=len(v.pcs)-1
        def call(v,entry,stop=None):
            v.pcs=[];v.writes=[];v.reads=[]
            result=v.run(entry,stop=stop)
            assert result[0]==("stop" if stop else "ret"),result
        def fixture(slot,cursor,lane,flag,mode,state,invalid):
            rec=bytearray((slot+7*i)&255 for i in range(32))
            rec[15]=0;rec[20]=invalid
            x={0x78e2:0,0x3fae:cursor,0x3fad:cursor,0x3faf+cursor:255,0x78e0:1,0x780c:0x21|flag,0x780d:lane<<5,0x78e5:0,
              0x41f3+2*slot:slot,0x41f4+2*slot:lane,0x41f2:0x40,0x7019:0xff,0x5056:0x80,0x5082:0xff,
              0x006b:0x80,0x007b:1,0x50e5:1,0x50e6:8,0x4b0c:0xff,0x0082:0xff,0x41e3+lane:0x55}
            x.update({0x3000+32*slot+i:b for i,b in enumerate(rec)})
            d={0x81:0x6f,0xa8:0x80,0x34:state,0x58:0xdf,0x59:0x58,0x5c:0x55,0x5d:0x1c,0x44:8}
            d.update({0x4a+i:i^3 for i in range(8)})
            v=W2(code,x=x,d=d);v.setbit(0x23,1);v.setbit(0x0f,1);v.setbit(0,mode)
            return v,rec
        for slot,cursor,lane,flag in product(range(32),(0,31),range(8),(0,16)):
            v,rec=fixture(slot,cursor,lane,flag,0,3,0)
            v.setr(7,slot);assert ref(v,"jm_w2_queue_publish",slot)==0
            call(v,0xb7ba);compare(v,());counts["publish"]+=1
            assert v.x[0x3fae]==(cursor+1)&31 and v.x[0x3faf+cursor]==slot
            # 40 is a software command, not proven readback. Explicit device
            # observation allows the consumer to see one pending record.
            v.x[0x78e2]=1
            assert ref(v,"jm_w2_queue_stage")==0
            v.foreground();compare(v,(0x40,0x43,0x48,0x49,0x41,0x42,0x54,0x55,0x5c,0x5d,0x20,0x21,0x22,0x24))
            assert v.x[0x3fad]==(cursor+1)&31 and v.x[0x3faf+cursor]==255
            assert bytes(v.x[0x35d0+i] for i in range(32))==rec
            counts["staging"]+=1;counts["foreground"]+=1;counts["wraps"]+=int(cursor==31)
        # Reconstruct the complete local TUR path, with actual foreground
        # continuation dispatch and original 5A93 inline switch.
        for mode,state,invalid,lane,wait in product((0,1),(2,3,4),(0,1),(0,7),(0,1)):
            v,rec=fixture(31,31,lane,0,mode,state,invalid)
            v.setr(7,31);call(v,0xb7ba);v.x[0x78e2]=1;v.foreground()
            for token in (0x7b0d,0x8aae,0x48ea,0x5db6,0xdf45):
                assert v.pair(0x54)==token
                assert ref(v,"jm_w2_tur_step")==0
                v.foreground();compare(v,(0x41,0x42,0x46,0x54,0x55,0x5c,0x5d,0x20,0x21,0x22))
                counts["foreground"]+=1
            assert v.pair(0x5c)==0xa58d
            status=int(invalid!=0 or state!=3)
            assert v.get(0x42)==status
            if wait:
                v.x[0x50e5 if mode else 0x006b]=0
                v.foreground();assert v.pair(0x5c)==0xa58d and not v.writes
                v.x[0x50e5 if mode else 0x006b]=1 if mode else 0x80
                counts["status_wait"]+=1;counts["foreground"]+=1
            # Stop before nonzero sense serialization (separate DIAG work).
            if status:
                counts["tur"]+=1;continue
            v.foreground()
            assert v.pair(0x5c)==0xb974
            header=bytes((3,0,rec[1],rec[2],0,0,0,0,0,0,0,0,0,0,0,0))
            assert bytes(v.x[0x4b10+i] for i in range(16))==header
            if not mode:assert bytes(v.x[0x1480+i] for i in range(16))==header
            else:assert v.x[0x7026]==2 and v.x[0x7028]==16
            counts["status"]+=1;counts["foreground"]+=1;counts["tur"]+=1
        # Actual original caller 53C7 from scan 531A. Single pending slot;
        # use selector-specific observations instead of a flat 780C.
        for slot in range(32):
            v=W2(code,x={0x78e0:1},d={0x81:0x6f},scan_slot=slot)
            v.setr(7,0);scan_on.value=1;scan_slot.value=slot
            assert ref(v,"jm_w2_queue_rescan")==0
            call(v,0x531a);compare(v,());scan_on.value=0
            assert 0x53c7 in v.pcs and 0xb7ba in v.pcs and v.x[0x3faf]==slot
            counts["rescan"]+=1
        # The real 7B0D path normalizes READ/WRITE6/10/16, presents fields
        # to 70B0..B8, polls the observed ready bit, then selects the
        # 7779 validation path. No ATA transfer or completion asserted.
        for op,lane,seed in product((8,10,0x28,0x2a,0x88,0x8a),(0,7),(0,1,255)):
            v,rec=fixture(3,31,lane,0,1,3,0)
            v.x[0x3000+32*3+15]=op
            for i in range(16,31):v.x[0x3000+32*3+i]=(seed+2*i)&255
            v.x[0x3000+32*3+16]&=0xfe
            v.x[0x41f3+6]=0x40 if op in (8,0x28,0x88) else 0x80
            v.x[0x41f4+6]=0;v.x[0x70b7]=1
            v.x[0x4c9a+120*lane]=9
            for i in range(6):v.x[0x70c0+i]=seed^i
            v.setr(7,3);call(v,0xb7ba);v.x[0x78e2]=1;v.foreground()
            assert ref(v,"jm_w2_rw_prepare")==0
            call(v,0x6a76,0x7779)
            compare(v,(0x41,0x42,0x46,0x54,0x55,0x20,0x21,0x22))
            assert 0xbe9f in v.pcs and 0x5aec in v.pcs
            assert v.get(0x41) in (14,15)
            counts["rw_prepare"]+=1
            # Retain actual foreground stack at the 7779 breakpoint.
            # Nonzero observed length permits both transport paths; zero
            # explicitly routes to local error staging, not success.
            v.setbit(0,int(seed==1))
            for i in range(4):v.x[0x7060+i]=seed if i==3 else 0
            assert ref(v,"jm_w2_rw_validate")==0
            call(v,0x7779);compare(v,(0x41,0x42,0x5c,0x5d,0x20))
            assert v.get(0x81)==v.entry_sp
            if not seed:
                assert v.pair(0x5c)==0xa58d and v.get(0x42)==1
                counts["rw_zero"]+=1;continue
            counts["rw_valid"]+=1
            if not v.bit(0):
                v.foreground();assert v.pair(0x5c)==0x9530
                v.x[0x006b]=0x80
            v.foreground();assert v.pair(0x5c)==0x673b
            v.d[0xe8]=3
            assert ref(v,"jm_w2_rw_descriptor")==0
            v.foreground();compare(v,(0x5c,0x5d,0x21,0x6f,0xa8,0xe8))
            assert v.pair(0x5c)==0xabd3 and v.x[0x6313]==0x27
            assert v.x[0x6302]==v.x[0x3440] in (0x25,0x35)
            counts["descriptor"]+=1
            v.setbit(0x7b,1);v.x[0x7098]=0
            assert ref(v,"jm_w2_rw_finish")==1
            v.foreground();compare(v,(0x5c,0x5d,0x42))
            assert v.pair(0x5c)==0xabd3
            counts["rw_wait"]+=1
            v.x[0x7098]=1
            if seed==255:
                v.x[0x7096]=0x51
                assert ref(v,"jm_w2_rw_finish")==2
                call(v,0x6a76,0xabff);compare(v,(0x5c,0x5d,0x42))
                assert v.pair(0x5c)==0xabd3
                counts["rw_error_boundary"]+=1
            else:
                v.x[0x7096]=0x40
                assert ref(v,"jm_w2_rw_finish")==0
                v.foreground();compare(v,(0x5c,0x5d,0x42))
                assert v.pair(0x5c)==0xa58d and v.get(0x42)==0
                counts["rw_finish"]+=1
        for ready in (32,255):
            v=W2(code,x={0x78e2:ready,0x3fae:31},d={0x81:0x6f});v.setr(7,9)
            assert ref(v,"jm_w2_queue_publish",9)==1
            call(v,0xb7ba,0xd6a7);compare(v,());counts["stage_rejected"]+=1
        out={"baseline_sha256":BASE,**counts,"scope":"W2 both identical CODE views; original queue producer and actual foreground consumer including C65E; TUR local status staging; READ/WRITE6/10/16 logical descriptor and observed completion gate, error recovery boundary; explicit readiness, no physical USB/SATA/DMA"}
        a.output.write_text(json.dumps(out,sort_keys=True,indent=2)+"\n");print(json.dumps(out,sort_keys=True))
if __name__=="__main__":main()
