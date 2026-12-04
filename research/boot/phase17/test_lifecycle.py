#!/usr/bin/env python3
"""Differential host projections against original W2 instructions, no hardware."""
import argparse, collections, ctypes as ct, hashlib, itertools, json, subprocess, sys, tempfile
from pathlib import Path

def main(root,baseline,out):
    root=root.resolve();out.mkdir(parents=True,exist_ok=True);here=Path(__file__).resolve().parent
    for d in ('phase14','phase8','phase7','phase5/completion','phase5','phase4','phase3','phase2','research/tools'):
        sys.path.insert(0,str(root/d))
    from lifecycle import VM
    from test_lift import R,W,TraceList
    from vendor_compare import load_image,BASELINE
    raw=load_image(baseline);assert hashlib.sha256(raw).hexdigest()==BASELINE
    c=raw[0x10000:0x10000+0xdf65];assert c==raw[0x30000:0x30000+0xdf65]
    class Bus(ct.Structure):_fields_=[('ctx',ct.c_void_p),('read',R),('write',W)]
    class Completion(ct.Structure):_fields_=[(x,ct.c_uint8) for x in ('lun','state','err','state46','f14','f11','f16','hi','lo')]
    class Fis(ct.Structure):_fields_=[(x,ct.c_uint8) for x in ('flag','hi','lo')]
    class IRQ(ct.Structure):_fields_=[(x,ct.c_uint8) for x in ('ie','e8','guard','saved0','savedea','saved6f')]
    u8=ct.c_uint8;counts=collections.Counter();negative=0
    def bus(mem,fail=0):
        x=dict(mem);tr=[]
        @R
        def rd(_,a,p):
            tr.append(('R',a))
            if len(tr)==fail:return 1
            p[0]=x.get(a,0);return 0
        @W
        def wr(_,a,v):
            tr.append(('W',(a,v)))
            if len(tr)==fail:return 1
            x[a]=v;return 0
        return Bus(None,rd,wr),tr,x
    def vm(mem,d=None,bits=None):
        v=VM(c,mem,d,bits);tr=[];v.reads=TraceList('R',tr);v.writes=TraceList('W',tr);return v,tr
    with tempfile.TemporaryDirectory() as td:
        lib=Path(td)/'lifecycle.so'
        subprocess.run(['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-pedantic','-fPIC','-shared','-I'+str(root/'phase15/project/include'),'-I'+str(root/'phase16/project/include'),'-I'+str(here/'project/include'),str(here/'project/src/jm_lifecycle.c'),str(here/'project/src/jm_status_code.c'),str(root/'phase16/project/src/jm_transport.c'),'-o',str(lib)],check=True)
        dll=ct.CDLL(str(lib))
        def fn(n,args):
            f=getattr(dll,n);f.argtypes=args;f.restype=ct.c_int;return f
        bp=ct.POINTER(Bus)
        mp=fn('jm_w2_map_status',[bp,ct.POINTER(Completion),u8,u8,u8]);book=fn('jm_w2_completion_bookkeeping',[bp,ct.POINTER(Completion)])
        first=fn('jm_w2_first_event_byte',[bp,ct.POINTER(u8)]);gate=fn('jm_w2_fis_gate',[bp,ct.POINTER(Fis)]);release=fn('jm_w2_release_guarded',[bp,ct.POINTER(IRQ),u8])
        pure=dll.jm_w2_status_code;pure.argtypes=[u8,u8,u8];pure.restype=u8
        # All status/error/direction combinations. LUN includes invalid 15..255;
        # initial flag 42 includes nonzero cases. Verify each local projection separately.
        for status,error,direction in itertools.product(range(256),range(256),(0,1)):
            lun=(status^error);flag=(0,1,255)[(status+error+direction)%3]
            s=Completion(lun,0x99,flag,0x0b,1,1,1,0x12,0x34)
            mem={0x3488+lun:0x55,0x3456:0x66,0x3508:0x77}
            v,tr=vm(mem,{7:status,5:error,0x40:lun,0x41:s.state,0x42:flag,0x46:s.state46,0x54:s.hi,0x55:s.lo},{2:direction,0x14:1,0x11:1,0x16:1})
            b,actual,x=bus(mem)
            assert v.run(0xa178)==('ret',0xa1d0)
            # Call to CCAC is recorded even if the invalid LUN suppresses the write.
            codes=[r for _,target,r in v.calls if target==0xccac]
            assert pure(status,error,direction)==(codes[0] if codes else 0)
            assert mp(ct.byref(b),ct.byref(s),status,error,direction)==0
            assert actual==tr and x==v.x and (s.state,s.err)==(v.get(0x41),v.get(0x42)),(status,error,direction,lun)
            assert v.run(0xd16b)==('ret',0xd182)
            assert book(ct.byref(b),ct.byref(s))==0
            assert actual==tr and x==v.x
            assert list(bytes(s))==[v.get(i) for i in (0x40,0x41,0x42,0x46)]+[v.bit(i) for i in (0x14,0x11,0x16)]+[v.get(i) for i in (0x54,0x55)]
            counts['A178_CCAC_D16B']+=1
        for vals in itertools.product((0,1,128,255),repeat=4):
            mem={0x4b00+i:v for i,v in enumerate(vals)};v,tr=vm(mem);v.run(0xc685)
            b,a,x=bus(mem);i=u8(0x55);assert first(ct.byref(b),ct.byref(i))==0 and i.value==v.r(7) and a==tr and x==v.x;counts['C685']+=1
        for fis,flag,timer,old in itertools.product(range(256),(0,1),(0,1),(0,0x55,255)):
            mem={0x6313:fis,0x7e19:timer,0x3415:old,0x4c06:0xaa};v,tr=vm(mem,{0x6c:0x11,0x6d:0x22},{0x7c:flag});v.run(0xb781)
            b,a,x=bus(mem);s=Fis(flag,0x11,0x22);assert gate(ct.byref(b),ct.byref(s))==0 and a==tr and x==v.x and (s.hi,s.lo)==(v.get(0x6c),v.get(0x6d));counts['B781']+=1
        for i,state,mask,shadow,ea in itertools.product(range(32),(0,1,2,3,255),(0,1,0x55,0xaa,255),(0,1,255),(0,1)):
            p=0x3fe3+8*i;mem={0x4b00+i//8:mask}|{p+j:v for j,v in enumerate((state,0x12,0x34,0x56,shadow,7,8,9))}|{p+0x100+j:v for j,v in enumerate((1,0x98,0x76,0x54,0,3,2,1))}
            ie=0x27|(ea<<7);v,tr=vm(mem,{6:p>>8,7:p&255,0xe0:p>>8,0x35:i,0xa8:ie});assert v.run(0x77e0,stop=0x7855)==('stop',0x7855)
            b,a,x=bus(mem);s=IRQ(ie,0x5c,0,0,0,0)
            assert release(ct.byref(b),ct.byref(s),i)==0 and a==tr and x==v.x and s.ie==v.get(0xa8),(i,state,mask,shadow,ea,a,tr)
            counts['77E0']+=1
        # Inject each possible bus access failure into successful paths. No extra access allowed.
        fixtures=[(mp,lambda:Completion(0,0,0,0,0,0,0,0,0),(0x80,0,0),{}),(book,lambda:Completion(0,0,0,1,1,1,1,0,0),(),{}),(first,lambda:u8(0x55),(),{}),(gate,lambda:Fis(0,1,2),(),{}),(release,lambda:IRQ(0x80,0,0,0,0,0),(0,),{0x3fe3:3,0x3fe7:1})]
        for f,new,args,mem in fixtures:
            b,a,x=bus(mem);s=new();assert f(ct.byref(b),ct.byref(s),*args)==0
            for fail in range(1,len(a)+1):
                b,t,x=bus(mem,fail);s=new();assert f(ct.byref(b),ct.byref(s),*args)==-1 and len(t)==fail
                if f==first:assert s.value==0x55
                negative+=1
            s=new();assert f(None,ct.byref(s),*args)==-2;negative+=1
        b,a,x=bus({});s=IRQ();assert release(ct.byref(b),ct.byref(s),32)==-2 and not a;negative+=1
    report={'baseline':BASELINE,'cases':dict(counts),'total_cases':sum(counts.values()),'negative_cases':negative,'scope':'host C vs original W2 bounded VM, ordered XDATA, projected software state; no hardware completion or IRQ races'}
    (out/'lifecycle_tests.json').write_text(json.dumps(report,indent=2,sort_keys=True)+'\n');print(json.dumps(report,indent=2))
if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('root',type=Path);p.add_argument('baseline',type=Path);p.add_argument('out',type=Path);a=p.parse_args();main(a.root,a.baseline,a.out)
