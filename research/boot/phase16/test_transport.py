#!/usr/bin/env python3
"""Independent host C projections vs the original W2 VM, ordered XDATA trace.
No device operations. Nested guard behavior is preserved, not certified safe."""
import argparse,collections,ctypes as ct,hashlib,itertools,json,subprocess,sys,tempfile
from pathlib import Path

def main(root,baseline,out):
 root=root.resolve();out.mkdir(parents=True,exist_ok=True);here=Path(__file__).resolve().parent
 for d in ('phase14','phase7','phase5/completion','phase5','phase4','phase3','phase2','research/tools'):sys.path.insert(0,str(root/d))
 from transport import VM
 from test_lift import R,W,TraceList
 from vendor_compare import load_image,BASELINE
 raw=load_image(baseline);assert hashlib.sha256(raw).hexdigest()==BASELINE;c=raw[0x10000:0x10000+0xdf65]
 class Bus(ct.Structure):_fields_=[('ctx',ct.c_void_p),('read',R),('write',W)]
 class State(ct.Structure):_fields_=[(x,ct.c_uint8) for x in ('ie','e8','guard','saved0','savedea','saved6f')]
 counts=collections.Counter();negative=0
 with tempfile.TemporaryDirectory() as td:
  lib=Path(td)/'transport.so';subprocess.run(['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-pedantic','-fPIC','-shared','-I'+str(root/'phase15/project/include'),'-I'+str(here/'project/include'),str(here/'project/src/jm_transport.c'),'-o',str(lib)],check=True);dll=ct.CDLL(str(lib))
  funcs={0xc27d:dll.jm_w2_fis_stage,0xcc8e:dll.jm_w2_fis_snapshot,0xab00:dll.jm_w2_copy_xdata}
  for entry,f in funcs.items():f.argtypes=[ct.POINTER(Bus),ct.POINTER(State)]+([ct.c_uint16,ct.c_uint16,ct.c_uint8] if entry==0xab00 else []);f.restype=ct.c_int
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
  def compare(entry,mem,initial,args=()):
   s=State(*initial);d={0xa8:s.ie,0xe8:s.e8,0x6f:s.saved6f};bits={0xb:s.guard,0xa:s.saved0,9:s.savedea}
   if args:
    dst,src,n=args;d.update({3:n,4:dst>>8,5:dst&255,6:src>>8,7:src&255})
   v=VM(c,mem,d,bits);trace=[];v.reads=TraceList('R',trace);v.writes=TraceList('W',trace);assert v.run(entry)[0]=='ret'
   b,tr,x=bus(mem);assert funcs[entry](ct.byref(b),ct.byref(s),*args)==0
   assert tr==trace and x==v.x,(hex(entry),initial,args,tr,trace)
   assert list(bytes(s))==[v.get(0xa8),v.get(0xe8),v.bit(0xb),v.bit(0xa),v.bit(9),v.get(0x6f)],(hex(entry),initial,list(bytes(s)),v.d,v.bits)
   counts[f'{entry:04X}']+=1
  # Exhaust count, forward overlap, page and 16-bit wrap; preserve original streaming semantics.
  for n,ea,(dst,src) in itertools.product(range(256),(0,1),((0x53f0,0x31f0),(0x3101,0x3100),(0xfff8,0xfffc),(0x20ff,0xffff))):
   mem={(src+i)&65535:(i*29+n)&255 for i in range(n or 256)};compare(0xab00,mem,(0x27|(ea<<7),0xa5,0,1,1,0x5c),(dst,src,n))
  # All port byte values; both guarded/unguarded entry; every saved bit combination.
  for port,ea,ie0,gate,(saved0,savedea) in itertools.product(range(256),(0,1),(0,1),(0,1),itertools.product((0,1),repeat=2)):
   initial=(0x24|(ea<<7)|ie0,(port*7)&255,gate,saved0,savedea,(port*13+1)&255)
   mem={0x342c+i:(port+i*29)&255 for i in range(12)}|{0x3513:port};compare(0xc27d,mem,initial)
   mem={0x6300+i:(port+i*13)&255 for i in range(16)}|{0x6312:port,0x6313:0x34};compare(0xcc8e,mem,initial)
  for entry,args in ((0xab00,(0x2100,0x2000,12)),(0xc27d,()),(0xcc8e,())):
   b,tr,_=bus({});s=State(0x81,3,0,0,0,0);assert funcs[entry](ct.byref(b),ct.byref(s),*args)==0;length=len(tr)
   for fail in range(1,length+1):
    b,tr,_=bus({},fail);s=State(0x81,3,0,0,0,0);assert funcs[entry](ct.byref(b),ct.byref(s),*args)==-1 and len(tr)==fail;negative+=1
    assert s.ie&0x80==0
    if entry!=0xab00:assert s.guard==1
   assert funcs[entry](None,ct.byref(s),*args)==-2;negative+=1
 report={'baseline':BASELINE,'compiler':subprocess.check_output(['gcc','--version'],text=True).splitlines()[0],'cases':dict(counts),'total_cases':sum(counts.values()),'negative_cases':negative,'scope':'host C vs original VM ordered XDATA trace, projected guard/IE/E8 only; no silicon or actual completion'}
 (out/'transport_tests.json').write_text(json.dumps(report,indent=2,sort_keys=True)+'\n');print(report)
if __name__=='__main__':
 p=argparse.ArgumentParser();p.add_argument('root',type=Path);p.add_argument('baseline',type=Path);p.add_argument('out',type=Path);a=p.parse_args();main(a.root,a.baseline,a.out)
