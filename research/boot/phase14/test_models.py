#!/usr/bin/env python3
"""Compile independent C projections and compare ordered MOVX effects against
previous bounded original-instruction VM. No hardware backend, no flash output."""
import argparse,ctypes as ct,hashlib,itertools,json,os,subprocess,tempfile,sys
from pathlib import Path

def main():
 p=argparse.ArgumentParser();p.add_argument('root',type=Path);p.add_argument('baseline',type=Path);p.add_argument('out',type=Path);a=p.parse_args();a.root=a.root.resolve();a.out.mkdir(parents=True,exist_ok=True)
 for d in ('phase10','phase3','phase2','research/tools'):sys.path.insert(0,str(a.root/d))
 from vm_w1 import VM
 from phase3_checks import get_banks
 from vendor_compare import load_image,BASELINE
 raw=load_image(a.baseline);assert hashlib.sha256(raw).hexdigest()==BASELINE
 B=get_banks(raw);source=Path(__file__).resolve().parent
 R=ct.CFUNCTYPE(ct.c_uint8,ct.c_void_p,ct.c_uint16);W=ct.CFUNCTYPE(None,ct.c_void_p,ct.c_uint16,ct.c_uint8)
 class Bus(ct.Structure):_fields_=[('ctx',ct.c_void_p),('read',R),('write',W)]
 counts={};detail={}
 with tempfile.TemporaryDirectory() as t:
  lib=Path(t)/'models.so';cmd=['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-pedantic','-fPIC','-shared',str(source/'w1_models.c'),'-o',str(lib)];subprocess.run(cmd,check=True)
  dll=ct.CDLL(str(lib));dll.w1_effect.argtypes=[ct.POINTER(Bus),ct.c_uint,ct.c_uint16,ct.c_uint8];dll.w1_effect.restype=ct.c_int;dll.w1_pointer.argtypes=[ct.c_uint,ct.c_uint16,ct.c_uint8,ct.POINTER(ct.c_uint16)];dll.w1_pointer.restype=ct.c_int
  def effect(bank,entry,x,d=None,sel=0,stop=None,readback=None):
   vm=VM(B[bank],x,d or {});original_trace=[]
   class Readback(dict):
    def get(self,k,default=None):return readback[k] if readback is not None and k in readback else super().get(k,default)
   vm.x=Readback(vm.x)
   class TraceList(list):
    def __init__(self,kind):super().__init__();self.kind=kind
    def append(self,value):super().append(value);original_trace.append((self.kind,value))
   vm.reads=TraceList("R");vm.writes=TraceList("W");end=vm.run(entry,stop=stop);assert end[0]==('stop' if stop else 'ret'),(bank,entry,end)
   mem=Readback(x);writes=[];reads=[];model_trace=[]
   @R
   def read(_,addr):reads.append(addr);model_trace.append(("R",addr));return mem.get(addr,0)
   @W
   def write(_,addr,val):writes.append((addr,val));model_trace.append(("W",(addr,val)));mem[addr]=val
   bus=Bus(None,read,write);assert dll.w1_effect(ct.byref(bus),bank,entry,sel)==0
   assert writes==vm.writes,(bank,hex(entry),x,d,vm.writes,writes)
   # Some original routines may perform redundant reads; verify them too, and expose any difference.
   key=f'b{bank}:{entry:04X}';counts[key]=counts.get(key,0)+1
   if model_trace!=original_trace:detail[key]=detail.get(key,0)+1
   assert model_trace==original_trace,(bank,hex(entry),original_trace,model_trace)
  for x,y in itertools.product(range(256),repeat=2):
   effect(0,0x9cbf,{0xfcd8:x},{0xa6:y},y,0x9ccb)
   effect(0,0xad5d,{0xe78a:x},{0xa6:y},y)
  for x in range(256):
   effect(0,0xad75,{0xe791:x});effect(0,0xad93,{0xfa0f:x});effect(1,0x279d,{0xfa0e:x});effect(1,0x14c3,{0xf787:x})
   for v,w in [(0,0),(0,1),(1,0),(255,255)]:
    effect(0,0xa480,{0xf19f:x,0xf211:v,0xf311:w})
    effect(1,0x2450,{0xf011:x,0xf111:w})
   shadow={0xfcd0+i:(x+37*i)&255 for i in range(5)}
   for e6 in (0,1,2,3,255):effect(0,0xa009,shadow,{0xe6:e6},e6)
   # Force a different readback from the value just written; this is a synthetic
   # peripheral behavior, not a claim that the device actually does this.
   for e6 in (2,3):effect(0,0xa009,shadow,{0xe6:e6},e6,readback={0xec88+e6-2:x})
   effect(1,0x22e1,shadow);effect(1,0x1b5a,{0xfb20:0,**{p:(x+i*37)&255 for i,p in enumerate((0xfa12,0xfa02,0xfa0a,0xfa0b,0xfa10))}})
  for bank,entry,reg in [(0,0x1a19,0x45),(0,0x1a0b,0x96),(0,0x5801,0x96),(0,0x1ac5,0x45),(0,0x1a8a,0x45),(0,0x1e35,0x97),(1,0x14b7,0x3f),(1,0x140c,0x96)]:
   for i in range(256):
    v=VM(B[bank],d={reg:i});assert v.run(entry)[0]=='ret';res=ct.c_uint16();assert dll.w1_pointer(bank,entry,i,ct.byref(res))==0
    assert v.dp==res.value,(bank,hex(entry),i,hex(v.dp),hex(res.value));key=f'b{bank}:{entry:04X} pointer';counts[key]=counts.get(key,0)+1
  assert dll.w1_effect(None,0,0xa480,0)==-1
  assert dll.w1_pointer(0,0xffff,0,ct.byref(ct.c_uint16()))==-1
 result={'baseline':BASELINE,'compiler':subprocess.check_output(['gcc','--version'],text=True).splitlines()[0],'ordered_write_or_pointer_cases':counts,'total':sum(counts.values()),'read_trace_differences_by_fragment':detail,'scope':'host C projections only, not CPU state/flags or hardware equivalence','hardware_validation':False}
 (a.out/'model_tests.json').write_text(json.dumps(result,indent=2,sort_keys=True)+'\n');print(json.dumps(result,indent=2))
if __name__=='__main__':main()
