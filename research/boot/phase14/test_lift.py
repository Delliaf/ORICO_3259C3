#!/usr/bin/env python3
"""Compile both complete owner-local C control-flow translations and compare
selected original-instruction traces and inline dispatcher outcomes. Host only.
"""
import argparse,ctypes as ct,hashlib,itertools,json,subprocess,tempfile,sys,csv
from pathlib import Path
R=ct.CFUNCTYPE(ct.c_int,ct.c_void_p,ct.c_uint16,ct.POINTER(ct.c_uint8))
W=ct.CFUNCTYPE(ct.c_int,ct.c_void_p,ct.c_uint16,ct.c_uint8)
class CPU(ct.Structure):
    _fields_=[('iram',ct.c_uint8*256),('sfr',ct.c_uint8*128),('pc',ct.c_uint16),('code',ct.POINTER(ct.c_uint8)),('code_size',ct.c_size_t),('ctx',ct.c_void_p),('xread',R),('xwrite',W)]
    def put(self,a,v):
        if a<128:self.iram[a]=v
        else:self.sfr[a-128]=v
    def get(self,a):return self.iram[a] if a<128 else self.sfr[a-128]
    def push_pc(self,p):
        for x in (p&255,p>>8):self.put(0x81,(self.get(0x81)+1)&255);self.iram[self.get(0x81)]=x
    @property
    def dp(self):return self.get(0x82)|self.get(0x83)<<8
class TraceList(list):
    def __init__(self,kind,trace):super().__init__();self.kind=kind;self.trace=trace
    def append(self,value):super().append(value);self.trace.append((self.kind,value))
def main():
 p=argparse.ArgumentParser();p.add_argument('root',type=Path);p.add_argument('baseline',type=Path);p.add_argument('out',type=Path);a=p.parse_args();a.root=a.root.resolve();a.out=a.out.resolve()
 for d in ('phase10','phase3','phase2','research/tools'):sys.path.insert(0,str(a.root/d))
 from vm_w1 import VM
 from phase3_checks import get_banks,parse_table
 from vendor_compare import load_image,BASELINE
 raw=load_image(a.baseline);assert hashlib.sha256(raw).hexdigest()==BASELINE
 B=get_banks(raw);CB=[(ct.c_uint8*len(b)).from_buffer_copy(b) for b in B];src=Path(__file__).resolve().parent
 counts={};steps=0
 with tempfile.TemporaryDirectory() as td:
  lib=Path(td)/'lift.so';subprocess.run(['gcc','-std=c11','-O0','-Wall','-Wextra','-Werror','-pedantic','-fPIC','-shared','-I'+str(src),str(src/'w1_cpu.c'),str(a.out/'bank0_lift_LOCAL.c'),str(a.out/'bank1_lift_LOCAL.c'),'-o',str(lib)],check=True)
  dll=ct.CDLL(str(lib));dll.w1_step.argtypes=[ct.POINTER(CPU),ct.c_uint];dll.w1_step.restype=ct.c_int
  def create(bank,start,x,d=None):
   trace=[];mem=dict(x);c=CPU();c.pc=start;c.code=CB[bank];c.code_size=len(B[bank]);c.put(0x81,0x60)
   for k,v in (d or {}).items():c.put(k,v)
   @R
   def read(_,addr,result):trace.append(('R',addr));result[0]=mem.get(addr,0);return 0
   @W
   def write(_,addr,val):trace.append(('W',(addr,val)));mem[addr]=val;return 0
   c.xread=read;c.xwrite=write
   return c,trace
  def execute(c,bank,stop):
   nonlocal steps
   for _ in range(5000):
    if c.pc==stop:return
    status=dll.w1_step(ct.byref(c),bank);steps+=1
    assert status==0,(bank,hex(c.pc),status,hex(stop))
   raise RuntimeError(('step limit',bank,hex(c.pc),hex(stop)))
  def compare(bank,entry,x,d=None,stop=None,check_dp=False):
   v=VM(B[bank],x,d or {});tr=[];v.reads=TraceList('R',tr);v.writes=TraceList('W',tr);end=v.run(entry,stop=stop);assert end[0]==('stop' if stop else 'ret')
   c,ctr=create(bank,entry,x,d);c.push_pc(0xffff);execute(c,bank,stop if stop else 0xffff)
   assert tr==ctr,(bank,hex(entry),tr,ctr)
   if check_dp:assert c.dp==v.dp,(bank,hex(entry),c.dp,v.dp)
   key=f'b{bank}:{entry:04X}';counts[key]=counts.get(key,0)+1
  for x in range(256):
   for y in (0,1,0x55,0xaa,255):
    compare(0,0x9cbf,{0xfcd8:x},{0xa6:y},0x9ccb);compare(0,0xad5d,{0xe78a:x},{0xa6:y})
   compare(0,0xad75,{0xe791:x});compare(0,0xad93,{0xfa0f:x});compare(1,0x279d,{0xfa0e:x});compare(1,0x14c3,{0xf787:x})
   for u,w in [(0,0),(0,1),(1,0),(255,255)]:
    compare(0,0xa480,{0xf19f:x,0xf211:u,0xf311:w});compare(1,0x2450,{0xf011:x,0xf111:w})
   shadow={0xfcd0+i:(x+37*i)&255 for i in range(5)}
   for e6 in (0,1,2,3,255):compare(0,0xa009,shadow,{0xe6:e6})
   compare(1,0x22e1,shadow);compare(1,0x1b5a,{0xfb20:0,**{p:(x+i*37)&255 for i,p in enumerate((0xfa12,0xfa02,0xfa0a,0xfa0b,0xfa10))}})
   for bank,entry,reg in [(0,0x1a19,0x45),(0,0x1a0b,0x96),(0,0x5801,0x96),(0,0x1ac5,0x45),(0,0x1a8a,0x45),(0,0x1e35,0x97),(1,0x14b7,0x3f),(1,0x140c,0x96)]:compare(bank,entry,{}, {reg:x},check_dp=True)
  # Independent table parse vs actual lifted C stack/indirect JMP implementation.
  for site in (0x0db4,0x0e07,0x1093,0x1643,0x474e,0x89d2):
   tab,default,_=parse_table(B[0],site+3)
   for key in range(256):
    c,tr=create(0,site,{}, {0xe0:key});expected=tab.get(key,default);execute(c,0,expected);assert c.get(0x81)==0x60 and not tr
    counts['all_six_inline_switch_tables']=counts.get('all_six_inline_switch_tables',0)+1
  # Failure boundaries: unmapped PC, missing bus, bus callback failure, invalid bank.
  c,tr=create(0,0xffff,{});assert dll.w1_step(ct.byref(c),0)==-1
  c.pc=0xb;c.xwrite=W();assert dll.w1_step(ct.byref(c),0)==-2 and c.pc==0xb
  @W
  def fail(_,addr,v):return 1
  c.xwrite=fail;assert dll.w1_step(ct.byref(c),0)==-3 and c.pc==0xb
  assert dll.w1_step(ct.byref(c),2)==-7
  # No unknown CODE reads return fabricated bytes.
  movc=next(r['offset'] for r in map(json.loads,(a.root/'phase13/out/bank0_lossless_LOCAL.jsonl').open()) if r.get('instruction_or_note')=='MOVC A,@A+DPTR')
  c,tr=create(0,movc,{}, {0x82:255,0x83:255,0xe0:0});assert dll.w1_step(ct.byref(c),0)==-4 and c.pc==movc
 result={'baseline':BASELINE,'compiler':subprocess.check_output(['gcc','--version'],text=True).splitlines()[0],'tested_cases':counts,'total_cases':sum(counts.values()),'executed_c_steps':steps,'negative_boundary_tests':5,'hardware_validation':False,'scope':'selected traces, pointers, six inline switch tables; not exhaustive ISA, CPU state or peripheral timing equivalence'}
 (a.out/'lift_tests.json').write_text(json.dumps(result,indent=2,sort_keys=True)+'\n');print(json.dumps(result,indent=2))
if __name__=='__main__':main()
