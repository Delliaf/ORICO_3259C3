#!/usr/bin/env python3
"""Independent project C functions against original opcode VM and W2 reference.
Host simulation only. No target execution, no real device access.
"""
import argparse,sys,ctypes as ct,subprocess,tempfile,itertools,collections,json,hashlib
from pathlib import Path

def main(root,baseline,out):
 root=root.resolve();out=out.resolve();here=Path(__file__).resolve().parent
 for d in ('phase14','phase10','phase7','phase5/completion','phase5','phase4','phase3','phase2','research/tools'):sys.path.insert(0,str(root/d))
 from test_lift import CPU,R,W,TraceList
 from transport import VM as W2VM
 from vm_w1 import VM as W1VM
 from phase3_checks import get_banks
 from vendor_compare import load_image,BASELINE
 raw=load_image(baseline);assert hashlib.sha256(raw).hexdigest()==BASELINE;c=raw[0x10000:0x10000+0xdf65];cb=(ct.c_uint8*len(c)).from_buffer_copy(c);b0=get_banks(raw)[0]
 class Bus(ct.Structure):_fields_=[('ctx',ct.c_void_p),('read',R),('write',W)]
 class State(ct.Structure):_fields_=[('gate_1a',ct.c_uint8),('flag_1b',ct.c_uint8),('scratch_3c_3f',ct.c_uint8*4)]
 counts=collections.Counter();negative=0
 with tempfile.TemporaryDirectory() as td:
  td=Path(td);subprocess.run(['make','-C',str(here/'project'),'host','BUILD='+str(td)],check=True)
  dll=ct.CDLL(str(td/'jm_models.so'));dll.jm_w1_pad_update.argtypes=[ct.POINTER(Bus)];dll.jm_w1_b0_mask_clear.argtypes=[ct.POINTER(Bus),ct.c_uint8];dll.jm_w2_record_init.argtypes=[ct.POINTER(Bus)];dll.jm_w2_claim_original_fragment.argtypes=[ct.POINTER(Bus),ct.POINTER(State)];dll.jm_w2_pointer_space.argtypes=[ct.c_uint8,ct.c_uint8];dll.jm_w2_pointer_space.restype=ct.c_uint8;dll.jm_w2_pointer_addr.argtypes=[ct.c_uint8,ct.c_uint16,ct.c_uint16,ct.c_uint8];dll.jm_w2_pointer_addr.restype=ct.c_uint16
  lib=td/'w2.so';subprocess.run(['gcc','-std=c11','-O0','-Wall','-Wextra','-Werror','-pedantic','-fPIC','-shared','-I'+str(root/'phase14'),'-I'+str(here),str(out/'w2_lift_LOCAL.c'),'-o',str(lib)],check=True);ref=ct.CDLL(str(lib));ref.w2_step.argtypes=[ct.POINTER(CPU)];ref.w2_step.restype=ct.c_int
  def makebus(x,readback=None,fail_at=None):
   mem=dict(x);tr=[]
   @R
   def rd(_,a,p):
    tr.append(('R',a))
    if fail_at==len(tr):return 1
    p[0]=readback[a] if readback is not None and a in readback else mem.get(a,0);return 0
   @W
   def wr(_,a,v):
    tr.append(('W',(a,v)))
    if fail_at==len(tr):return 1
    mem[a]=v;return 0
   return Bus(None,rd,wr),tr,mem
  def original(vm,entry,stop=None,readback=None):
   if readback is not None:
    class Readback(dict):
     def get(self,a,default=None):return readback[a] if a in readback else super().get(a,default)
    vm.x=Readback(vm.x)
   tr=[];vm.reads=TraceList('R',tr);vm.writes=TraceList('W',tr);end=vm.run(entry,stop=stop);assert end[0]==('stop' if stop is not None else 'ret');return tr
  for x in range(256):
   for a,b in ((0,0),(0,1),(1,0),(255,255)):
    mem={0xf19f:x,0xf211:a,0xf311:b};bus,tr,_=makebus(mem);expect=original(W1VM(b0,mem),0xa480);assert dll.jm_w1_pad_update(ct.byref(bus))==0 and tr==expect;counts['w1_pad_update']+=1
   for sel in (0,1,0x55,0xaa,255):
    mem={0xfcd8:x};bus,tr,_=makebus(mem);expect=original(W1VM(b0,mem,{0xa6:sel}),0x9cbf,0x9ccb);assert dll.jm_w1_b0_mask_clear(ct.byref(bus),sel)==0 and tr==expect;counts['w1_mask_clear']+=1
  bus,tr,_=makebus({});expect=original(W2VM(c),0xb10b);assert dll.jm_w2_record_init(ct.byref(bus))==0 and tr==expect;counts['w2_init']+=1
  for raw,busy,gate,other,force in itertools.product(range(256),(0,1),(0,1),(0,1),(False,True)):
   i=raw&31;first=0x3fe3+8*i;mem={0x7808:raw,first:busy,first+0x100:other,0x7806:raw,0x780f:(raw*13)&255,0x780e:(raw*19)&255};rb={0x3fe0:0x42,0x3fe1:(raw*11)&255} if force else None
   vm=W2VM(c,mem,{p:0x5a for p in range(0x3c,0x40)},bits={0x1a:gate,0x1b:0});expect=original(vm,0x6dbb,0x6e55,rb);bus,tr,_=makebus(mem,rb);state=State(gate,0,(ct.c_uint8*4)(*[0x5a]*4));assert dll.jm_w2_claim_original_fragment(ct.byref(bus),ct.byref(state))==0 and tr==expect,(raw,busy,gate,other,force,tr,expect);assert state.flag_1b==vm.bits[0x1b] and list(state.scratch_3c_3f)==[vm.get(p) for p in range(0x3c,0x40)];counts['w2_claim_readback' if force else 'w2_claim']+=1
  # Generic pointer ABI: compare pure C plan with execution of actual helper
  # instructions in machine C reference. IRAM is distinct from SFR; PDATA is trap.
  for kind,base,offset,writing in itertools.product(range(256),(0x1240,0x5b80,0x7efe,0x20ff),(0,0x0102),(0,1)):
   space=dll.jm_w2_pointer_space(kind,writing);addr=dll.jm_w2_pointer_addr(kind,base,offset,writing);bus,tr,mem=makebus({addr:0xa7});cpu=CPU();cpu.pc=0x5a10 if writing else 0x59f7;cpu.code=cb;cpu.code_size=len(c);cpu.put(0x81,0xa0);cpu.put(1,base&255);cpu.put(2,base>>8);cpu.put(3,kind);cpu.put(0x82,offset&255);cpu.put(0x83,offset>>8);cpu.put(0xe0,0x5c);cpu.xread=bus.read;cpu.xwrite=bus.write
   if not writing and space==0 and addr>=8:cpu.iram[addr]=0xa7
   expected_iram=cpu.iram[addr] if space==0 else None
   for _ in range(50):
    if cpu.pc in (0x59ff,0x5a03,0x5a08,0x5a0f,0x5a20,0x5a28,0x5a31):status=0;break
    status=ref.w2_step(ct.byref(cpu))
    if status:break
   else:raise RuntimeError('pointer helper limit')
   if space==2:
    assert status==-21 and not tr and cpu.pc==(0x5a30 if writing else 0x5a07) and cpu.iram[0 if writing else 1]==addr
   elif space==0:
    assert status==0 and not tr
    if writing:assert cpu.iram[addr]==0x5c
    else:assert cpu.get(0xe0)==expected_iram
   elif space==1:
    assert status==0 and tr==([('W',(addr,0x5c))] if writing else [('R',addr)])
    if not writing:assert cpu.get(0xe0)==0xa7
   elif space==3:assert not writing and status==0 and not tr and cpu.get(0xe0)==c[addr]
   else:assert space==4 and writing and status==0 and not tr
   counts['generic_pointer_plan']+=1
  # Failure injection at every transaction in one busy-path allocation.
  x={0x7808:0,0x3fe3:1};bus,tr,_=makebus(x);state=State(1,0,(ct.c_uint8*4)(1,2,3,4));assert dll.jm_w2_claim_original_fragment(ct.byref(bus),ct.byref(state))==0;length=len(tr)
  for at in range(1,length+1):
   bus,tr,_=makebus(x,fail_at=at);state=State(1,0,(ct.c_uint8*4)(1,2,3,4));assert dll.jm_w2_claim_original_fragment(ct.byref(bus),ct.byref(state))==-1 and len(tr)==at and state.flag_1b==0;negative+=1
  assert dll.jm_w2_record_init(None)==-2;negative+=1
 report={'baseline':BASELINE,'compiler':subprocess.check_output(['gcc','--version'],text=True).splitlines()[0],'cases':dict(counts),'total_cases':sum(counts.values()),'negative_cases':negative,'scope':'host C independent projections; pointer plans compared against machine C reference, not hardware; no CPU calling convention equivalence'}
 (out/'project_tests.json').write_text(json.dumps(report,indent=2,sort_keys=True)+'\n');print(report)
if __name__=='__main__':
 p=argparse.ArgumentParser();p.add_argument('root',type=Path);p.add_argument('baseline',type=Path);p.add_argument('out',type=Path);a=p.parse_args();main(a.root,a.baseline,a.out)
