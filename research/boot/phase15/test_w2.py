#!/usr/bin/env python3
"""Compile W2 host reference and compare ordered traces with original opcode VM."""
import argparse,sys,ctypes as ct,subprocess,tempfile,itertools,collections,json,hashlib
from pathlib import Path

def main(root,baseline,out):
 root=root.resolve();out=out.resolve();here=Path(__file__).resolve().parent
 for d in ('phase14','phase7','phase5/completion','phase5','phase4','phase3','phase2','research/tools'):sys.path.insert(0,str(root/d))
 from test_lift import CPU,R,W,TraceList
 from transport import VM
 from vendor_compare import load_image,BASELINE
 raw=load_image(baseline);assert hashlib.sha256(raw).hexdigest()==BASELINE;c=raw[0x10000:0x10000+0xdf65];cb=(ct.c_uint8*len(c)).from_buffer_copy(c)
 counts=collections.Counter();steps=0
 with tempfile.TemporaryDirectory() as td:
  lib=Path(td)/'w2.so';subprocess.run(['gcc','-std=c11','-O0','-Wall','-Wextra','-Werror','-pedantic','-fPIC','-shared','-I'+str(root/'phase14'),'-I'+str(here),str(out/'w2_lift_LOCAL.c'),'-o',str(lib)],check=True);dll=ct.CDLL(str(lib));dll.w2_step.argtypes=[ct.POINTER(CPU)];dll.w2_step.restype=ct.c_int
  def create(entry,x,d=None,bits=None):
   v=CPU();v.pc=entry;v.code=cb;v.code_size=len(c);v.put(0x81,0xa0);mem=dict(x);trace=[]
   for k,b in (d or {}).items():v.put(k,b)
   for k,b in (bits or {}).items():
    a=0x20+k//8 if k<128 else k&0xf8;m=1<<(k%8);v.put(a,(v.get(a)&~m)|(m if b else 0))
   @R
   def rd(_,a,p):trace.append(('R',a));p[0]=mem.get(a,0);return 0
   @W
   def wr(_,a,b):trace.append(('W',(a,b)));mem[a]=b;return 0
   v.xread=rd;v.xwrite=wr;return v,trace
  def compare(entry,x,d=None,bits=None,stop=None,check=()):
   nonlocal steps
   ref=VM(c,x,d,bits);trace=[];ref.reads=TraceList('R',trace);ref.writes=TraceList('W',trace);end=ref.run(entry,stop=stop);assert end[0]==('stop' if stop is not None else 'ret'),end
   v,tr=create(entry,x,d,bits);v.push_pc(0xffff);target=stop if stop is not None else 0xffff
   for _ in range(20000):
    if v.pc==target:break
    s=dll.w2_step(ct.byref(v));steps+=1;assert s==0,(hex(entry),hex(v.pc),s)
   else:raise RuntimeError(('step limit',entry))
   assert tr==trace,(hex(entry),tr[:20],trace[:20]);
   for a in check:assert v.get(a)==ref.get(a),(hex(entry),hex(a),v.get(a),ref.get(a))
   counts[f'{entry:04X}']+=1
  compare(0xb10b,{})
  for ea,n in itertools.product((0,1),range(256)):
   src=0x31f0;dst=0x53f0;length=n or 256;mem={src+i:(i*17+n)&255 for i in range(length)};d={3:n,4:dst>>8,5:dst&255,6:src>>8,7:src&255,0xa8:ea<<7}
   compare(0xab00,mem,d,check=(0x82,0x83,0x84,0x85,0x86,0xa8))
   src=0x5be0;dst=0x3bf0;d.update({4:dst>>8,5:dst&255,6:src>>8,7:src&255});compare(0xab1c,{},d,check=(0x82,0x83,0x84,0x85,0x86,0xa8))
  for raw,busy,gate,other in itertools.product(range(256),(0,1),(0,1),(0,1)):
   i=raw&31;first=0x3fe3+8*i;chosen=first+(0x100 if busy else 0);x={0x7808:raw,first:busy,first+0x100:other,chosen+1:0x55,chosen+2:0xaa,chosen+3:0x99,chosen+4:0x77,0x7806:(raw*7)&255,0x780f:(raw*13)&255,0x780e:(raw*19)&255};compare(0x6dbb,x,{i:0x5a for i in range(0x3c,0x40)},{0x1a:gate,0x1b:0},0x6e55)
  for port,ea,irq,e8 in itertools.product(range(256),(0,1),(0,1),(0,3)):
   mask=(ea<<7)|irq|0x24;d={0xa8:mask,0xe8:e8};src=[(port+i*29)&255 for i in range(12)];compare(0xc27d,{0x342c+i:b for i,b in enumerate(src)}|{0x3513:port},d,{0x0b:0},check=(0xa8,0xe8))
   ret=[(port+i*13)&255 for i in range(16)];compare(0xcc8e,{0x6300+i:b for i,b in enumerate(ret)}|{0x6312:port},d,{0x0b:0},check=(0xa8,0xe8))
  # Test both recovered table dispatches from the normalized index check.
  for check,dispatch,default in ((0x8001,0x8013,0x807e),(0x953b,0x954d,0x9597)):
   for index in range(256):
    v,tr=create(check,{}, {0xe0:index});target=dispatch+1+3*index if index<12 else default
    for _ in range(20):
     if v.pc==target:break
     s=dll.w2_step(ct.byref(v));steps+=1;assert s==0,(hex(check),index,hex(v.pc),s)
    else:raise RuntimeError(('table step limit',check,index))
    assert not tr;counts[f'table_{dispatch:04X}']+=1
  # Refuse unknown DPTR selector, @Ri address mapping and gap without bus access.
  dptr_pc=next(int(r.split(':')[0],16) for r in (out/'w2_LOCAL.asm').read_text().splitlines() if ': MOV DPTR,' in r)
  for pc,selector,status in ((dptr_pc,2,-20),(0x5a07,0,-21),(0x5a30,0,-21),(0xffff,0,-1)):
   v,tr=create(pc,{}, {0x86:selector});assert dll.w2_step(ct.byref(v))==status and v.pc==pc and not tr
 report={'baseline':BASELINE,'compiler':subprocess.check_output(['gcc','--version'],text=True).splitlines()[0],'cases':dict(counts),'total_cases':sum(counts.values()),'c_steps':steps,'negative_boundaries':4,'scope':'selected original instruction VM ordered bus traces under two-DPTR hypothesis; not silicon or full equivalence'}
 (out/'w2_tests.json').write_text(json.dumps(report,indent=2,sort_keys=True)+'\n');print(report)
if __name__=='__main__':
 p=argparse.ArgumentParser();p.add_argument('root',type=Path);p.add_argument('baseline',type=Path);p.add_argument('out',type=Path);a=p.parse_args();main(a.root,a.baseline,a.out)
