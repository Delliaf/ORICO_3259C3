"""Original immutable W2 ISR trailing XDATA7CFC IRQ-aux branch.

Original native IRQ frame/RETI with exact XDATA0x7CFC read/write PC. Tests
software bit 7D/7C/75 changes only under x7CFC bit0 AND IRAM34=03 AND
IRAM47=0E. Both ordinary/W1C x7CFC models are counterfactual, NOT silicon.
"""
import argparse,itertools,json,sys
from dataclasses import replace
from pathlib import Path
from emulator.tools.w2_bab8 import BASELINE,verify_baseline
from emulator.memory.spi import parse
from emulator.memory.code_map import CodeMap
from emulator.runner import CpuSession
from emulator.hardware.irq import IRQ,Interrupts
from original_irq_event_8w import IrqBus
from emulator.hardware.bus import Bus

INPUTS=(0,1,2,3,0x81)
class AuxBus(IrqBus):
 def __init__(self,val,mode):
  assert mode in ('ordinary','W1C')
  super().__init__(0,0,0,0,0)
  self.values[0x7cfc]=val
  self.mode=mode;self.auxwrite=[]
 def read(self,a):
  if a==0x7cfc and self.pc==0x8784:
   self.sites.append((self.pc,'r',a))
   return Bus.read(self,a)
  return super().read(a)
 def write(self,a,v):
  if a==0x7cfc:
   assert self.pc==0x878a
   before=self.values[a]
   self.sites.append((self.pc,'w',a,v))
   ret=Bus.write(self,a,v)
   if self.mode=='W1C':self.values[a]=before & (0xff^v)
   self.auxwrite.append((before,v,self.values[a]))
   return ret
  return super().write(a,v)

def one(im,view,rb,aux,iram34,iram47,seed,mode):
 code=im.code(view,2)
 assert code[0x877e:0x878e]==bytes.fromhex('90 7c fc e0 60 17 e0 30 e0 13 74 01 f0 e5 34 b4')
 assert code[0x8795:0x879b]==bytes.fromhex('c2 7d d2 7c d2 75')
 b=AuxBus(aux,mode)
 irq=Interrupts([IRQ(0x43,0,'synthetic-vector43')])
 with CpuSession(CodeMap.image_view(im,view,2),0x7c6f,bus=b,irq=irq,ie_map=(('synthetic-vector43',2),)) as c:
  s=c.snapshot();i=bytearray(s.iram);r=bytearray(s.sfr)
  r[1]=0x6f;r[0x28]=0x84;r[0x50]=rb<<3
  i[0x34]=iram34;i[0x47]=iram47;i[0x2f]=seed;i[0x2e]=seed
  c.restore(replace(s,iram=bytes(i),sfr=bytes(r)))
  before=c.state()
  irq.request('synthetic-vector43')
  entry=b.step(c)
  assert entry['event']=='irq-entry' and c.pc==0x43
  steps=0;seen=[];reti=False
  for _ in range(90):
   f=b.step(c)
   assert f['reason']=='ok',('ISR tail strict',f)
   steps+=1;seen.append(f['pc'])
   if f.get('event')=='irq-return':
    assert c.pc==0x7c6f and c.state()['sfr']==before['sfr'] and c.state()['sfr'][1]==0x6f
    assert not irq.active and f['pc']==0x87a3
    reti=True;break
  assert reti
  wrote=bool(aux&1)
  assert (0x878a in seen)==wrote
  expected=1 if mode=='ordinary' and wrote else aux & (0xff^1) if mode=='W1C' and wrote else aux
  assert b.values[0x7cfc]==expected,(aux,mode,expected,b.values[0x7cfc])
  assert len(b.auxwrite)==int(wrote)
  if wrote:assert b.auxwrite==[(aux,1,expected)]
  else:assert not b.auxwrite
  softflags=(wrote and iram34==3 and iram47==14)
  if '--wrong-aux-gate-oracle' in sys.argv[2:]:softflags=wrote
  after=c.state()['iram']
  expect2f=((seed & ~0x20)|0x10) if softflags else seed
  expect2e=(seed | 0x20) if softflags else seed
  assert after[0x2f]==expect2f and after[0x2e]==expect2e,('original ISR condition x34/x47',aux,iram34,iram47,seed,after[0x2f],after[0x2e],softflags)
  if '--wrong-aux-W1C-oracle' in sys.argv[2:] and mode=='W1C' and aux==3:
   assert expected==0,('wrong W1C x7CFC other bit unchanged',aux,expected)
  return dict(view=view,register_bank=rb,x7cfc_input=f'{aux:02x}',hypothetical_write_model=mode,
    initial_iram34=iram34,initial_iram47=iram47,initial_bitseed=f'{seed:02x}',original_native_steps=steps,
    cpu_written_aux=int(wrote),software_flag_triplet_changed=bool(softflags),
    final_x7cfc=f'{expected:02x}',native_reti=True,software_2f=f'{after[0x2f]:02x}',
    software_2e=f'{after[0x2e]:02x}')

def compare(im):
 rows=[one(im,v,rb,aux,a34,a47,seed,mode) for v,rb,aux,a34,a47,seed,mode
    in itertools.product((0,1),range(4),INPUTS,(0,3),(0,14),(0,0xff),('ordinary','W1C'))]
 assert len(rows)==640
 assert rows[:320]==[{**r,'view':0} for r in rows[320:]]
 assert sum(x['software_flag_triplet_changed'] for x in rows)==96
 assert sum(x['cpu_written_aux'] for x in rows)==384
 assert sum(x['hypothetical_write_model']=='W1C' and x['final_x7cfc'] not in ('00',)
            for x in rows)==192
 return dict(baseline=BASELINE,cases=len(rows),
    original_native_isr_instruction_steps=sum(x['original_native_steps'] for x in rows),
    native_IRQ_RETI_returned=len(rows),
    original_aux_x7cfc_write_one_count=sum(x['cpu_written_aux'] for x in rows),
    original_conditionally_changed_software_bit_triplet=sum(x['software_flag_triplet_changed'] for x in rows),
    W1C_nonzero_aux_final=sum(x['hypothetical_write_model']=='W1C' and x['final_x7cfc']!='00' for x in rows),
    rows=rows,hardware_validated=False,
    scope='original vector43 ISR software path x7CFC auxiliary status and IRAM flags 7D/7C/75 tested against explicit synthetic input, competing virtual x7CFC write semantics, not real silicon acknowledgement or actual interrupt')
if __name__=='__main__':
 p=argparse.ArgumentParser();p.add_argument('archive',type=Path)
 p.add_argument('--wrong-aux-gate-oracle',action='store_true')
 p.add_argument('--wrong-aux-W1C-oracle',action='store_true')
 args=p.parse_args()
 print(json.dumps(compare(parse(verify_baseline(args.archive))),sort_keys=True,separators=(',',':')))
