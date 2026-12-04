"""Original immutable W2 PC858E writes XDATA7CFC=1 before LCALL DED7.
Then an EXPLICIT modeled vector43 IRQ executes original ISR and RETI in the
same CPU session. Ordinary-byte vs W1C for BOTH x7CFC software write and ISR
write are alternative synthetic peripheral contracts, NOT observed silicon.
Original PC858E entry and IRQ immediately after PC8593 are both staged.
"""
import argparse,itertools,json,sys
from dataclasses import replace
from pathlib import Path
from emulator.tools.w2_bab8 import BASELINE,verify_baseline
from emulator.memory.spi import parse
from emulator.memory.code_map import CodeMap
from emulator.runner import CpuSession
from emulator.hardware.irq import IRQ,Interrupts
from emulator.hardware.bus import Bus
from original_irq_aux_8z import AuxBus

START,STOP=0x858e,0x8594
SITES=(0x858e,0x8591,0x8593)
EXPECTED_LITERAL=(0x858e,0x8597,0x85c2,0x85ed,0x877e,
    0x91b1,0x91ba,0x91da,0x91ee,0xaa69,0xaa85,0xc18b)
class ProducerBus(AuxBus):
 def write(self,a,v):
  if a==0x7cfc and self.pc==0x8593:
   before=self.values[a]
   assert v==1
   self.sites.append((self.pc,'w',a,v))
   ret=Bus.write(self,a,v)
   if self.mode=='W1C':self.values[a]=before & (0xff^v)
   self.auxwrite.append((before,v,self.values[a]))
   return ret
  return super().write(a,v)

def check_literal(im):
 for view in (0,1):
  code=im.code(view,2)
  assert code[0x858e:0x8594]==bytes.fromhex('90 7c fc 74 01 f0')
  expected=bytes.fromhex('90 7c fc')
  got=[];pos=0
  while True:
   pos=code.find(expected,pos)
   if pos<0:break
   got.append(pos);pos+=1
  assert tuple(got)==EXPECTED_LITERAL,(view,got)
 return len(EXPECTED_LITERAL)

def one(im,view,rb,initial_status,a34,a47,bitseed,mode):
 code=im.code(view,2)
 assert code[START:STOP]==bytes.fromhex('90 7c fc 74 01 f0')
 assert code[STOP:STOP+3]==bytes.fromhex('12 de d7')
 b=ProducerBus(initial_status,mode)
 irq=Interrupts([IRQ(0x43,0,'synthetic-vector43')])
 with CpuSession(CodeMap.image_view(im,view,2),START,bus=b,irq=irq,ie_map=(('synthetic-vector43',2),)) as c:
  s=c.snapshot();i=bytearray(s.iram);r=bytearray(s.sfr)
  i[0x34]=a34;i[0x47]=a47;i[0x2e]=bitseed;i[0x2f]=bitseed
  r[1]=0x6f;r[0x28]=0x84;r[0x50]=rb<<3;r[3]=0x33;r[2]=0x44
  c.restore(replace(s,iram=bytes(i),sfr=bytes(r)))
  original_steps=[]
  for _ in range(4):
   if c.pc==STOP:break
   op=b.step(c)
   assert op['reason']=='ok'
   original_steps.append(op['pc'])
  else:raise AssertionError('no original source stop')
  assert original_steps==list(SITES) and c.pc==STOP
  expect_after_source=1 if mode=='ordinary' else initial_status&0xfe
  assert b.values[0x7cfc]==expect_after_source
  assert b.auxwrite==[(initial_status,1,expect_after_source)]
  original_sfr=c.state()['sfr']
  irq.request('synthetic-vector43')
  entry=b.step(c)
  assert entry['event']=='irq-entry' and c.pc==0x43 and c.state()['sfr'][1]==0x71
  retired=0;reti=False
  for _ in range(90):
   f=b.step(c)
   assert f['reason']=='ok',('ISR native source',f)
   retired+=1
   if f.get('event')=='irq-return':
    assert c.pc==STOP and c.state()['sfr']==original_sfr and not irq.active
    assert f['pc']==0x87a3
    reti=True;break
  assert reti
  if mode=='ordinary':
   final=1
   assert len(b.auxwrite)==2 and b.auxwrite[1]==(1,1,1)
  else:
   final=initial_status&0xfe
   assert len(b.auxwrite)==1
  assert b.values[0x7cfc]==final
  expected_gate=(mode=='ordinary' and a34==3 and a47==14)
  if '--wrong-foreground-w1c-oracle' in sys.argv[2:] and mode=='W1C':
   assert b.values[0x7cfc]&1,"wrong assumption original foreground SET-bit makes status bit0=1 even in W1C"
  if '--wrong-foreground-flag-oracle' in sys.argv[2:] and mode=='ordinary':
   assert not expected_gate,"wrong assumption original source and ISR never change flags"
  after=c.state()['iram']
  expected2f=(bitseed&~0x20)|0x10 if expected_gate else bitseed
  expected2e=bitseed|0x20 if expected_gate else bitseed
  assert after[0x2f]==expected2f and after[0x2e]==expected2e
  assert b.values[0x7ce0]==0 and b.values[0x35b2]==0
  return dict(view=view,rb=rb,original_source_pc='858e',source_write_pc='8593',irq_return_pc='8594',
     hypothetical_register_model=mode,initial_status=f'{initial_status:02x}',
     original_source_followed_by_IRQ_without_Ded7=True,
     final_status=f'{final:02x}',software_bits_7d_7c_75_changed=expected_gate,
     initial_IRAM34=a34,initial_IRAM47=a47,initial_bitseed=f'{bitseed:02x}',
     original_cpu_instructions=retired+len(original_steps),native_reti=True)

def compare(im):
 count=check_literal(im)
 rows=[one(im,v,rb,status,a34,a47,seed,mode) for v,rb,status,a34,a47,seed,mode in
   itertools.product((0,1),range(4),(0,1,2,3),(0,3),(0,14),(0,0xff),('ordinary','W1C'))]
 assert len(rows)==512
 assert rows[:256]==[{**r,'view':0} for r in rows[256:]]
 assert sum(x['software_bits_7d_7c_75_changed'] for x in rows)==64
 assert sum(x['hypothetical_register_model']=='ordinary' for x in rows)==256
 assert sum(x['hypothetical_register_model']=='W1C' for x in rows)==256
 assert sum(x['native_reti'] for x in rows)==512
 return dict(baseline=BASELINE,cases=len(rows),
    exact_literal_x7cfc_reference_count_per_view=count,
    two_logical_views_equal=True,earliest_direct_original_writer_pc='858e',
    initial_native_original_insns=sum(x['original_cpu_instructions'] for x in rows),
    original_source_under_ordinary_model_sets_bit0=256,
    original_source_under_W1C_model_clears_bit0=256,
    ISR_aux_triplet_changes_under_ordinary_model=64,
    ISR_aux_triplet_changes_under_W1C_model=0,
    rows=rows,hardware_validated=False,
    scope='original direct source 858E MOV DPTR,#7CFC MOV A,#1 MOVX, then EXPLICIT modeled IRQ at PC8594 before original DED7; virtual RAM vs W1C; not normal entry or real silicon mapping/IRQ')
if __name__=='__main__':
 p=argparse.ArgumentParser();p.add_argument('archive',type=Path)
 p.add_argument('--wrong-foreground-w1c-oracle',action='store_true')
 p.add_argument('--wrong-foreground-flag-oracle',action='store_true')
 args=p.parse_args()
 print(json.dumps(compare(parse(verify_baseline(args.archive))),sort_keys=True,separators=(',',':')))
