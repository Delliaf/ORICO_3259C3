"""Original immutable W2 vector43 ISR with two *hypothetical* XDATA7CE0
write side-effects: ordinary byte writes versus W1C. Both execute original
unchanged 8051 firmware, native IRQ enter/RETI. No physical register
classification or IRQ delivery provenance is inferred.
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

STATUSES=(0,1,2,3,16,17,18,19,128,255)
class AckBus(IrqBus):
 def __init__(self,status,metadata,delta,mode):
  assert mode in ('ordinary','W1C')
  super().__init__(status,metadata,delta,0,0)
  self.mode=mode;self.acks=[]
 def write(self,a,v):
  if a==0x7ce0:
   before=self.values[a]
   out=super().write(a,v)
   if self.mode=='W1C':
    self.values[a]=before & (255^v)
   self.acks.append((self.pc,before,v,self.values[a]))
   return out
  return super().write(a,v)
def one(im,bank,rb,status,metadata,delta,mode):
 code=im.code(bank,2)
 assert code[0x43:0x46]==bytes.fromhex('02 87 21')
 assert code[0x87a3]==0x32
 assert code[0x8733:0x8736]==bytes.fromhex('74 01 f0')
 assert code[0x874e:0x8752]==bytes.fromhex('2a 74 10 f0')
 b=AckBus(status,metadata,delta,mode)
 irq=Interrupts([IRQ(0x43,0,'synthetic-vector43')])
 with CpuSession(CodeMap.image_view(im,bank,2),0x7c6f,bus=b,irq=irq,ie_map=(('synthetic-vector43',2),)) as c:
  s=c.snapshot();r=bytearray(s.sfr)
  r[1]=0x6f;r[0x28]=0x84;r[0x50]=rb<<3;r[3]=0x9a;r[2]=0x35
  c.restore(replace(s,sfr=bytes(r)))
  before=c.state()
  irq.request('synthetic-vector43')
  entry=b.step(c)
  assert entry['reason']=='ok' and entry['event']=='irq-entry' and c.pc==0x43
  steps=0;reti=False
  for _ in range(90):
   f=b.step(c)
   assert f['reason']=='ok',f
   steps+=1
   if f.get('event')=='irq-return':
    assert c.pc==0x7c6f and c.state()['sfr'][1]==0x6f and not irq.active
    assert c.state()['sfr']==before['sfr']
    assert f['pc']==0x87a3
    reti=True;break
  assert reti
  expected_cpu_write=[] if status==0 else ([1,0] if status&1 else [16,0] if status&16 else [0])
  assert [x[2] for x in b.acks]==expected_cpu_write,(status,b.acks,expected_cpu_write)
  if mode=='ordinary':final=0
  else:final=status & (255^(1 if status&1 else 16 if status&16 else 0))
  assert b.values[0x7ce0]==final,(mode,status,final,b.values[0x7ce0],b.acks)
  produced=int(bool(status&1) and metadata==0)
  assert b.values[0x35b2]==produced
  bit4_pending=bool(final&0x10)
  if '--wrong-W1C-equivalence-oracle' in sys.argv[2:] and mode=='W1C':
   assert final==0,('wrong W1C behaves identically to RAM',status,final)
  if '--wrong-bit4-after-bit0-oracle' in sys.argv[2:] and mode=='W1C' and status==17:
   assert not bit4_pending,('wrong W1C clears both bit0 and bit4',status,final)
  return dict(view=bank,bank=rb,status=f'{status:02x}',payload=metadata,data=delta,
    hypothetical_register_model=mode,retired_native_original_steps=steps,
    cpu_written_values=[f'{v:02x}' for v in expected_cpu_write],
    initial_status=f'{status:02x}',final_model_status=f'{final:02x}',
    bit4_remains_after_reti=bit4_pending,
    original_ISR_producer35b2=produced,native_reti=True)
def compare(raw):
 im=parse(raw)
 rows=[one(im,b,rb,status,payload,delta,mode) for b,rb,status,payload,delta,mode
       in itertools.product((0,1),range(4),STATUSES,(0,5),(0,3),('ordinary','W1C'))]
 assert len(rows)==640
 assert rows[:320]==[{**r,'view':0} for r in rows[320:]]
 total=sum(r['retired_native_original_steps'] for r in rows)
 asymmetry=[r for r in rows if r['hypothetical_register_model']=='W1C' and r['final_model_status']!='00']
 assert len(asymmetry)==224,(len(asymmetry),total)
 assert sum(r['original_ISR_producer35b2'] for r in rows)==160
 return dict(baseline=BASELINE,cases=len(rows),original_8051_steps=total,original_IRQ_RETI_completed=len(rows),
   ordinary_register_cases=320,W1C_register_cases=320,
   W1C_nonzero_residual_cases=len(asymmetry),
   ISR_35b2_writers=sum(r['original_ISR_producer35b2'] for r in rows),
   W1C_bit4_remains_after_ack=sum(r['bit4_remains_after_reti'] and r['hypothetical_register_model']=='W1C' for r in rows),
   rows=rows,hardware_validated=False,
   scope='two explicitly hypothetical peripheral ack semantics for the same unchanged original native W2 ISR, NOT evidence actual silicon W1C or register reset behavior')
if __name__=='__main__':
 p=argparse.ArgumentParser();p.add_argument('archive',type=Path)
 p.add_argument('--wrong-W1C-equivalence-oracle',action='store_true')
 p.add_argument('--wrong-bit4-after-bit0-oracle',action='store_true');args=p.parse_args()
 print(json.dumps(compare(verify_baseline(args.archive)),sort_keys=True,separators=(',',':')))
