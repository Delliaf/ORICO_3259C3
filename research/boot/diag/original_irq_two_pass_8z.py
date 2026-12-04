"""Original unchanged W2 vector43 ISR two consecutive native IRQ requests.

Comparative, explicit peripheral hypotheses ONLY: ordinary-byte versus W1C
MMIO7CE0. Second IRQ is a DELIBERATE NEW software-model request under
'always' or 'residual' policy; residual does NOT itself trigger real IRQ.
Original native CPU, stack, IRAM, SFR and XDATA are retained between
first and second RETI. No device I/O; no real peripheral mapping claim.
"""
import argparse,itertools,json,sys
from dataclasses import replace
from pathlib import Path
from emulator.tools.w2_bab8 import BASELINE,verify_baseline
from emulator.memory.spi import parse
from emulator.memory.code_map import CodeMap
from emulator.runner import CpuSession
from emulator.hardware.irq import IRQ,Interrupts
from original_irq_ack_models_8y import AckBus,STATUSES

PC=0x7c6f
PROFILES=('ordinary','W1C')
POLICIES=('always','if-residual')
def theoretical_next(v,mode):
 if v==0:return 0
 if mode=='ordinary':return 0
 bit=1 if v&1 else 16 if v&16 else 0
 return v & (0xff^bit)

def one(im,view,rb,status,metadata,delta,mode,policy):
 b=AckBus(status,metadata,delta,mode)
 irq=Interrupts([IRQ(0x43,0,'synthetic-vector43')])
 with CpuSession(CodeMap.image_view(im,view,2),PC,bus=b,irq=irq,ie_map=(('synthetic-vector43',2),)) as c:
  s=c.snapshot();sr=bytearray(s.sfr)
  sr[1]=0x6f;sr[0x28]=0x84;sr[0x50]=rb<<3;sr[3]=0x9a;sr[2]=0x35
  c.restore(replace(s,sfr=bytes(sr)))
  original_sfr=c.state()['sfr']
  passes=[]
  def invoke():
   prior_status=b.values[0x7ce0]
   prior_guard=b.values[0x35b2]
   prior_b3=b.values[0x35b3]
   before_acks=len(b.acks)
   irq.request('synthetic-vector43')
   first=b.step(c)
   assert first['reason']=='ok' and first['event']=='irq-entry' and c.pc==0x43
   assert c.state()['sfr'][1]==0x71 and irq.active==['synthetic-vector43']
   pcs=[];reti=False
   for _ in range(90):
    op=b.step(c)
    if op['reason']!='ok':raise AssertionError(('native strict ISR',op,mode,prior_status))
    pcs.append(op['pc'])
    if op.get('event')=='irq-return':
     assert op['pc']==0x87a3 and c.pc==PC and not irq.active
     assert c.state()['sfr']==original_sfr and c.state()['sfr'][1]==0x6f
     reti=True;break
   assert reti
   final=b.values[0x7ce0]
   assert final==theoretical_next(prior_status,mode)
   action='bit0' if prior_status&1 else 'bit4' if prior_status&16 else 'other'
   expected_ack=[1,0] if action=='bit0' else [16,0] if action=='bit4' else [0] if prior_status else []
   actual_acks=[a[2] for a in b.acks[before_acks:]]
   assert actual_acks==expected_ack,(mode,prior_status,expected_ack,actual_acks)
   expected_producer=prior_guard or int(action=='bit0' and metadata==0)
   assert b.values[0x35b2]==expected_producer
   if action=='bit0':assert b.values[0x35b3]==prior_b3
   if action=='other':assert b.values[0x35b3]==prior_b3
   if action=='bit4':
    expectb3=prior_b3|(2 if delta&1 else 1)|(0 if delta&2 else 4)
    assert b.values[0x35b3]==expectb3
   return dict(input=f'{prior_status:02x}',output=f'{final:02x}',action=action,
          cpu_ack_values=[f'{a:02x}' for a in actual_acks],
          original_native_steps=len(pcs),original_reti=True,
          guard35b2=b.values[0x35b2],flags35b3=b.values[0x35b3])
  first=invoke()
  second=(policy=='always' or bool(b.values[0x7ce0]))
  if '--wrong-automatic-retrigger-oracle' in sys.argv[2:] and policy=='if-residual':
   assert not second,"wrong residual cannot qualify explicit repeated request"
  if second:follow=invoke()
  else:follow=None
  actual=b.values[0x7ce0]
  assert actual==(theoretical_next(int(first['output'],16),mode) if second else int(first['output'],16))
  if '--wrong-mixed-flag-order-oracle' in sys.argv[2:] and mode=='W1C' and status==0x11 and second:
   assert follow['action']=='bit0',"wrong second handling of mixed bit0/bit4"
  if '--wrong-ordinary-residual-oracle' in sys.argv[2:] and mode=='ordinary' and status==0x11 and policy=='if-residual':
   assert second,"wrong ordinary status always triggers second request"
  return dict(view=view,register_bank=rb,status=f'{status:02x}',payload=metadata,delta=delta,
        hypothetical_write_model=mode,explicit_second_request_policy=policy,
        irq_requests=int(second)+1,first=first,second=follow,
        final_status=f'{actual:02x}',final_guard35b2=b.values[0x35b2],
        final_flags35b3=b.values[0x35b3],cpu_original_context_preserved=True)

def compare(im):
 rows=[one(im,v,rb,status,metadata,delta,mode,policy)
    for v,rb,status,metadata,delta,mode,policy in
    itertools.product((0,1),range(4),STATUSES,(0,5),(0,3),PROFILES,POLICIES)]
 assert len(rows)==1280
 assert rows[:640]==[{**r,'view':0} for r in rows[640:]]
 total=sum(r['irq_requests'] for r in rows)
 residual=[r for r in rows if r['hypothetical_write_model']=='W1C' and
            r['explicit_second_request_policy']=='if-residual' and r['irq_requests']==2]
 assert len(residual)==224,(len(residual),total)
 assert sum(r['irq_requests']==2 for r in rows)==864
 mixed=[r for r in rows if r['status']=='11' and r['hypothetical_write_model']=='W1C' and r['irq_requests']==2]
 assert len(mixed)==64 and all(r['first']['action']=='bit0' and r['first']['output']=='10'
      and r['second']['action']=='bit4' and r['final_status']=='00' for r in mixed)
 return dict(baseline=BASELINE,cases=len(rows),total_original_irq_requests=total,
    original_native_isr_instruction_steps=sum(r['first']['original_native_steps']+
          (r['second']['original_native_steps'] if r['second'] else 0) for r in rows),
    explicit_second_irq_requests=sum(r['irq_requests']==2 for r in rows),
    W1C_residual_conditioned_second_irq_requests=len(residual),
    mixed_0x11_W1C_two_pass_bit0_then_bit4=len(mixed),
    rows=rows,hardware_validated=False,
    scope='two explicitly scheduled hypothetical native IRQs in SAME original CPU; status semantics RAM/W1C are alternative MODELS, residual-trigger policy manually re-requests and is NOT automatic hardware IRQ')
if __name__=='__main__':
 p=argparse.ArgumentParser();p.add_argument('archive',type=Path)
 p.add_argument('--wrong-automatic-retrigger-oracle',action='store_true')
 p.add_argument('--wrong-mixed-flag-order-oracle',action='store_true')
 p.add_argument('--wrong-ordinary-residual-oracle',action='store_true')
 args=p.parse_args()
 print(json.dumps(compare(parse(verify_baseline(args.archive))),sort_keys=True,separators=(',',':')))
