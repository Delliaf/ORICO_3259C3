"""Original immutable W2 true LCALL 858E callers, native RETURN to caller.

Real original source entry at 4B91 (through 4BAF) or C7DC (through C7E2).
No staged PC858E and no synthetic interrupt. XDATA7CFC byte vs W1C are
explicit alternative hypothetical peripheral responses, not hardware evidence.
Root PCs and input bytes are selected; ordinary reset admission is not proven.
"""
import argparse,itertools,json,sys
from dataclasses import replace
from pathlib import Path
from emulator.tools.w2_bab8 import BASELINE,verify_baseline
from emulator.memory.spi import parse
from emulator.memory.code_map import CodeMap
from emulator.runner import CpuSession
from emulator.hardware.bus import Bus,Region,BusFault

SRC=0x858e
ALLOWED={
 (0x4b94,'r',0x3450),(0x4ba0,'w',0x3487),(0x4ba7,'w',0x3487),
 (0x4bab,'r',0x3417),(0x4bae,'w',0x3417),
 (0xc7df,'r',0x7e20),(0x8593,'w',0x7cfc),
 (0x859a,'r',0x7cfc),(0x85c5,'r',0x7cfc),(0x85f0,'r',0x7cfc)
}
class SourceBus(Bus):
 def __init__(self,status,mode,x3450,x3417,x7e20):
  assert mode in ('ordinary','W1C')
  regs={0x7cfc:status,0x3450:x3450,0x3487:0xb6,0x3417:x3417,0x7e20:x7e20}
  super().__init__(tuple(Region(a,a,'explicit original input fixture, NOT silicon-peripheral proof',reset=regs[a]) for a in sorted(regs)))
  self.mode=mode;self.pc=None;self.sites=[];self.x7cfcwrites=[]
 def read(self,a):
  site=(self.pc,'r',a)
  if site not in ALLOWED:raise BusFault(f'unknown read {site}')
  self.sites.append(site)
  return super().read(a)
 def write(self,a,v):
  site=(self.pc,'w',a)
  if site not in ALLOWED:raise BusFault(f'unknown write {site}')
  self.sites.append((self.pc,'w',a,v))
  if a==0x7cfc:
   before=self.values[a]
   super().write(a,v)
   if self.mode=='W1C':self.values[a]=before & (0xff^v)
   self.x7cfcwrites.append((self.pc,before,v,self.values[a]))
   return
  return super().write(a,v)
 def step(self,c):
  assert self.pc is None;self.pc=c.pc
  try:return c.step()
  finally:self.pc=None

def one(im,view,rb,caller,status,mode,seed,variable,x3417):
 assert caller in ('4b91','c7dc')
 code=im.code(view,2)
 assert code[0x4baf:0x4bb2]==code[0xc7e2:0xc7e5]==bytes.fromhex('12 85 8e')
 assert code[0x4b91:0x4b95]==bytes.fromhex('90 34 50 e0')
 assert code[0xc7dc:0xc7e2]==bytes.fromhex('90 7e 20 e0 70 12')
 assert code[SRC:0x8597]==bytes.fromhex('90 7c fc 74 01 f0 12 de d7')
 assert code[0xded7:0xdede]==bytes.fromhex('c2 7c c2 7d c2 75 22')
 x3450=variable if caller=='4b91' else 0
 x7e20=variable if caller=='c7dc' else 0
 b=SourceBus(status,mode,x3450,x3417,x7e20)
 entry=int(caller,16)
 final=(0x4bb4 if caller=='4b91' else (0xc7ea if variable==0 else 0xc7f4))
 with CpuSession(CodeMap.image_view(im,view,2),entry,bus=b,ie_map=(),startup_latches='w2-reconnect') as c:
  s=c.snapshot();i=bytearray(s.iram);r=bytearray(s.sfr)
  i[0x2f]=seed;i[0x2e]=seed
  r[1]=0x6f;r[0x50]=rb<<3
  c.restore(replace(s,iram=bytes(i),sfr=bytes(r)))
  visits=[]
  for _ in range(90):
   if c.pc==final:break
   op=b.step(c)
   assert op['reason']=='ok',('original strict refusal',op,caller,variable,status,mode)
   visits.append(op['pc'])
  else:raise AssertionError(('original bounded caller return',hex(c.pc),caller,variable))
  assert c.pc==final
  executed=(caller=='4b91' or variable==0)
  assert (0x858e in visits)==executed
  assert (0x8593 in visits)==executed
  assert (0xded7 in visits)==executed
  assert (0xdedd in visits)==executed
  assert (0x85f0 in visits)==executed
  assert (0x4baf in visits)==(caller=='4b91')
  assert (0xc7e2 in visits)==(caller=='c7dc' and variable==0)
  if executed:
   assert [p for p in (0x859a,0x85c5,0x85f0) if p in visits]==[0x859a,0x85c5,0x85f0]
   expected_source=1 if mode=='ordinary' else status & 0xfe
   assert b.x7cfcwrites==[(0x8593,status,1,expected_source)]
   assert b.values[0x7cfc]==expected_source
   assert c.state()['iram'][0x2f] & 0x30==0
   assert c.state()['iram'][0x2e] & 0x20==0
  else:
   assert b.x7cfcwrites==[] and b.values[0x7cfc]==status
   assert c.state()['iram'][0x2f]==seed and c.state()['iram'][0x2e]==seed
  if caller=='4b91':
   assert 0x4baf in visits and 0x4bb2 in visits
   assert b.values[0x3487]==max(variable-1,0)
   # Stock JC-at-4B99 zero branch performs 3417 OR08; nonzero
   # case executes SJMP 4BA1 that SKIPS the entire 3417 branch.
   assert (0x4ba8 in visits)==(variable==0)
   assert b.values[0x3417]==(x3417|8 if variable==0 else x3417)
  else:
   assert b.values[0x3487]==0xb6 and b.values[0x3417]==x3417
   if variable==0:assert 0xc7e5 in visits and 0xc7ea not in visits
   else:assert visits==[0xc7dc,0xc7df,0xc7e0]
  if '--wrong-callsite-oracle' in sys.argv[2:] and caller=='c7dc' and variable!=0:
   assert 0xc7e2 in visits,'wrong original C7DC nonzero x7E20 still calls source'
  if '--wrong-source-W1C-oracle' in sys.argv[2:] and mode=='W1C' and executed:
   assert b.values[0x7cfc]&1,'wrong W1C writes always set bit0'
  if '--wrong-zero-decrement-oracle' in sys.argv[2:] and caller=='4b91' and variable==0:
   assert b.values[0x3487]==0xff,'wrong saturated zero decrement wraps'
  return dict(view=view,register_bank=rb,caller=caller,x7e20=x7e20,x3450=x3450,
    x3417=f'{x3417:02x}',initial_x7cfc=f'{status:02x}',model=mode,
    initial_IRAM_software_mask=f'{seed:02x}',
    original_LCALL_858E=int(executed),original_DED7_clear=int(executed),
    after_x7cfc=f'{b.values[0x7cfc]:02x}',
    after_x3487=f'{b.values[0x3487]:02x}',after_x3417=f'{b.values[0x3417]:02x}',
    stop=f'{final:04x}',original_native_instructions=len(visits),
    site_accesses=len(b.sites),stack_SP=f'{c.state()["sfr"][1]:02x}')

def compare(im):
 rows=[]
 for view,rb,status,mode,seed in itertools.product((0,1),range(4),(0,1,2,3),('ordinary','W1C'),(0,0x30)):
  for x3450,x3417 in itertools.product((0,1,2,0xff),(0,0xf0)):
   rows.append(one(im,view,rb,'4b91',status,mode,seed,x3450,x3417))
  for x7e20 in (0,1):
   rows.append(one(im,view,rb,'c7dc',status,mode,seed,x7e20,0))
 assert len(rows)==1280
 # Interleave views in large groups; compare matched stable rows sans view
 half=len(rows)//2
 assert rows[:half]==[{**r,'view':0} for r in rows[half:]]
 direct=sum(r['original_LCALL_858E'] for r in rows)
 assert direct==1152
 assert sum(r['caller']=='c7dc' and r['original_LCALL_858E']==0 for r in rows)==128
 assert sum(r['caller']=='4b91' and r['x3450']==0 for r in rows)==256
 return dict(baseline=BASELINE,cases=len(rows),
    original_direct_LCALL_858E_sites=['4baf','c7e2'],
    original_native_instructions=sum(r['original_native_instructions'] for r in rows),
    genuine_original_caller_to_source_to_DED7_completed=direct,
    original_c7dc_x7e20_nonzero_refusals=128,
    original_4b91_zero_saturated_values=256,
    original_source_858e_entries=direct,
    original_DED7_clear_subcalls=direct,
    rows=rows,hardware_validated=False,
    scope='original native 4B91 and C7DC upstream caller PCs, real original LCALL858E->DED7->RET to caller; selected entry and virtual XDATA inputs, no ordinary reset ingress or physical 7CFC semantics')
if __name__=='__main__':
 p=argparse.ArgumentParser();p.add_argument('archive',type=Path)
 p.add_argument('--wrong-callsite-oracle',action='store_true')
 p.add_argument('--wrong-source-W1C-oracle',action='store_true')
 p.add_argument('--wrong-zero-decrement-oracle',action='store_true');args=p.parse_args()
 print(json.dumps(compare(parse(verify_baseline(args.archive))),sort_keys=True,separators=(',',':')))
