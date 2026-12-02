#!/usr/bin/env python3
"""Classify W2 residual bytes with explicit evidence; do not extend CFG by guesses."""
import argparse,collections,csv,hashlib,importlib.util,json,re,zipfile
from pathlib import Path
BASELINE='6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f'
def write_csv(path,columns,rows):
 with path.open('w',newline='') as f:w=csv.writer(f,lineterminator='\n');w.writerow(columns);w.writerows(rows)
def main(root,baseline,out):
 root=root.resolve();out.mkdir(parents=True,exist_ok=True)
 with zipfile.ZipFile(baseline) as z:
  backups=[z.read(x) for x in z.namelist() if x.endswith(('orico_spi_1.bin','orico_spi_2.bin'))]
 assert len(backups)==2 and backups[0]==backups[1] and hashlib.sha256(backups[0]).hexdigest()==BASELINE
 c=backups[0][0x10000:0x1df65];assert c==backups[0][0x30000:0x3df65]
 asm={int(x[:4],16):x[6:] for x in (root/'phase15/out/w2_LOCAL.asm').read_text().splitlines() if '.db ' not in x}
 spec=importlib.util.spec_from_file_location('audit16',root/'phase2/audit.py');audit=importlib.util.module_from_spec(spec);spec.loader.exec_module(audit)
 occupied=set();previous=set()
 for p,i in asm.items():
  size,text,_=audit.dec(c,p);assert i==text and not occupied.intersection(range(p,p+size));occupied.update(range(p,p+size))
 gaps=[(int(r['start'],16),int(r['end_exclusive'],16)) for r in csv.DictReader((root/'phase15/out/w2_gaps.csv').open())]
 for s,e in gaps:assert not previous.intersection(range(s,e));previous.update(range(s,e))
 assert not previous&occupied and len(previous)==2609 and len(previous|occupied)==len(c)
 used=set();rows=[];switches=[];descriptors=[];orphans=[]
 def add(s,e,kind,evidence):
  assert s<e and set(range(s,e))<=previous and not used.intersection(range(s,e)),(s,e,kind)
  used.update(range(s,e));rows.append((f'{s:04X}',f'{e:04X}',e-s,kind,evidence))
 # Inline 4-byte values, copied by the return-address consuming helper 5A62.
 for s,e in gaps:
  if asm.get(s-3)=='LCALL 0x5A62':
   assert e-s==4;add(s,e,'inline_constant','CPU %04X calls 5A62; 4 MOVC reads, return address advanced by 4'%(s-3))
  elif asm.get(s-3) in ('LCALL 0x5A93','LCALL 0x5AB9'):
   width=1 if asm[s-3].endswith('5A93') else 2;p=s;keys=set();n=0
   while True:
    assert p+2<=e;t=int.from_bytes(c[p:p+2],'big');p+=2
    if not t:
     assert p+2==e;t=int.from_bytes(c[p:p+2],'big');assert t in asm;switches.append((f'{s-3:04X}',f'{s:04X}',width,'default',f'{t:04X}'));break
    assert p+width<=e and t in asm;k=int.from_bytes(c[p:p+width],'big');assert k not in keys;keys.add(k);p+=width;n+=1;switches.append((f'{s-3:04X}',f'{s:04X}',width,f'{k:0{width*2}X}',f'{t:04X}'))
   add(s,e,'inline_switch',f'{n} unique keys + default; every target is an existing instruction boundary')
 # USB descriptor chains: validate bLength, wTotalLength and descriptor boundaries.
 def config(s,kind):
  assert c[s]==9 and c[s+1] in (2,7);end=s+int.from_bytes(c[s+2:s+4],'little');p=s;sub=[];interfaces=[]
  while p<end:
   n,t=c[p:p+2];assert n>=2 and p+n<=end;sub.append((p,n,t))
   if t==4:assert n==9;interfaces.append(c[p+2:p+9]);
   if t==5:assert n==7
   p+=n
  assert p==end and interfaces and len({i[0] for i in interfaces})==c[s+4]
  add(s,end,'usb_descriptor',f'{kind}, length {end-s}, {len(sub)} descriptors, protocol '+','.join(f'{i[5]:02X}' for i in interfaces))
  descriptors.append((f'{s:04X}',f'{end:04X}',kind,len(sub),';'.join(f'{i[0]}/{i[1]}/{i[5]:02X}' for i in interfaces)))
  return end
 for s in (0x5712,0x578b,0x582e,0x584e,0x7d8f,0x7dbb,0x7ddb):config(s,'configuration' if c[s+1]==2 else 'other_speed_configuration')
 for s in (0x57e0,0x58a2,0x58a6,0x58c8,0x7dfb):
  n,t=c[s:s+2];assert t==3 and n>=4 and n%2==0
  if s!=0x58a2 and s!=0x58c8:assert c[s+2:s+n].decode('utf-16le').isprintable()
  add(s,s+n,'usb_descriptor','string descriptor length/type and UTF-16LE structure' if s not in (0x58a2,0x58c8) else 'language/string descriptor structure only')
 for s,t,n in ((0x580a,1,18),(0x581c,1,18),(0x586e,6,10)):
  assert c[s:s+2]==bytes((n,t));add(s,s+n,'usb_descriptor',f'fixed USB descriptor type {t}, length {n}')
 s=0x5878;assert c[s:s+2]==b'\x05\x0f';e=s+int.from_bytes(c[s+2:s+4],'little');p=s+5;caps=0
 while p<e:
  n,t=c[p:p+2];assert n>=3 and t==0x10 and p+n<=e;p+=n;caps+=1
 assert p==e and caps==c[s+4];add(s,e,'usb_descriptor','BOS total length and capability count match')
 # Sense table referenced by arithmetic at 5682..56C2; table extent inferred from following string.
 s,e=0x5beb,0x5cae;assert c[e:e+11]==b'Virtual CD\0' and (e-s)%3==0
 assert asm[0x5682]=='MOV 0xF0,#0x03' and asm[0x5686]=='ADD A,#0xEB' and asm[0x568c]=='ADDC A,#0x5B'
 assert all(c[p]<=0x0f for p in range(s,e,3));add(s,e,'sense_table_candidate',f'{(e-s)//3} structurally plausible triplets; index arithmetic 5682..56C2; extent inferred, input bounds unproved')
 # ASCII groups, no executable entry inferred from textual shape.
 for s,e in ((0x001e,0x0022),(0x0026,0x002a),(0x5bdc,0x5beb),(0x5cae,0x5ccb),(0x92e8,0x935f),(0xafbb,0xafff),(0xb212,0xb252),(0xbdb2,0xbde2),(0xc598,0xc5c0),(0xcd60,0xcd7e),(0xd421,0xd436)):
  assert all(x in (0,10,13) or 32<=x<=126 for x in c[s:e]);add(s,e,'ascii_data_candidate','printable ASCII/NUL, no claim of complete consumer map')
 assert c[0xde75:0xde7d]==bytes(1<<i for i in range(8)) and any(x=='MOV DPTR,#0xDE75' for x in asm.values());add(0xde75,0xde7d,'bitmask_table','eight one-hot bytes, literal DPTR references')
 # Zero padding and structured descriptor-adjacent bytes are kept separate.
 for s,e in ((0x58cc,0x58d5),):
  assert not any(c[s:e]);add(s,e,'zero_data','zero run; purpose unknown')
 # Candidate code-shaped residuals, not promoted to reachable graph. Reencode
 # every instruction and check control targets against existing/local boundaries.
 from sys import path;path.insert(0,str(root/'phase13'));from assemble_w1 import Assembler
 encoder=Assembler(root/'phase2/audit.py')
 for s,e in ((0x8f17,0x8f93),(0x9c76,0x9cdf),(0x9e75,0x9ed8),(0xa77f,0xa7d1),(0xacb2,0xacfb),(0xaea8,0xaeee),(0xbbef,0xbc22),(0xbf89,0xbfb7),(0xc637,0xc65e),(0xc96a,0xc98e),(0xceb7,0xced2),(0xd183,0xd19b),(0xd7bd,0xd7df),(0xde52,0xde5b),(0xdefa,0xdf08),(0xdf48,0xdf4b),(0xdf4d,0xdf4f),(0xdf60,0xdf61),(0xdf62,0xdf65)):
  p=s;local=set();targets=[];n=0
  while p<e:
   size,ins,t=audit.dec(c,p);assert encoder.encode(p,ins)==c[p:p+size];local.add(p);n+=1
   if t is not None:targets.append(t)
   p+=size
  assert p==e and (ins in ('RET','RETI') or ins.startswith('LJMP '));bad=[t for t in targets if t not in local and t not in asm]
  add(s,e,'orphan_code_candidate',f'{n} reencoded instructions; {len(bad)} targets outside local/existing CFG; entry not proven');orphans.append((f'{s:04X}',f'{e:04X}',e-s,n,len(bad),';'.join(f'{t:04X}' for t in bad)))
 # Remaining contiguous holes: no fabricated labels.
 for s,e in gaps:
  p=s
  while p<e:
   if p in used:p+=1;continue
   a=p
   while p<e and p not in used:p+=1
   add(a,p,'unknown','no sufficient provenance or validated structure')
 assert used==previous
 write_csv(out/'w2_residual.csv',['start','end_exclusive','size','classification','evidence'],sorted(rows));write_csv(out/'w2_switches.csv',['call','table','key_width','key','target'],switches);write_csv(out/'w2_usb_descriptors.csv',['start','end_exclusive','kind','descriptor_count','interface_alt_protocol'],descriptors);write_csv(out/'w2_orphans.csv',['start','end_exclusive','bytes','instructions','unresolved_direct_targets','targets'],orphans)
 # Inventory calls to generic-pointer helpers. Use only a bounded previous
 # instruction window as evidence, not a proof of runtime kind. A0 literal
 # SFR accesses (traditional P2) are absent; cannot determine physical page.
 calls=[];items=sorted(asm.items())
 for j,(p,ins) in enumerate(items):
  if ins not in ('LCALL 0x59F7','LCALL 0x5A10'):continue
  prev=items[max(j-20,0):j];defs=[(q,i) for q,i in prev if i.startswith(('MOV R3,','MOV 0x03,'))]
  q,i=defs[-1] if defs else (None,'');calls.append((f'{p:04X}',ins.split()[-1],'' if q is None else f'{q:04X}',i,'local syntactic writer only; not all-path provenance'))
 a0=[(p,i) for p,i in items if re.search(r'(?<!#)\b0xA[0-7]\b',i)]
 write_csv(out/'w2_pointer_calls.csv',['call','helper','prior_writer','instruction','scope'],calls)
 totals=collections.Counter();
 for r in rows:totals[r[3]]+=r[2]
 result={'baseline':BASELINE,'candidate_cfg_bytes':len(occupied),'candidate_cfg_instructions':len(asm),'residual_bytes':len(previous),'classification_bytes':dict(totals),'switch_tables':len({r[1] for r in switches}),'switch_entries_including_defaults':len(switches),'orphan_candidate_instructions':sum(r[3] for r in orphans),'pointer_helper_direct_calls':len(calls),'literal_A0_A7_operands':len(a0),'scope':'offline structural classification; no new reachable roots, no physical SFR page mapping'}
 (out/'residual_summary.json').write_text(json.dumps(result,indent=2,sort_keys=True)+'\n');print(result)
if __name__=='__main__':
 p=argparse.ArgumentParser();p.add_argument('root',type=Path);p.add_argument('baseline',type=Path);p.add_argument('out',type=Path);a=p.parse_args();main(a.root,a.baseline,a.out)
