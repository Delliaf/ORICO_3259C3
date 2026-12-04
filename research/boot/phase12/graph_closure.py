#!/usr/bin/env python3
"""Offline fixed-point expansion of W1 candidate graph. No device I/O, no firmware writes.
SFR-pair edges are candidates only; never infer context equivalence or physical rail mapping.
"""
from pathlib import Path
from phase3 import expand, dispatch_pairs, immediate_pairs, paired_xram, immediate_registrations
from w1_flow import decoder,trace
from complete_gpio import extend

def discover(c,dec,bank):
 n,e,s,*_=expand(c,dec,bank)
 if bank: n,e1,_=extend(c,dec,n);e|=e1
 before=set(n); proof=[]; rejected=[]; tried=set(); i=0
 while True:
  roots={}
  for p,h,l in dispatch_pairs(c,n):
   for q,t in immediate_pairs(c,n,h,l):
    if t not in n and 0<t<len(c):roots.setdefault(t,[]).append((q,p,f'direct-pair {h:02X}:{l:02X}'))
  reg={a:p for p,a in immediate_registrations(c,n,e,bank)}
  for q,a,t in paired_xram(c,n):
   if a in reg and t not in n and 0<t<len(c): roots.setdefault(t,[]).append((q,reg[a],f'list-slot {a:04X}'))
  if not roots:break
  added=0;i+=1
  for t,why in sorted(roots.items()):
   if t in n or t in tried:continue
   tried.add(t)
   n2,e2,s2=trace(c,dec,[t],n,bank);bad=sorted((p,k) for p,k in s2 if k in ('overlap','truncated/reserved','outside','invalid-inline-switch'))
   if bad:rejected.append((t,why,bad));continue
   dn=len(n2)-len(n);db=sum(v[0] for p,v in n2.items() if p not in n);proof.append((i,t,why,dn,db));added+=dn;n=n2;e|=e2;s|=s2
  if not added:break
 return n,e,s,before,proof,rejected

import argparse, csv, hashlib, itertools, json, unittest, sys, re
from collections import Counter
from phase3_checks import VM as SwitchVM, parse_table, get_banks
from vm_w1 import VM
from vendor_compare import checked, load_image, BASELINE
from register_compare import local_xdata

def hx(x):return f'{x:04X}'
def csvout(path,fields,rows):
 with path.open('w',newline='',encoding='utf-8') as f:w=csv.writer(f);w.writerow(fields);w.writerows(rows)
def gap_ranges(c,n):
 owned={i for p,v in n.items() for i in range(p,p+v[0])};start=None
 for i in range(len(c)+1):
  if i<len(c) and i not in owned:
   if start is None:start=i
  elif start is not None:yield start,i;start=None

def data_regions(c,n,bank):
 # Only exact table boundaries or explicitly identified string pools. Pools are probable data,
 # not proof all bytes are unreachable; classify zero runs separately, never count as code.
 out=[]
 if not bank:
  for p,v in sorted(n.items()):
   if v[1]=='LCALL 0x7CE6':
    tab,default,end=parse_table(c,p+3);out.append((p+3,end,'inline-switch-data',f'LCALL at {p:04X}, parsed terminator and default'))
   if v[1]=='LCALL 0x7CB5':out.append((p+3,p+7,'inline-constant-data',f'LCALL at {p:04X}, four inline bytes'))
  pools=[(0x3d55,0x4074),(0x5ef3,0x6098),(0x8610,0x869d),(0x955d,0x95a5),(0x970a,0x9747),(0xa63c,0xa65e),(0xa982,0xa999)]
  look=[(0x9747,0x974f),(0xaba1,0xabb1)]
 else:
  end=c.index(b'clk=\x00',0x1a21)+5
  pools=[(0x038e,0x0646),(0x0d33,0x0e99),(0x125b,0x1322),(0x1a21,end)]
  look=[(end,end+8),(0x26bd,0x26cd)]
 for a,b in pools:
  assert all(x in (0,8,9,10,13) or 32<=x<=126 for x in c[a:b]) and c[b-1]==0
  refs=[p for p in sorted(n) if c[p]==0x7e and p+2 in n and c[p+2]==0x7f and p+4 in n and c[p+4:p+7]==bytes((0x12,0x9c,0xea) if bank==0 else (0x12,0x21,0x14)) and a<=c[p+1]*256+c[p+3]<b]
  assert refs,(bank,a,b)
  out.append((a,b,'probable-string-pool',f'{len(refs)} aligned logger calls; printable/control/NUL extent'))
 for a,b in look:
  literal=c[a:b];assert literal in (b'0123456789ABCDEF',bytes((1,2,4,8,16,32,64,128)))
  refs=[p for p in n if c[p:p+3]==b'\x90'+a.to_bytes(2,'big')]
  out.append((a,b,'lookup-data-candidate',f'{len(refs)} aligned DPTR literal references; table shape'))
 return out

def classified_gaps(c,n,bank,dec):
 regions=data_regions(c,n,bank);owner={i for p,v in n.items() for i in range(p,p+v[0])};labels={}
 for a,b,k,note in regions:
  assert 0<=a<b<=len(c) and not owner.intersection(range(a,b)),(bank,a,b,k)
  for p in range(a,b):
   assert p not in labels;labels[p]=(k,note)
 rows=[]
 for a,b in gap_ranges(c,n):
  p=a
  while p<b:
   if p in labels:
    k,note=labels[p];q=p+1
    while q<b and labels.get(q)==(k,note):q+=1
   elif c[p]==0:
    q=p+1
    while q<b and q not in labels and c[q]==0:q+=1
    k,note='zero-bytes','Observed zero bytes; not proof of executable free space'
   else:
    q=p+1
    while q<b and q not in labels:
     if c[q:q+16]==bytes(16):break
     q+=1
    # Linear decode is only a shape check; no new entry root is created.
    j=p;ends=[];valid=True
    while j<q:
     size,ins,t=dec(c,j)
     if size<1 or j+size>q or ins.split()[0] in ('DB','RESERVED'):valid=False;break
     ends.append(ins);j+=size
    if valid and ends[-1] in ('RET','RETI'):
     k,note='orphan-code-shaped','Linear decode ends in RET/RETI; no established incoming edge'
    else:k,note='unclassified','No sufficient code/data provenance'
   rows.append((bank,hx(p),hx(q),q-p,k,note));p=q
 return rows

COUNTS={}
class Tests(unittest.TestCase):
 def test_baseline_and_graph(self):
  for bank,(c,(n,e,s,before,proof,rejected)) in enumerate(zip(B,G)):
   owned=set()
   for p,(size,ins,t) in n.items():
    r=set(range(p,p+size));self.assertFalse(r&owned);self.assertLessEqual(p+size,len(c));owned|=r
   self.assertEqual(len(n),(20783,4014)[bank]);self.assertEqual(len(owned),(42195,8283)[bank]);self.assertFalse(rejected)
   self.assertEqual(len(proof),(59,4)[bank]);self.assertEqual(len(before),(10922,3988)[bank]);self.assertEqual(len(c),(44540,10236)[bank]);
   self.assertEqual(len(owned)+sum(r[3] for r in GAP if r[0]==bank),len(c))
   for p,h,l in dispatch_pairs(c,n):
    for q,t in immediate_pairs(c,n,h,l):
     if 0<t<len(c):self.assertIn(t,n)
  COUNTS['graph_partition_banks']=2
 def test_all_switch_keys(self):
  c=B[0];n,e,*_=G[0];count=0
  for site in (0x0db4,0x0e07,0x1093,0x1643,0x474e,0x89d2):
   self.assertEqual(n[site][2],0x7ce6);tab,default,end=parse_table(c,site+3)
   self.assertEqual({t for p,t,k in e if p==site and k=='inline-switch'},set(tab.values())|{default})
   self.assertTrue(all(t in n for t in (*tab.values(),default)))
   for key in range(256):
    v=SwitchVM(c);v.a=key;v.pushpc(site+3);self.assertEqual(v.run(0x7ce6),('jump',tab.get(key,default)));self.assertEqual(v.sp,0x40);count+=1
  COUNTS['all_inline_switch_keys']=count
 def test_callback_wrappers(self):
  c=B[0];n=G[0][0];count=0
  for start,hi,lo,context,ret in [(0xab27,0xb3,0xb2,0,0xab38),(0xab39,0xb3,0xb2,1,0xab4a),(0xab4b,0xb3,0xb2,2,0xab5c),(0xabf1,0x14,0x15,None,0xabff)]:
   ts={t for _,t in immediate_pairs(c,n,hi,lo)}|{0,0xffff}
   for t,gate in itertools.product(sorted(ts),(0,1,255)):
    v=SwitchVM(c);v.put(hi,t>>8);v.put(lo,t&255);v.x[0xea5b]=gate;v.put(0x9b,0xa5)
    self.assertEqual(v.run(start),('ret',ret) if gate else ('jump',t));self.assertEqual(v.get(0x9b),0xa5 if context is None else context);self.assertFalse(v.writes);count+=1
  COUNTS['callback_dispatch_cases']=count
 def test_register_e792(self):
  c=B[0];count=0
  for gate in range(256):
   v=VM(c,{0xe79c:gate},{0xa8:0x80});self.assertEqual(v.run(0xa87e,stub=(0x97d7,)),('ret',0xa899));self.assertEqual(v.writes,[(0xe79c,1)] if gate==0 else [])
   if gate==0:self.assertEqual((v.get(0x4c),v.get(0x4d),v.get(0x14),v.get(0x15)),(0xe7,0x92,0x99,0xa2));self.assertEqual([x[1] for x in v.calls],[0x97d7])
   else:self.assertFalse(v.calls)
   count+=1
  COUNTS['e792_registration_gate']=count
 def test_e7c9_registration(self):
  c=B[0];count=0
  for gate in range(256):
   v=VM(c,{0xe7c9:gate},{0xa8:0x80});self.assertEqual(v.run(0xa61a,stub=(0x97d7,)),('ret',0xa63b));self.assertEqual(v.writes,[(0xe7c9,1),(0xf99f,0x3f)] if not gate else [])
   if not gate:self.assertEqual((v.get(0x4c),v.get(0x4d),v.get(0x5e),v.get(0x5f)),(0xe7,0xc2,0x4c,0x1e));self.assertEqual([x[1] for x in v.calls],[0x97d7])
   else:self.assertFalse(v.calls)
   count+=1
  COUNTS['e7c9_registration_gate']=count
 def test_e7c9_release(self):
  c=B[0];count=0
  for val in range(256):
   v=VM(c,{0xfcdb:val,0xe7c9:1},{0xa8:0x80});self.assertEqual(v.run(0xa8eb,stub=(0x9483,)),('ret',0xa904));self.assertEqual(v.writes,[(0xfcdb,val|0x80),(0xe7c9,0)]);self.assertEqual((v.get(0x48),v.get(0x49)),(0xe7,0xc2));self.assertEqual([x[1] for x in v.calls],[0x9483]);count+=1
   v=VM(c,{0xe7c9:val});self.assertEqual(v.run(0xad3a,stub=(0x9cb1,)),('ret',0xad43));self.assertEqual([x[1] for x in v.calls],[] if val else [0x9cb1]);self.assertFalse(v.writes);count+=1
  COUNTS['e7c9_release_and_wait_gate']=count
 def test_recovery_tail(self):
  # 4 port-like indices, all mask bytes, 8 illustrative selectors, 2 initial event values.
  # Only unlink, LED helper, final helper are stubbed. All other code executes in flat XDATA.
  c=B[0];count=0
  for port,mask,sel,ev in itertools.product(range(4),range(256),(0,1,2,4,8,0x80,0xb4,255),(0,0x55)):
   v=VM(c,{0xfcd8:mask,0xe788:ev},{0x96:port,0xa6:sel,0xa8:0x80});self.assertEqual(v.run(0x9cb1,stub=(0x9483,0x921a,0x587c)),('ret',0x9ce9));self.assertEqual(v.writes,[(0xecab+port,0),(0xfcd8,mask&(~sel&255)),(0xebc6+port,0),(0xfdfa,0xc0),(0xe788,ev|sel),(0xfdf4,0)])
   self.assertEqual(v.get(0x48)*256+v.get(0x49),0xec8c+6*port);self.assertEqual(v.get(0xa1),0x80);count+=1
  COUNTS['recovery_tail_flat_model']=count
 def test_not_pointer_roots(self):
  c=B[0];n=G[0][0];owner={i:p for p,v in n.items() for i in range(p,p+v[0])};pairs={a:(p,t) for p,a,t in paired_xram(c,n)}
  for a,t in [(0xffe0,0x2a16),(0xffe4,0x9e34),(0xffe8,0x350a),(0xfc04,0x33e9),(0xec88,0x0c0e)]:self.assertEqual(pairs[a][1],t);self.assertIn(t,owner);self.assertNotEqual(t,owner[t])
  COUNTS['false_pointer_counterexamples']=5

def main():
 global B,G,GAP
 ap=argparse.ArgumentParser();ap.add_argument('baseline');ap.add_argument('audit');ap.add_argument('out',type=Path);a=ap.parse_args();a.out.mkdir(parents=True,exist_ok=True)
 base=checked(load_image(a.baseline),BASELINE);B=get_banks(base);D=decoder(a.audit);G=[discover(c,D,i) for i,c in enumerate(B)];GAP=[];roots=[];switches=[];dispatch=[];regs=[];references=[];sfr=[];summ=[]
 for bank,(c,(n,e,s,before,proof,rejected)) in enumerate(zip(B,G)):
  GAP.extend(classified_gaps(c,n,bank,D))
  for r,t,why,dn,db in proof:
   for q,p,k in why:roots.append((bank,r,hx(t),hx(q),hx(p),k,dn,db))
  for p,h,l in dispatch_pairs(c,n):
   for q,t in immediate_pairs(c,n,h,l):dispatch.append((bank,hx(p),f'{h:02X}:{l:02X}',hx(q),hx(t),t in n,'candidate, context unresolved' if h>=128 or l>=128 else 'direct IRAM pair candidate'))
  if bank==0:
   for p,v in sorted(n.items()):
    if v[1]=='LCALL 0x7CE6':
     tab,default,end=parse_table(c,p+3)
     for key,t in sorted(tab.items()):switches.append((hx(p),hx(p+3),hx(end),f'{key:02X}',hx(t)))
     switches.append((hx(p),hx(p+3),hx(end),'default',hx(default)))
  for p,addr,op,value,anchor in local_xdata(c,n):
   if addr in (0xe792,0xe79c,0xe7c9,0xe7c2,0xe788,0xfcdb,0xfcd8,0xf99f,0xfdfa,0xfdf4):regs.append((bank,hx(p),hx(addr),op,'' if value is None else f'{value:02X}',hx(anchor)))
  for p,(size,ins,t) in sorted(n.items()):
   if re.search(r'(?<![#0-9A-F])0xA6(?![0-9A-F])',ins):sfr.append((bank,hx(p),ins,'write' if ins.startswith('MOV 0xA6,') else 'read'))
  owner={i:p for p,v in n.items() for i in range(p,p+v[0])}
  for p,addr,t in paired_xram(c,n):
   if t not in n and 0<t<len(c):references.append((bank,hx(p),hx(addr),hx(t),hx(owner[t]) if t in owner else '', 'inside instruction; not entry' if t in owner else 'no established code consumer'))
  # Full derived listing remains local. Publish compact statistics and selected evidence only.
  counts=Counter();
  for row in GAP:
   if row[0]==bank:counts[row[4]]+=row[3]
  summ.append(dict(bank=bank,previous_nodes=len(before),previous_bytes=sum(n[p][0] for p in before),nodes=len(n),code_bytes=len(owner),payload_bytes=len(c),candidate_roots=len(proof),rounds=max((r[0] for r in proof),default=0),rejected=len(rejected),indirect_sites=sum(v[1]=='JMP @A+DPTR' for v in n.values()),edges=len(e),gap_bytes=dict(sorted(counts.items()))))
  csvout(a.out/f'bank{bank}_graph_LOCAL.csv',['offset','size','instruction','target','new'],((hx(p),v[0],v[1],'' if v[2] is None else hx(v[2]),p not in before) for p,v in sorted(n.items())))
  csvout(a.out/f'bank{bank}_edges_LOCAL.csv',['source','target','kind'],((hx(p),hx(t),k) for p,t,k in sorted(e)))
 for name,fields,rows in [('new_roots.csv',['bank','round','target','writer','dispatcher_or_registration','kind','new_instructions_for_root','new_bytes_for_root'],roots),('gap_map.csv',['bank','start','end_exclusive','bytes','classification','evidence'],GAP),('switch_cases.csv',['call','table_start','table_end','key','target'],switches),('dispatcher_candidates.csv',['bank','dispatch','pair','writer','target','decoded','evidence'],dispatch),('recovery_refs.csv',['bank','offset','xdata','op','value','anchor'],sorted(set(regs))),('unresolved_pointer_literals.csv',['bank','writer','xdata','value','covering_instruction','disposition'],references),('sfr_a6_refs.csv',['bank','offset','instruction','access'],sfr)]:csvout(a.out/name,fields,rows)
 with (a.out/'tests.txt').open('w',encoding='utf-8') as f:r=unittest.TextTestRunner(stream=f,verbosity=2).run(unittest.defaultTestLoader.loadTestsFromTestCase(Tests))
 summary={'baseline':BASELINE,'banks':summ,'switch_cases_including_default':len(switches),'dispatcher_candidate_rows':len(dispatch),'sfr_a6_rows':len(sfr),'tests_run':r.testsRun,'tests_pass':r.wasSuccessful(),'cases':COUNTS,'total_cases':sum(COUNTS.values()),'physical_validation':False}
 (a.out/'summary.json').write_text(json.dumps(summary,indent=2,sort_keys=True)+'\n');print(json.dumps(summary,indent=2));return int(not r.wasSuccessful())
if __name__=='__main__':sys.exit(main())
