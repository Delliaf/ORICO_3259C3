#!/usr/bin/env python3
"""Phase15 refinement only: conditional edges, no new roots or hardware assumptions.
Preserve the earlier call barriers. A bounded candidate CFG remains conditional.
"""
import argparse,functools,sys,json,csv,collections
from pathlib import Path

def install(root):
 sys.path.insert(0,str(root.resolve()/'phase15'));import flow15 as f
 old=f.refine
 @functools.lru_cache(maxsize=16384)
 def cmp(x,y,taken):
  if not taken:
   m=x&y;return m,m,1 if m else 0
  a=x&~y if y.bit_count()==1 else x
  b=y&~x if x.bit_count()==1 else y
  if not a or not b:return 0,0,0
  amin=(a&-a).bit_length()-1;bmin=(b&-b).bit_length()-1
  amax=a.bit_length()-1;bmax=b.bit_length()-1
  return a,b,(2 if amin<bmax else 0)|(1 if amax>bmin else 0)
 def narrow(s,k,v):
  if k is None:return s
  v&=s.get(k,f.top(k))
  if not v:return None
  f.setk(s,k,v);return s
 def refine(s,r,t,q):
  op,d,u=f.parse(r)
  if r['target']==q:return s
  taken=t==r['target']
  if op=='CJNE':
   x,y,cy=cmp(f.get(s,d),f.get(s,u),taken);v=s.copy()
   if not cy:return None
   for k,m in ((f.key(d),x),(f.key(u),y),('C',cy)):
    if narrow(v,k,m) is None:return None
   return v
  if op=='DJNZ':
   k=f.key(d)
   if k is None:return s
   return narrow(s.copy(),k,f.top(k)^1 if taken else 1)
  if op in ('JB','JNB'):
   a=int(d,16);bit=int(taken==(op=='JB'))
   if a==0xd7:return narrow(s.copy(),'C',1<<bit)
   if 0xd0<=a<=0xd7:return s # PSW register-bank/parity not refined here
   byte=(a&0xf8) if a>=128 else (0x20+a//8);k=f.key(f'0x{byte:02X}')
   if k is None:return s
   mask=f.bits(i for i in range(256) if ((i>>(a%8))&1)==bit)
   return narrow(s.copy(),k,mask)
  return old(s,r,t,q)
 f.refine=refine
 return f,cmp

def main(root,out):
 f,cmp=install(root)
 # Exhaust concrete equality/carry branch combinations, and independent
 # finite-set oracle for selected overlapping/empty/singleton domains.
 for a in range(256):
  for b in range(256):
   for taken in (False,True):
    exp=(1<<a,1<<b,1<<int(a<b)) if (a!=b)==taken else (0,0,0)
    assert cmp(1<<a,1<<b,taken)==exp
 domains=[{0},{1},{255},{0,1},{0,255},{1,128,255},set(range(256)),set(range(0,256,2))]
 for a in domains:
  for b in domains:
   for taken in (False,True):
    pairs=[(x,y) for x in a for y in b if (x!=y)==taken]
    assert cmp(f.bits(a),f.bits(b),taken)==(f.bits(x for x,y in pairs),f.bits(y for x,y in pairs),f.bits(int(x<y) for x,y in pairs))
 # Exercise both edge filters in context, including target==fallthrough.
 def rec(ins,target=3):return {'offset':0,'instruction_or_note':ins,'target':target,'bytes':'000000'}
 for x in range(256):
  for bit in range(8):
   for op in ('JB','JNB'):
    r=rec(f'{op} 0x{0xe0+bit:02X},0x0003');s={'A':1<<x};taken=bool((x>>bit)&1)==(op=='JB')
    assert f.refine(s,r,3 if taken else 4,4)==s and f.refine(s,r,4 if taken else 3,4) is None
    assert f.refine(s,r,3,3)==s
  for taken in (False,True):
   r=rec('DJNZ R0,0x0003');s={'R0':1<<x};assert f.refine(s,r,3 if taken else 4,4)==(s if (x!=0)==taken else None)
 f.main(root,out)
 prior={(r['bank'],r['site']):r for r in csv.DictReader((root/'phase15/out/all_movx_LOCAL.csv').open())}
 rows=list(csv.DictReader((out/'all_movx_LOCAL.csv').open()));assert len(rows)==len(prior)==4318
 relation=collections.Counter();old_unresolved=collections.Counter()
 for r in rows:
  o=prior[r['bank'],r['site']];a,b=int(r['dpl_bitmap'],16),int(r['dph_bitmap'],16);x,y=int(o['dpl_bitmap'],16),int(o['dph_bitmap'],16)
  k='same' if (a,b)==(x,y) else 'narrower' if a&~x==0 and b&~y==0 else 'expanded_or_incomparable';relation[k]+=1
  if o['domain']=='unresolved':old_unresolved[r['domain']]+=1
 summary={'branch_concrete_cases':256*256*2,'finite_set_cases':len(domains)**2*2,'bit_branch_cases':256*8*2*3,'djnz_cases':512,'comparison':dict(relation),'formerly_unresolved':dict(old_unresolved),'new_domains':dict(collections.Counter(r['domain'] for r in rows)),'scope':'conditional phase15 CFG and flat DPTR; no hardware page/register side effects proven'}
 (out/'refinement_summary.json').write_text(json.dumps(summary,indent=2,sort_keys=True)+'\n');print(summary)
if __name__=='__main__':
 p=argparse.ArgumentParser();p.add_argument('root',type=Path);p.add_argument('out',type=Path);a=p.parse_args();main(a.root,a.out)
