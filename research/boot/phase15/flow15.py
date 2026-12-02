#!/usr/bin/env python3
"""Conservative candidate-CFG dataflow, flat logical 8051 model, no device I/O.
Conditional on known CFG, normal call/return, no asynchronous CPU register changes,
flat selected DPTR and valid in-block CODE mapping. Unknown entry/callee => TOP.
Do not use these domains to authorize hardware writes or prune candidate edges.
"""
import argparse, csv, json, hashlib, collections, functools, sys, importlib.util
from pathlib import Path
U=(1<<256)-1; C=3
CPU={'A','B','L','H','C'}
CALL={'LCALL','ACALL'}; JUMP={'LJMP','SJMP','AJMP'}; END={'RET','RETI','JMP'}
CODE_KINDS={'candidate-code','orphan-code','isolated-ret'}
@functools.lru_cache(maxsize=16384)
def vals(m):
 return tuple(i for i in range(256) if m>>i&1)
def bits(it):
 m=0
 for i in it:m|=1<<(i&255)
 return m
@functools.lru_cache(maxsize=16384)
def op2(op,x,y,c=1):
 if op in ('ADD','ADDC','SUBB'):
  n={a-b-k if op=='SUBB' else a+b+k for a in vals(x) for b in vals(y) for k in vals(c)}
  return bits(n),bits(int(a<0) if op=='SUBB' else int(a>255) for a in n)
 if op=='MUL':
  n={a*b for a in vals(x) for b in vals(y)};return bits(n),bits(a>>8 for a in n)
 if op=='ANL':return bits(a&b for a in vals(x) for b in vals(y)),C
 if op=='ORL':return bits(a|b for a in vals(x) for b in vals(y)),C
 if op=='XRL':return bits(a^b for a in vals(x) for b in vals(y)),C
 raise ValueError(op)
def key(x):
 if x in ('A','C'):return x
 if x.startswith('R'):return x
 if x.startswith('0x'):
  a=int(x,16)
  if a in (0xe0,0xf0,0x82,0x83):return {0xe0:'A',0xf0:'B',0x82:'L',0x83:'H'}[a]
  if a<128:return a
 return None
def top(k):return C if k=='C' else U
def get(s,x):
 if x.startswith('#'):return 1<<(int(x[1:],16)&255)
 k=key(x);return s.get(k,top(k))
def setk(s,k,v):
 if k is None:return
 if v==top(k):s.pop(k,None)
 else:s[k]=v
def havoc_ram(s):
 for k in list(s):
  if k not in CPU:s.pop(k)
def put(s,x,v):
 if x.startswith('@'):havoc_ram(s);return
 if x=='0x86':s.pop('L',None);s.pop('H',None);return
 if x=='0xD0':
  for k in list(s):
   if isinstance(k,str) and k.startswith('R'):s.pop(k)
  setk(s,'C',bits((i>>7)&1 for i in vals(v)));return
 k=key(x)
 if isinstance(k,int) and k<32:s.pop('R'+str(k%8),None)
 if isinstance(k,str) and k.startswith('R'):
  for j in range(4):s.pop(8*j+int(k[1:]),None)
 setk(s,k,v)
def getbit(s,x):
 a=int(x,16)
 if a==0xd7:return s.get('C',C)
 if a==0xd0:return bits(i.bit_count()&1 for i in vals(s.get('A',U)))
 k=f'0x{(a&0xf8 if a>=128 else 0x20+a//8):02X}'
 return bits((i>>(a%8))&1 for i in vals(get(s,k)))
def putbit(s,x,v):
 a=int(x,16)
 if a==0xd7:setk(s,'C',v);return
 if a>=0xd0 and a<=0xd7:return # other PSW bits not tracked; RS handled below
 k=f'0x{(a&0xf8 if a>=128 else 0x20+a//8):02X}'
 m=1<<(a%8);put(s,k,bits((i&~m)|(m if j else 0) for i in vals(get(s,k)) for j in vals(v)))
def parse(r):
 op,_,arg=r['instruction_or_note'].partition(' ');a=arg.split(',');return op,a[0],a[1] if len(a)>1 else ''
def join(a,b):
 if a is None:return b.copy()
 return {k:a[k]|b[k] for k in a.keys()&b.keys() if a[k]|b[k]!=top(k)}
def step(s,r,code):
 s=s.copy();op,d,t=parse(r);q=r['offset']+len(bytes.fromhex(r['bytes']))
 if op=='MOV':
  if d=='DPTR':n=int(t[1:],16);setk(s,'L',1<<(n&255));setk(s,'H',1<<(n>>8))
  elif d=='C':setk(s,'C',getbit(s,t))
  elif t=='C':
   if int(d,16) in (0xd3,0xd4):
    for i in range(8):s.pop('R'+str(i),None)
   putbit(s,d,get(s,'C'))
  else:put(s,d,get(s,t))
 elif op in ('ADD','ADDC','SUBB','ANL','ORL','XRL') and d!='C':
  v,c=op2(op,get(s,d),get(s,t),get(s,'C') if op in ('ADDC','SUBB') else 1);put(s,d,v)
  if op in ('ADD','ADDC','SUBB'):setk(s,'C',c)
 elif op in ('ANL','ORL') and d=='C':setk(s,'C',C)
 elif op in ('INC','DEC'):
  delta=1 if op=='INC' else -1
  if d=='DPTR':
   lo=s.get('L',U);hi=s.get('H',U);setk(s,'L',bits(i+delta for i in vals(lo)));setk(s,'H',bits(h+(1 if delta==1 and l==255 else -1 if delta==-1 and l==0 else 0) for h in vals(hi) for l in vals(lo)))
  else:put(s,d,bits(i+delta for i in vals(get(s,d))))
 elif op in ('CLR','CPL','SETB'):
  if d in ('A','C'):
   v=1 if op=='CLR' else 2 if op=='SETB' else bits(i^(255 if d=='A' else 1) for i in vals(get(s,d)));put(s,d,v)
  else:
   if int(d,16) in (0xd3,0xd4):
    for i in range(8):s.pop('R'+str(i),None)
   putbit(s,d,1 if op=='CLR' else 2 if op=='SETB' else bits(i^1 for i in vals(getbit(s,d))))
 elif op=='MOVX':
  if d=='A':put(s,'A',U)
 elif op=='MOVC':
  a=vals(get(s,'A'));l=vals(s.get('L',U));h=vals(s.get('H',U))
  if t=='@A+DPTR' and len(a)*len(l)*len(h)<=4096:
   addrs={(256*y+x+i)&65535 for y in h for x in l for i in a}
  elif t=='@A+PC':addrs={(q+i)&65535 for i in a}
  else:addrs=None
  put(s,'A',bits(code[i] for i in addrs) if addrs is not None and all(i<len(code) for i in addrs) else U)
 elif op=='MUL':
  l,h=op2('MUL',get(s,'A'),s.get('B',U));setk(s,'A',l);setk(s,'B',h);setk(s,'C',1)
 elif op=='DIV':setk(s,'A',U);setk(s,'B',U);setk(s,'C',1)
 elif op in ('RLC','RRC','RL','RR','SWAP'):
  a=vals(get(s,'A'));c=vals(get(s,'C'))
  if op=='SWAP':v=bits((i<<4)|(i>>4) for i in a)
  elif op=='RLC':v=bits((i<<1)|j for i in a for j in c);setk(s,'C',bits(i>>7 for i in a))
  elif op=='RRC':v=bits((i>>1)|(j<<7) for i in a for j in c);setk(s,'C',bits(i&1 for i in a))
  elif op=='RL':v=bits((i<<1)|(i>>7) for i in a)
  else:v=bits((i>>1)|(i<<7) for i in a)
  put(s,'A',v)
 elif op=='XCH':
  a,b=get(s,d),get(s,t);put(s,d,b);put(s,t,a)
 elif op=='PUSH':havoc_ram(s)
 elif op=='POP':havoc_ram(s);put(s,d,U)
 elif op=='CJNE':setk(s,'C',bits(int(i<j) for i in vals(get(s,d)) for j in vals(get(s,t))))
 elif op=='DJNZ':put(s,d,bits(i-1 for i in vals(get(s,d))))
 elif op in ('JZ','JNZ','JC','JNC','JB','JNB','NOP'):pass
 elif op in JUMP|END:pass
 else:return {} # unsupported transfer => all unknown
 return s

# Edge-sensitive zero/carry conditions only. Do not remove any other edge.
def refine(s,r,t,q):
 op,_,_=parse(r)
 if op not in ('JZ','JNZ','JC','JNC') or r['target']==q:return s
 k='A' if op in ('JZ','JNZ') else 'C';v=s.get(k,top(k));taken=t==r['target'];m=1 if op in ('JZ','JNC') else top(k)^1
 w=v&(m if taken else top(k)^m)
 if not w:return None
 s=s.copy();setk(s,k,w);return s

def load(root,b):
 records=list(map(json.loads,(root/f'phase13/out/bank{b}_lossless_LOCAL.jsonl').open()));data=bytearray();n={}
 for r in records:
  assert r['offset']==len(data);data.extend(bytes.fromhex(r['bytes']))
  if r['kind'] in CODE_KINDS:n[r['offset']]=r
 expected=('5cfe657b2bc65d2153eed3d6ff3db9d42f1c007d4bd9b4f27f15cc6f6e5e19ea','6a894a91c13ae9af8b8c569f0a9575c44ceff4e09fea75fb99da1f02a0e23d10')[b]
 assert hashlib.sha256(data).hexdigest()==expected
 spec=importlib.util.spec_from_file_location('audit15',root/'phase2/audit.py');audit=importlib.util.module_from_spec(spec);spec.loader.exec_module(audit)
 for p,r in n.items():
  assert audit.dec(data,p)==(len(bytes.fromhex(r['bytes'])),r['instruction_or_note'],r['target']), (b,p)
 roots={0,3,0x13};pred=collections.defaultdict(set);edges=collections.defaultdict(set);special=collections.defaultdict(set)
 for r in csv.DictReader((root/'phase13/out/indirect_sites.csv').open()):
  if int(r['bank'])==b:roots.update(int(t,16) for t in r['literal_targets'].split(';') if t)
 for r in csv.DictReader((root/'phase12/out/new_roots.csv').open()):
  if int(r['bank'])==b:roots.add(int(r['target'],16))
 for r in csv.DictReader((root/f'phase12/out/bank{b}_edges_LOCAL.csv').open()):
  if r['kind'] in ('inline-switch','inline-constant-return'):special[int(r['source'],16)].add(int(r['target'],16))
  if r['kind']=='indirect-candidate':roots.add(int(r['target'],16))
 for p,r in n.items():
  op,_,_=parse(r);q=p+len(bytes.fromhex(r['bytes']));t=r['target']
  if p in special: edges[p].update((x,'unknown') for x in special[p])
  elif op in CALL:edges[p].update(((q,'return'),(t,'call')))
  elif op in JUMP:edges[p].add((t,'branch'))
  elif op not in END:
   edges[p].add((q,'fall'))
   if t is not None:edges[p].add((t,'branch'))
  edges[p]={(x,k) for x,k in edges[p] if x in n}
  for x,k in edges[p]:pred[x].add(p)
 roots|=set(n)-set(pred);roots&=set(n)
 return bytes(data[:-4]),n,edges,roots

def analyze(code,n,edges,roots,bank):
 @functools.lru_cache(maxsize=None)
 def helper(p,depth=0):
  # Only straight normal-return callees with no stack manipulation, indirect
  # writes, SP changes or calls to inline-data helpers. Unknown => TOP.
  if depth>3:return None
  seq=[];seen=set()
  for _ in range(50):
   if p not in n or p in seen:return None
   seen.add(p);r=n[p];op,d,_=parse(r);q=p+len(bytes.fromhex(r['bytes']))
   if op=='RET':return tuple(seq)
   if op in CALL:
    if bank==0 and r['target'] in (0x7cb5,0x7ce6):return None
    sub=helper(r['target'],depth+1)
    if sub is None:return None
    seq.append(None);seq.extend(sub)
   elif op in JUMP:p=r['target'];continue
   elif r['target'] is not None or op in END|{'PUSH','POP'} or d=='0x81' or d.startswith('@R'):return None
   else:seq.append(p)
   if len(seq)>100:return None
   p=q
  return None
 states={p:{} for p in roots};todo=collections.deque(sorted(roots));queued=set(roots);stats=collections.Counter();helpers=set()
 while todo:
  p=todo.popleft();queued.remove(p);s=states[p];r=n[p];op,_,_=parse(r);q=p+len(bytes.fromhex(r['bytes']));stats['worklist_steps']+=1
  if stats['worklist_steps']>2000000:raise RuntimeError('worklist limit; no partial domains exported')
  if op not in CALL:after=step(s,r,code)
  for t,k in sorted(edges[p]):
   if k=='unknown':v={}
   elif k=='call':v=s.copy();havoc_ram(v)
   elif k=='return':
    seq=helper(r['target']);v={}
    if seq is not None:
     v=s.copy();havoc_ram(v);helpers.add(r['target'])
     for a in seq:
      if a is None:havoc_ram(v)
      else:v=step(v,n[a],code)
   else:
    v=refine(after,r,t,q)
    if v is None:continue
   old=states.get(t);new=join(old,v)
   if old!=new:
    states[t]=new
    if t not in queued:todo.append(t);queued.add(t)
 stats['roots']=len(roots);stats['states']=len(states);stats['summary_callees']=len(helpers)
 return states,dict(stats)

def main(root,out):
 rows=list(csv.DictReader((root/'phase14/out_multi/dynamic_domains.csv').open()));res=[];summ=[];allrows=[];oldconstants=list(csv.DictReader((root/'phase13/out/xdata_accesses_LOCAL.csv').open()))
 for b in (0,1):
  code,n,edges,roots=load(root,b);st,stats=analyze(code,n,edges,roots,b);summ.append({'bank':b,**stats})
  for row in oldconstants:
   if int(row['bank'])!=b:continue
   p=int(row['offset'],16);s=st.get(p,{});lo=s.get('L',U);hi=s.get('H',U);size=lo.bit_count()*hi.bit_count();prior=row['xdata'];kind='singleton' if size==1 else 'bounded' if size<65536 else 'unresolved';disposition='prior dynamic' if not prior else 'exact' if size==1 and lo>>(int(prior,16)&255)&1 and hi>>(int(prior,16)>>8)&1 else 'contains prior' if lo>>(int(prior,16)&255)&1 and hi>>(int(prior,16)>>8)&1 else 'prior excluded (review)'
   allrows.append([b,row['offset'],prior,kind,size,disposition,f'{lo:064x}',f'{hi:064x}',p in st])
  for r in rows:
   if int(r['bank'])!=b:continue
   p=int(r['site'],16);s=st.get(p,{});lo=s.get('L',U);hi=s.get('H',U);size=lo.bit_count()*hi.bit_count();oldlo=int(r['dpl_bitmap'],16);oldhi=int(r['dph_bitmap'],16)
   relation='equal' if (lo,hi)==(oldlo,oldhi) else 'narrower' if lo&~oldlo==0 and hi&~oldhi==0 else 'wider' if oldlo&~lo==0 and oldhi&~hi==0 else 'incomparable'
   res.append([b,r['site'],r['domain'], 'singleton' if size==1 else 'bounded' if size<65536 else 'unresolved',size,relation,f'{lo:064x}',f'{hi:064x}',p in st])
 out.mkdir(parents=True,exist_ok=True)
 with (out/'domains_LOCAL.csv').open('w',newline='') as f:w=csv.writer(f);w.writerow(['bank','site','prior','domain','upper_bound','relation','dpl_bitmap','dph_bitmap','propagated']);w.writerows(res)
 with (out/'all_movx_LOCAL.csv').open('w',newline='') as f:w=csv.writer(f);w.writerow(['bank','site','prior_literal','domain','upper_bound','prior_literal_disposition','dpl_bitmap','dph_bitmap','propagated']);w.writerows(allrows)
 summary={'all_movx_domains':dict(collections.Counter(r[3] for r in allrows)),'prior_literal_disposition':dict(collections.Counter(r[5] for r in allrows)), 'banks':summ,'domains':dict(collections.Counter(r[3] for r in res)),'formerly_unresolved':dict(collections.Counter(r[3] for r in res if r[2]=='unresolved')),'comparison':dict(collections.Counter(r[5] for r in res)),'scope':'conditional candidate CFG, flat DPTR, no asynchronous CPU effects; not physical MMIO proof'}
 (out/'summary.json').write_text(json.dumps(summary,indent=2,sort_keys=True)+'\n');print(json.dumps(summary,indent=2))
if __name__=='__main__':
 p=argparse.ArgumentParser();p.add_argument('root',type=Path);p.add_argument('out',type=Path);a=p.parse_args();main(a.root,a.out)
