#!/usr/bin/env python3
"""Bounded logical DPTR domain analysis of phase13 IR; no hardware I/O.
All results conditional on enumerated path and logical direct register model.
Unknown bytes widen to 0..255; correlations intentionally discarded.
"""
import argparse,csv,json,functools,collections
from pathlib import Path
U=frozenset(range(256)); C=frozenset((0,1)); ONE=frozenset((1,)); ZERO=frozenset((0,))
@functools.lru_cache(maxsize=8192)
def calc(op,x,y=ZERO,c=ZERO):
    if op=='ADD' or op=='ADDC':
        n={a+b+k for a in x for b in y for k in c};return frozenset(a&255 for a in n),frozenset(a>>8 for a in n)
    if op=='SUBB':
        n={a-b-k for a in x for b in y for k in c};return frozenset(a&255 for a in n),frozenset(int(a<0) for a in n)
    if op=='ANL':return frozenset(a&b for a in x for b in y),C
    if op=='ORL':return frozenset(a|b for a in x for b in y),C
    if op=='XRL':return frozenset(a^b for a in x for b in y),C
    if op=='MUL':
        n={a*b for a in x for b in y};return frozenset(a&255 for a in n),frozenset(a>>8 for a in n)
    raise ValueError(op)
def one(n):return frozenset((n&255,))
class State:
    def __init__(self):self.d={};self.c=C;self.stack=[];self.helpers=set();self.widen=0
    def get(self,x):
        if x.startswith('#'):return one(int(x[1:],16))
        if x=='C':return self.c
        if x=='A':x='0xE0'
        if x=='0xD0':return U # PSW flags/bank not jointly tracked
        if x.startswith('@'):return U
        return self.d.get(x,U)
    def put(self,x,v):
        if x=='A':x='0xE0'
        if x=='C':self.c=v;return
        if x.startswith('@'):self.reset();return
        if x in ('0x86','0xD0','0x81'):
            # PSW register-bank/carry, SP or possible DPTR selector invalidate model.
            if x=='0x86':self.d.pop('0x82',None);self.d.pop('0x83',None)
            if x=='0xD0':
                for r in range(8):self.d.pop('R'+str(r),None)
                self.c=C
            if x=='0x81':self.stack=[]
        # Direct lower IRAM may alias Rn. Do not retain potentially stale alias.
        if x.startswith('0x') and int(x,16)<32:self.d.pop('R'+str(int(x,16)%8),None)
        if x.startswith('R'):
            for i in range(4):self.d.pop(f'0x{8*i+int(x[1:]):02X}',None)
        self.d[x]=v
    def reset(self):self.d={};self.c=C;self.stack=[];self.widen+=1
    def step(self,ins):
        k,_,a=ins.partition(' ');args=a.split(',');d=args[0];s=args[1] if len(args)>1 else ''
        if k=='MOV':
            if d=='DPTR':
                n=int(s[1:],16);self.put('0x82',one(n));self.put('0x83',one(n>>8))
            elif d=='C' or s=='C':
                # MOV bit,C / MOV C,bit use bit addressing, not byte addressing.
                bit=int(s if d=='C' else d,16);addr=bit&0xf8 if bit>=128 else 0x20+bit//8;mask=1<<(bit%8);x=f'0x{addr:02X}'
                if d=='C':self.c=C if bit==0xd7 else frozenset(int(bool(v&mask)) for v in self.get(x))
                else:
                    old=self.c;self.put(x,frozenset((v&~mask)|(mask if c else 0) for v in self.get(x) for c in old))
                    if bit==0xd7:self.c=old
            else:self.put(d,self.get(s))
        elif k in ('ADD','ADDC','SUBB','ANL','ORL','XRL') and d!='C' and not d.startswith('@'):
            v,c=calc(k,self.get(d),self.get(s),self.c if k in ('ADDC','SUBB') else ZERO);self.put(d,v)
            if k in ('ADD','ADDC','SUBB'):self.c=c
        elif k=='CLR' and d in ('A','C'):self.put(d,ZERO)
        elif k=='SETB' and d=='C':self.c=ONE
        elif k=='CPL' and d in ('A','C'):self.put(d,frozenset((255 if d=='A' else 1)^v for v in self.get(d)))
        elif k=='INC' and d=='DPTR':
            lo=self.get('0x82');hi=self.get('0x83');self.put('0x82',frozenset((x+1)&255 for x in lo));self.put('0x83',frozenset((h+(l==255))&255 for h in hi for l in lo))
        elif k in ('INC','DEC'):self.put(d,frozenset((v+(1 if k=='INC' else -1))&255 for v in self.get(d)))
        elif k=='MOVX':
            if d=='A':self.put('A',U)
            # Hardware write may have side effects; no peripheral semantics claimed.
        elif k=='MOVC':self.put('A',U)
        elif k=='MUL':
            l,h=calc('MUL',self.get('A'),self.get('0xF0'));self.put('A',l);self.put('0xF0',h);self.c=ZERO
        elif k in ('RLC','RRC'):
            a=self.get('A');c=self.c
            self.put('A',frozenset(((v<<1|w)&255) if k=='RLC' else (v>>1|w<<7) for v in a for w in c));self.c=frozenset((v>>7 if k=='RLC' else v&1) for v in a)
        elif k=='SWAP':self.put('A',frozenset(((v<<4)|(v>>4))&255 for v in self.get('A')))
        elif k in ('PUSH','POP'):self.reset() # unproven stack layout
        elif k=='XCH':v=self.get(d);w=self.get(s);self.put(d,w);self.put(s,v)
        elif k=='CJNE':self.c=C
        elif k=='DJNZ':self.put(d,frozenset((v-1)&255 for v in self.get(d)))
        elif k in ('JZ','JNZ','JC','JNC','JB','JNB','LJMP','SJMP','AJMP','NOP'):pass
        elif k in ('SETB','CLR','CPL'):
            # Direct bit addresses can alias DPL? 8051 SFR bit addresses aligned.
            try:
                n=int(d,16);addr=n&0xf8 if n>=128 else 0x20+n//8;bit=1<<(n%8)
                x=f'0x{addr:02X}';self.put(x,frozenset((v|bit if k=='SETB' else v&~bit if k=='CLR' else v^bit) for v in self.get(x)))
                if n==0xd7:self.c=ONE if k=='SETB' else ZERO if k=='CLR' else C
            except ValueError:self.reset()
        else:self.reset()

def load(root,b):
    n={r['offset']:r for r in map(json.loads,(root/f'phase13/out/bank{b}_lossless_LOCAL.jsonl').open()) if r['kind'] in ('candidate-code','orphan-code','isolated-ret')}
    edges=collections.defaultdict(set)
    for r in csv.DictReader((root/f'phase12/out/bank{b}_edges_LOCAL.csv').open()):
        p,t=int(r['source'],16),int(r['target'],16)
        if p in n and t in n:edges[t].add((p,r['kind']))
    # Add orphan direct and fallthrough edges; existing graph is deliberately candidate.
    for p,r in n.items():
        if r['kind']=='candidate-code':continue
        k=r['instruction_or_note'].split()[0];t=r['target'];q=p+len(bytes.fromhex(r['bytes']))
        if t in n:edges[t].add((p,'call' if k in ('LCALL','ACALL') else 'branch'))
        if k not in ('RET','RETI','JMP','LJMP','AJMP','SJMP') and q in n:edges[q].add((p,'return-site' if k in ('LCALL','ACALL') else 'fallthrough'))
    return n,edges

def analyze(root,out,multi=False):
    rows=list(csv.DictReader((root/'phase13/out/xdata_accesses_LOCAL.csv').open()));result=[];counts=collections.Counter();helpers=collections.Counter()
    for bank in (0,1):
        n,edges=load(root,bank)
        @functools.lru_cache(maxsize=None)
        def helper(p,depth=0):
            if depth>3:return None
            seq=[];seen=set()
            for _ in range(40):
                if p not in n or p in seen:return None
                seen.add(p);r=n[p];s=r['instruction_or_note'];k=s.split()[0];q=p+len(bytes.fromhex(r['bytes']))
                if k=='RET':return tuple(seq)
                if k in ('LCALL','ACALL'):
                    if bank==0 and r['target'] in (0x7cb5,0x7ce6):return None
                    sub=helper(r['target'],depth+1)
                    if sub is None:return None
                    seq.extend(sub)
                elif k in ('LJMP','SJMP','AJMP'):p=r['target'];continue
                elif r['target'] is not None or k in ('JMP','RETI','PUSH','POP'):return None
                else:seq.append(s)
                if len(seq)>80:return None
                p=q
            return None
        for row in rows:
            if int(row['bank'])!=bank or row['xdata']:continue
            p=int(row['offset'],16);s=n[p]['instruction_or_note'];counts['total']+=1
            if '@DPTR' not in s:
                result.append((bank,row['offset'],'non-DPTR','','','','','not modeled','',''));counts['non-DPTR']+=1;continue
            path_budget=[1024]
            def paths(q,seen,remaining):
                path_budget[0]-=1
                if path_budget[0]<=0:return [(q,())]
                # Stop at an unmodeled edge, cycle or exhausted budget. If a join
                # would exceed the path budget, widen at that join, not drop paths.
                pred=edges.get(q,set())
                if not remaining or not pred or (not multi and len(pred)!=1):return [(q,())]
                if any(k not in ('fallthrough','branch','return-site') or a in seen for a,k in pred):return [(q,())]
                pp=[]
                for a in sorted({a for a,k in pred}):
                    for entry,seq in paths(a,seen|{a},remaining-1):
                        pp.append((entry,seq+(a,)))
                        if len(pp)>16:return [(q,())]
                return pp
            lo=set();hi=set();entries=set();used=set();allpaths=paths(p,{p},64)
            for q,path in allpaths:
                entries.add(q);st=State()
                for a in path:
                    r=n[a];i=r['instruction_or_note'];k=i.split()[0]
                    if k in ('LCALL','ACALL'):
                        sub=helper(r['target'])
                        if sub is None:st.reset()
                        else:
                            st.helpers.add(r['target']);helpers[(bank,r['target'])]+=1
                            for x in sub:st.step(x)
                    else:st.step(i)
                lo.update(st.get('0x82'));hi.update(st.get('0x83'));used.update(st.helpers)
            size=len(lo)*len(hi);low=min(hi)*256+min(lo);high=max(hi)*256+max(lo)
            level='singleton' if size==1 else 'bounded' if size<65536 else 'unresolved';counts[level]+=1
            result.append((bank,row['offset'],level,size,f'{low:04X}',f'{high:04X}',';'.join(f'{v:04X}' for v in sorted(entries)),';'.join(f'{v:04X}' for v in sorted(used)),f'{sum(1<<v for v in lo):064x}',f'{sum(1<<v for v in hi):064x}'))
    out.mkdir(parents=True,exist_ok=True)
    with (out/'dynamic_domains.csv').open('w',newline='') as f:w=csv.writer(f);w.writerow(['bank','site','domain','cardinality_upper_bound','min','max','path_start','inlined_helpers','dpl_bitmap','dph_bitmap']);w.writerows(result)
    with (out/'helper_usage.csv').open('w',newline='') as f:w=csv.writer(f);w.writerow(['bank','entry','analysis_occurrences']);w.writerows((b,f'{p:04X}',c) for (b,p),c in sorted(helpers.items()))
    (out/'domain_summary.json').write_text(json.dumps(dict(counts),indent=2)+'\n');print(dict(counts))
if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('root',type=Path);p.add_argument('out',type=Path);p.add_argument('--multi',action='store_true');a=p.parse_args();analyze(a.root,a.out,a.multi)
