#!/usr/bin/env python3
"""Offline CFG and local pseudo-C for 8051 blocks; assumes candidate origin 0.
Pass audit.py as decoder. No device I/O; no firmware assembly. Generated listings stay local.
"""
import argparse, csv, importlib.util, json, pathlib
from collections import deque, Counter

TERMINAL={'RET','RETI','LJMP','AJMP','SJMP','JMP','RESERVED','DB'}
CALL={'LCALL','ACALL'}
# Supplemental seeds are evidence candidates, NOT proof of execution.
EXTRA={0:{0x95a5:'F1F4 write fragment',0xa0fb:'F3F4 write fragment',0xad44:'EC1A pointer store at 6D41',0xac0f:'IRAM3F/40 assignment at 6D54'},1:{0x23de:'D205 store at 10C1',0x255b:'D211 store at 10CB',0x25e1:'D217 store at 10D5',0x25fb:'D21D store at 10DF'}}

def decoder(path):
    s=importlib.util.spec_from_file_location('audit_decoder',path);m=importlib.util.module_from_spec(s);s.loader.exec_module(m);return m.dec

def trace(c,dec,seeds,known=None,bank=None):
    nodes={} if known is None else dict(known); owner={i:p for p,(n,_,_) in nodes.items() for i in range(p,p+n)}
    q=deque(seeds);edges=set();stops=set()
    while q:
        p=q.popleft()
        if p in nodes:continue
        if not 0<=p<len(c):stops.add((p,'outside'));continue
        n,s,t=dec(c,p);k=s.split()[0]
        if p+n>len(c) or k in ('DB','RESERVED'):stops.add((p,'truncated/reserved'));continue
        if c[p:p+16]==bytes(16):stops.add((p,'zero-run heuristic'));continue
        if any(i in owner for i in range(p,p+n)):stops.add((p,'overlap'));continue
        nodes[p]=(n,s,t);owner.update((i,p) for i in range(p,p+n))
        if t is not None:
            edges.add((p,t,'call' if k in CALL else 'branch'));q.append(t)
        if bank==0 and k=='LCALL' and t==0x7cb5:
            # Four calls to 7CCC consume four CODE bytes at the popped return address.
            if p+n+4<len(c):edges.add((p,p+n+4,'inline-constant-return'));q.append(p+n+4)
        elif bank==0 and k=='LCALL' and t==0x7ce6:
            # Inline switch: target BE16 + key8, zero BE16 + default BE16.
            i=p+n;targets=[];valid=False
            for _ in range(256):
                if i+3>len(c):break
                dst=int.from_bytes(c[i:i+2],'big')
                if dst==0:
                    if i+4<=len(c):
                        dst=int.from_bytes(c[i+2:i+4],'big');valid=0<dst<len(c);targets.append(dst)
                    break
                if not 0<dst<len(c):break
                targets.append(dst);i+=3
            if valid:
                for dst in targets:edges.add((p,dst,'inline-switch'));q.append(dst)
            else:stops.add((p,'invalid-inline-switch'))
        elif k not in TERMINAL:edges.add((p,p+n,'return-site' if k in CALL else 'fallthrough'));q.append(p+n)
        if k=='JMP':stops.add((p,'indirect-unresolved'))
    return nodes,edges,stops

UNKNOWN=(None,None,None)
def transfer(s,state):
    """Constant propagation for DPL, DPH and A only; unmodeled instructions invalidate conservatively."""
    lo,hi,a=state; k,_,arg=s.partition(' ')
    def val(x):
        if x.startswith('#'):return int(x[1:],16)
        return {'A':a,'0x82':lo,'0x83':hi,'0xE0':a}.get(x)
    if k=='MOV':
        dst,src=arg.split(',');v=val(src)
        if dst=='DPTR':return (v&255,v>>8,a) if v is not None else (None,None,a)
        if dst=='0x82':lo=v
        elif dst=='0x83':hi=v
        elif dst in ('A','0xE0'):a=v
        elif dst in ('0x86',):lo=hi=None # possible DPTR selector
        elif dst.startswith('@'):return UNKNOWN
    elif k=='INC' and arg=='DPTR':
        if lo is None or hi is None:lo=hi=None
        else:v=((hi<<8|lo)+1)&65535;lo,hi=v&255,v>>8
    elif k in ('INC','DEC') and arg in ('0x82','0x83','A','0xE0'):
        v=val(arg);v=None if v is None else (v+(1 if k=='INC' else -1))&255
        if arg=='0x82':lo=v
        elif arg=='0x83':hi=v
        else:a=v
    elif k=='CLR' and arg=='A':a=0
    elif k=='MOVX':
        if arg.startswith('A,'):a=None
    elif k=='MOVC':a=None
    elif k in ('ANL','ORL','XRL','ADD') and arg.startswith('A,'):
        v=val(arg.split(',')[1]);a=None if a is None or v is None else {'ANL':a&v,'ORL':a|v,'XRL':a^v,'ADD':(a+v)&255}[k]
    elif k in ('CPL',) and arg=='A':a=None if a is None else a^255
    elif k in CALL or k in ('RET','RETI','JMP','NOP','LJMP','AJMP','SJMP','JC','JNC','JZ','JNZ','JB','JNB','CJNE'):pass
    elif k in ('PUSH',):pass
    else:return UNKNOWN
    return lo,hi,a

def propagate(nodes,edges,seeds):
    adj={p:[] for p in nodes}
    for p,t,k in sorted(edges):
        if p in nodes and t in nodes:adj[p].append((t,k))
    states={};q=deque()
    def merge(p,s):
        if p not in nodes:return
        old=states.get(p);new=s if old is None else tuple(x if x==y else None for x,y in zip(old,s))
        if old!=new:states[p]=new;q.append(p)
    for p in seeds:merge(p,UNKNOWN)
    while q:
        p=q.popleft();s=transfer(nodes[p][1],states[p])
        for t,k in adj[p]:merge(t,UNKNOWN if k in ('return-site','inline-switch','inline-constant-return') else s)
    return states

def analyze(c,dec,bank):
    seeds=[p for p in (0,3,0xb,0x13,0x1b,0x23,0x2b,0x33,0x3b,0x43) if p<len(c) and c[p]==2]
    direct,e,s=trace(c,dec,seeds,bank=bank); extra=EXTRA.get(bank,{})
    extra=dict(extra);nodes,ee,ss=trace(c,dec,extra,direct,bank);e|=ee;s|=ss
    # These direct slots are actually loaded into DPTR by the named dispatchers.
    while True:
        dispatch={}
        for p in nodes:
            b=c[p:p+8]
            if len(b)==8 and b[0]==0x85 and b[2:4]==b'\x82\x85' and b[5:]==b'\x83\xe4\x73' and all(p+i in nodes for i in (3,6,7)):
                dispatch.setdefault((b[4],b[1]),[]).append(p+7)
        candidates={}
        for p in sorted(nodes):
            b=c[p:p+10]
            if len(b)>=6 and b[0]==0x75 and b[3]==0x75 and p+3 in nodes:
                for (hi,lo),sites in dispatch.items():
                    if (b[1],b[4])==(hi,lo):t=b[2]*256+b[5]
                    elif (b[1],b[4])==(lo,hi):t=b[5]*256+b[2]
                    else:continue
                    if 0<t<len(c):
                        candidates[t]=f'paired direct pointer at {p:04X}'
                        for site in sites:
                            if site in nodes:e.add((site,t,'indirect-candidate'))
            if len(b)==10 and b[0]==0x90 and b[3]==0x74 and b[5:7]==b'\xf0\xa3' and b[7]==0x74 and b[9]==0xf0 and all(p+i in nodes for i in (3,5,6,7,9)):
                a=b[1]*256+b[2];t=b[4]*256+b[8]
                # Explicit initialization routines, not arbitrary 16-bit literals.
                if (bank==0 and (0x6c49<=p<0x6c71 or 0x94cc<=p<0x94fe)) or (bank==1 and 0x10c1<=p<0x10e9):
                    if 0<t<len(c):candidates[t]=f'XRAM pair {a:04X} at {p:04X}'
        pending={t:r for t,r in candidates.items() if t not in nodes and t not in extra}
        if not pending:break
        extra.update(pending);nodes,ee,ss=trace(c,dec,pending,nodes,bank);e|=ee;s|=ss
    states=propagate(nodes,{x for x in e if x[2]!='indirect-candidate'},[*seeds,*extra]);return direct,nodes,e,s,states,seeds,extra

def csvwrite(p,header,rows):
    with p.open('w',newline='',encoding='utf-8') as f:w=csv.writer(f);w.writerow(header);w.writerows(rows)

def dump(c,dec,bank,out):
    direct,nodes,e,stops,states,seeds,extra=analyze(c,dec,bank)
    def hx(x):return '?' if x is None else f'{x:04X}'
    def addr(p):
        l,h,a=states.get(p,UNKNOWN);return None if l is None or h is None else h*256+l
    def level(p):return 'direct-vector' if p in direct else 'supplemental-candidate'
    regs=[];pseudo=[]
    for p,(n,s,t) in sorted(nodes.items()):
        op=s.split()[0];l,h,a=states.get(p,UNKNOWN);v=addr(p);d='DPTR' if v is None else '0x'+hx(v)
        line='INSN("'+s+'");'
        if s=='MOVX A,@DPTR':line=f'A = XRAM[{d}];';regs.append((hx(p),'read',hx(v),'?',level(p)))
        elif s=='MOVX @DPTR,A':line=f'XRAM[{d}] = '+('A' if a is None else f'0x{a:02X}')+';';regs.append((hx(p),'write',hx(v),hx(a),level(p)))
        elif op=='MOVX':regs.append((hx(p),'R0/R1 access','?','?',level(p)))
        elif op in CALL:line=f'call_{t:04X}();'
        elif op in ('LJMP','AJMP','SJMP'):line=f'goto L_{t:04X};'
        elif op=='JMP':line='goto_indirect(A + DPTR);'
        elif op in ('RET','RETI'):line='return;' if op=='RET' else 'return_from_interrupt();'
        elif t is not None:line=f'if (COND("{s}")) goto L_{t:04X};'
        pseudo.append(f'L_{p:04X}: {line} // {level(p)}')
    prefix=out/f'bank{bank}'
    csvwrite(prefix.with_suffix('.edges.csv'),['source_offset','target_offset','kind','source_tier','target_decoded'],((hx(p),hx(t),k,level(p),t in nodes) for p,t,k in sorted(e)))
    csvwrite(prefix.with_suffix('.xram.csv'),['offset','access','address','constant_value','tier'],regs)
    roots=set(seeds)|set(extra)|{t for p,t,k in e if k in ('call','indirect-candidate')}
    csvwrite(prefix.with_suffix('.functions.csv'),['candidate_entry','tier','reason','direct_callers'],((hx(p),level(p) if p in nodes else 'not-decoded',extra.get(p,'vector or direct call target'),';'.join(hx(q) for q,t,k in sorted(e) if t==p and k=='call')) for p in sorted(roots)))
    csvwrite(prefix.with_suffix('.stops.csv'),['offset','reason'],((hx(p),s) for p,s in sorted(stops)))
    prefix.with_suffix('.pseudo.c').write_text('// Local low-level IR; not compilable; missing fallthrough and flag semantics require manual review. Offsets assume origin 0.\n'+'\n'.join(pseudo)+'\n')
    return dict(bank=bank,vector_seeds=[hx(p) for p in seeds],direct_nodes=len(direct),direct_bytes=sum(v[0] for v in direct.values()),all_nodes=len(nodes),all_bytes=sum(v[0] for v in nodes.values()),edges=len(e),roots=len(roots),xram_accesses=len(regs),resolved_xram=sum(x[2]!='?' for x in regs),stops=dict(Counter(s for _,s in stops)))

def main():
    p=argparse.ArgumentParser();p.add_argument('audit_py');p.add_argument('bank0',type=pathlib.Path);p.add_argument('bank1',type=pathlib.Path);p.add_argument('out',type=pathlib.Path);a=p.parse_args();a.out.mkdir(parents=True,exist_ok=True);dec=decoder(a.audit_py)
    r=[dump(x.read_bytes()[:-4],dec,b,a.out) for b,x in enumerate((a.bank0,a.bank1))];(a.out/'flow_summary.json').write_text(json.dumps(r,indent=2));print(json.dumps(r,indent=2))
if __name__=='__main__':main()
