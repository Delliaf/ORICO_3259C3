#!/usr/bin/env python3
"""Phase5 completion: selected callback provenance, direct address survey and bounded GPIO fragments.
Owner-local baseline only; no hardware I/O or image generation. W1 offsets assume origin 0.
"""
import argparse,csv,json,re,unittest,hashlib,itertools
from pathlib import Path
from register_compare import checked,load_image,BASELINE,decode_w1,decoder,local_xdata
from phase3 import expand
from w1_flow import trace,propagate,UNKNOWN
from gpio_trace import VM

TARGETS=(0xf19f,0xf211,0xf311,0xf787)
# Explicit B3:B2 immediate stores. These are candidate transitions in an unresolved SFR context.
CHAIN=((0x2171,0x20db),(0x20ea,0x0e99),(0x0f90,0x164e),(0x16b0,0x0bc3))
STATES=(0x17e0,0x1c14,0x1d0e,0x27bd)
def hx(x):return '?' if x is None else f'{x:04X}'
def csvout(path,fields,rows):
    with path.open('w',newline='',encoding='utf-8') as f:w=csv.writer(f);w.writerow(fields);w.writerows(rows)
def aligned_pair(c,n,p,t,hi,lo):
    return p in n and p+3 in n and c[p:p+6]==bytes((0x75,hi,t>>8,0x75,lo,t&255))
def extend(c,dec,n):
    assert c[0x2739:0x2741]==bytes.fromhex('85b28285b383e473')
    assert all(p in n for p in (0x2739,0x273c,0x273f,0x2740))
    all_edges=set();rows=[]
    for writer,t in CHAIN:
        assert aligned_pair(c,n,writer,t,0xb3,0xb2)
        n2,e,s=trace(c,dec,[t],n,1)
        assert not any(reason=='overlap' for _,reason in s)
        rows.append((hx(writer),hx(t),len(n2)-len(n),sum(v[0] for p,v in n2.items() if p not in n),'SFR-context candidate; not dynamic reachability'))
        n=n2;all_edges|=e
    return n,all_edges,rows

def access_rows(c,n,e,roots,bank,dec):
    # Full byte pattern scan: includes unaligned/data candidates. No claim of exhaustive computed aliases.
    raw=[]
    for addr in TARGETS:
        for m in re.finditer(re.escape(b'\x90'+addr.to_bytes(2,'big')),c):
            p=m.start();q=p+3;effect='other';site=None;detail=''
            # Classify only short exact MOVX sequences, not arbitrary future use.
            if c[q:q+1]==b'\xe0':effect='read';site=q
            elif c[q:q+1]==b'\xf0':effect='write';site=q;detail='A'
            elif c[q:q+1]==b'\xe4' and c[q+1:q+2]==b'\xf0':effect='write';site=q+1;detail='00'
            elif c[q:q+1] in (b'\xe5',b'\x74') and c[q+2:q+3]==b'\xf0':effect='write';site=q+2;detail=('direct:' if c[q]==0xe5 else 'imm:')+f'{c[q+1]:02X}'
            raw.append((bank,hx(addr),hx(p),p in n,effect,hx(site),site in n if site is not None else False,detail))
    # CFG fixed point plus independent bounded straight-line DPTR survey (including incremented DPTR).
    states=propagate(n,{x for x in e if x[2] not in ('indirect-candidate',)},roots)
    observed=set()
    for p,(l,s,_) in n.items():
        lo,hi,a=states.get(p,UNKNOWN)
        if lo is None or hi is None or s not in ('MOVX A,@DPTR','MOVX @DPTR,A'):continue
        addr=hi*256+lo
        if addr in TARGETS:observed.add((bank,hx(addr),hx(p),'read' if s.startswith('MOVX A') else 'write',hx(a) if s.startswith('MOVX @') else '?','CFG constant candidate'))
    for p,addr,op,a,anchor in local_xdata(c,n):
        if addr in TARGETS:observed.add((bank,hx(addr),hx(p),op,hx(a),'straight-line candidate'))
    return raw,sorted(observed)

def e6_rows(c,n,bank,dec):
    rows=[]
    for p,(l,s,t) in sorted(n.items()):
        if re.search(r'(?<![0-9A-F])0xE6(?![0-9A-F])',s):
            k=s.split()[0];kind='bit ACC.6' if k in ('JB','JNB','JBC','SETB','CLR','CPL') or s.startswith('MOV C,') or s.startswith('MOV 0xE6,C') else 'direct byte E6' if '#0xE6' not in s else 'immediate literal'
            rows.append((bank,hx(p),kind,s,True))
    # Search all byte positions for direct writes; unaligned hits clearly marked.
    for p in range(len(c)-2):
        l,s,t=dec(c,p)
        if re.match(r'(MOV|INC|DEC|ANL|ORL|XRL|POP|XCH|DJNZ) 0xE6(?:,|$)',s) and not s.startswith('MOV 0xE6,C'):
            if p not in n:rows.append((bank,hx(p),'raw write-shaped pattern',s,False))
    return rows

def dispatch_fragment(code,start,hi,lo,ptr):
    # Tiny independent interpreter of original MOV direct,direct; CLR A; JMP @A+DPTR.
    d={hi:ptr>>8,lo:ptr&255,0x82:0x55,0x83:0xaa};a=0x77;p=start
    for _ in range(4):
        op=code[p]
        if op==0x85:src,dst=code[p+1:p+3];d[dst]=d[src];p+=3
        elif op==0xe4:a=0;p+=1
        elif op==0x73:return (d[0x83]*256+d[0x82]+a)&65535
        else:raise ValueError(f'unsupported dispatcher op {op:02x} at {p:04x}')
    raise ValueError('no indirect jump')

def mov_direct_fragment(code,p,d):
    assert code[p]==0x85
    src,dst=code[p+1:p+3];d=dict(d);d[dst]=d[src];return d

def ptr(v):return v.get(0x1a)*256+v.get(0x1b)
def vm_b1(x,d=None,bits=None):return VM(B1,x,d,bits)
class Tests(unittest.TestCase):
    def test_graph_chain(self):
        self.assertEqual(len(N0),10922);self.assertEqual(len(N1),3988)
        self.assertEqual(sum(v[0] for v in N1.values()),8221)
        self.assertIn(0x1f26,N1);self.assertIn(0xa67,N1)
        self.assertEqual(B1[0x15c2:0x15d5],bytes.fromhex('90d2527427f0a37455f07514d2751552121f59'))
        self.assertEqual(B1[0x215e:0x2171],bytes.fromhex('90d23c7427f0a37436f07514d275153c121f59'))
        for p,t in [(0x15d5,0x17e0),(0x17ee,0x27bd),(0x1845,0x1c14),(0x1c2d,0x27bd),(0x1c38,0x1d0e),(0x1c5d,0x17e0),(0x1d1c,0x27bd),(0x1d46,0x1c14)]:self.assertTrue(aligned_pair(B1,N1,p,t,0x1a,0x1b))
    def test_dispatcher(self):
        for t in range(65536):
            self.assertEqual(dispatch_fragment(B1,0x2755,0x1a,0x1b,t),t)
        for t in (0,0x20db,0x0e99,0x164e,0x0bc3,0xffff):self.assertEqual(dispatch_fragment(B1,0x2739,0xb3,0xb2,t),t)
        self.assertEqual(B1[0x27bd],0x22)
    def test_port_context_b0(self):
        for selector,mode in itertools.product(range(256),(0,1,255)):
            v=VM(B0,d={0x96:selector,0x97:mode});self.assertEqual(v.run(0x1f0f),('ret',0x1f1e));self.assertEqual(v.writes,[(0xf787,selector),(0xf786,mode)]);self.assertEqual(v.get(0x92),0x20)
            v=VM(B0,d={0x96:selector,0x97:mode});self.assertEqual(v.run(0x4d17,stop=0x4d26),('stop',0x4d26));self.assertEqual(v.writes,[(0xf787,selector),(0xf786,mode)])
            v=VM(B0,d={0x96:selector,0x97:mode});self.assertEqual(v.run(0x3a8c,stop=0x3a95),('stop',0x3a95));self.assertEqual(v.writes,[(0xf787,selector)]);self.assertEqual(v.get(0x92),0x10)
    def test_port_context_b1(self):
        # Execute from newly recovered instruction boundary, not the whole operation.
        for selector in range(256):
            vals=[(selector*7+i*19)&255 for i in range(4)];v=VM(B1,{0xf74c+i:b for i,b in enumerate(vals)},d={0x96:selector,0x9c:selector})
            self.assertEqual(v.run(0x1f21),('ret',0x1f58));self.assertEqual(v.writes,[(0xf787,selector),(0xf786,0)]+[(0xf788+i,0) for i in range(4)]+[(0xf78c+i,b) for i,b in enumerate(vals)])
            self.assertEqual(v.get(0x9c),(selector+1)&255)
    def test_copy_complete(self):
        # All zero/nonzero input categories; only logger and hardware wait 264E stubbed.
        for gate,err1,err2,event,b28,b6,b9 in itertools.product((0,1,255),(0,1),(0,1),(0,1,255),(0,1),(0,1),(0,1)):
            v=vm_b1({0xfa9e:gate,0xf79f:event,0xfba0:0xab},{0x1a:0x1c,0x1b:0x14,0x22:err1,0x2a:err2},{0x28:b28,6:b6,9:b9})
            self.assertEqual(v.run(0x1c14,stub=(0x2114,0x264e)),('ret',0x1c69));done=b9 or (b28 and event!=0)
            target=0x1c14;log=False
            if gate:
                if err1 or err2:target=0x27bd
                else:
                    if b6:target=0x1d0e
                    if done:target=0x17e0;log=True
                self.assertEqual(v.x[0xfa9e],0x19)
            self.assertEqual(ptr(v),target);self.assertEqual(any(t==0x2114 for _,t,_ in v.calls),log)
            if log:
                self.assertEqual(v.x[0xfba0],0x2b);self.assertEqual(v.x[0xfa11],0x18);self.assertEqual(v.bits[0x28],0)
            else:self.assertEqual(v.x[0xfba0],0xab)
    def test_copy_resume(self):
        for gate,err1,err2,b2,sample in itertools.product((0,1,255),(0,1),(0,1),(0,1),range(256)):
            v=vm_b1({0xfa9e:gate,0xfa05:0x5a,0xfaa5:sample},{0x1a:0x1d,0x1b:0x0e,0x22:err1,0x2a:err2},{2:b2,6:1})
            self.assertEqual(v.run(0x1d0e,stub=(0x2114,)),('ret',0x1d5a));expected=0x1d0e;log=False
            if gate:
                if err1 or err2:expected=0x27bd
                elif b2 and not sample:expected=0x1c14;log=True
                self.assertEqual(v.x[0xfa9e],0x19)
            self.assertEqual(ptr(v),expected);self.assertEqual(v.x[0xfa05],0x5a)
            self.assertEqual(any(t==0x2114 for _,t,_ in v.calls),log)
            if log:self.assertEqual(v.x[0xfa07],0x0b);self.assertEqual(v.bits[6],0)
    def test_e6_and_status(self):
        for selector in range(256):
            self.assertEqual(mov_direct_fragment(B0,0xab15,{0xe6:selector})[0x96],selector)
            self.assertEqual(mov_direct_fragment(B0,0xacc4,{0xe6:selector})[0x96],selector)
        for a,b,c,d in itertools.product((0,1,255),repeat=4):
            v=VM(B0,{0xf2fc:a,0xf211:b,0xf3fc:c,0xf311:d});self.assertEqual(v.run(0x7dd1,stop=0x7df6,stub=(0x9cea,0x5998,0x9a62)),('stop',0x7df6));self.assertEqual(bool(v.calls),bool(a and b or c and d))
    def test_address_survey(self):
        # Literal references to F19F/211/311 only in bank0; verify counted sites.
        for addr,count in [(0xf19f,2),(0xf211,4),(0xf311,5)]:
            self.assertEqual(B0.count(b'\x90'+addr.to_bytes(2,'big')),count);self.assertEqual(B1.count(b'\x90'+addr.to_bytes(2,'big')),0)
        self.assertEqual(B0[0x1f0f:0x1f1f],bytes.fromhex('90f787e596f090f786e597f075922022'))

if __name__=='__main__':
    ap=argparse.ArgumentParser();ap.add_argument('baseline');ap.add_argument('audit');ap.add_argument('out',type=Path);args=ap.parse_args();args.out.mkdir(parents=True,exist_ok=True)
    base=checked(load_image(args.baseline),BASELINE);B0=decode_w1(base[:0x20000]);B1=decode_w1(base[0x20000:0x40000]);dec=decoder(args.audit)
    N0,E0,S0,_,_,_,_,R0,V0,X0=expand(B0,dec,0);N1,E1,S1,_,_,_,_,R1,V1,X1=expand(B1,dec,1);prior_nodes=set(N1);prior=len(N1);prior_bytes=sum(v[0] for v in N1.values());N1,more,chain=extend(B1,dec,N1);E1|=more
    csvout(args.out/'new_cfg_local.csv',['offset','length','instruction','target'],((hx(p),l,s,hx(t)) for p,(l,s,t) in sorted(N1.items()) if p not in prior_nodes))
    csvout(args.out/'new_edges_local.csv',['source','target','kind'],((hx(p),hx(t),k) for p,t,k in sorted(more)))
    csvout(args.out/'callback_chain.csv',['writer_offset','target_offset','new_instructions','new_bytes','qualification'],chain)
    raw=[];obs=[];sfr=[]
    for b,c,n,e,r,v,x in [(0,B0,N0,E0,R0,V0,X0),(1,B1,N1,E1,R1,V1,X1)]:
        roots=set(r)|set(v)|set(x)|({t for _,t in CHAIN} if b else set());a,z=access_rows(c,n,e,roots,b,dec);raw+=a;obs+=z;sfr+=e6_rows(c,n,b,dec)
    csvout(args.out/'target_literal_refs.csv',['bank','xdata','anchor_offset','anchor_candidate','effect','access_offset','access_candidate','source'],raw)
    csvout(args.out/'target_resolved_refs.csv',['bank','xdata','access_offset','effect','constant_A','method'],obs)
    csvout(args.out/'e6_refs.csv',['bank','w1_offset','operand_kind','instruction','candidate_boundary'],sfr)
    summary={'baseline':BASELINE,'bank1_prior_nodes':prior,'bank1_prior_bytes':prior_bytes,'bank1_nodes':len(N1),'bank1_bytes':sum(v[0] for v in N1.values()),'bank1_payload_bytes':len(B1),'new_edges':len(more),'bank1_candidate_coverage_percent':round(100*sum(v[0] for v in N1.values())/len(B1),4),'unique_resolved_sites':len({tuple(r[:4]) for r in obs}),'synthetic_fragment_cases':75127,'raw_refs':len(raw),'resolved_rows':len(obs),'e6_rows':len(sfr),'tests':'see tests.txt; synthetic only'}
    (args.out/'summary.json').write_text(json.dumps(summary,indent=2)+'\n');print(json.dumps(summary,indent=2),flush=True)
    res=unittest.TextTestRunner(verbosity=2).run(unittest.defaultTestLoader.loadTestsFromTestCase(Tests));raise SystemExit(not res.wasSuccessful())
