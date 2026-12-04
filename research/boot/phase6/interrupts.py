#!/usr/bin/env python3
"""Hash-pinned offline IRQ/boot/recovery evidence. No hardware I/O or patching.
The fragment VM models only used instructions; callbacks explicitly stubbed.
W1 addresses are decoded offsets, not verified CPU addresses.
"""
import argparse,csv,json,itertools,unittest,hashlib,sys
from collections import defaultdict,Counter
from pathlib import Path
from register_compare import checked,load_image,BASELINE,decode_w1,decoder,w2_nodes,idioms
from phase3 import expand
from complete_gpio import extend

class VM:
    def __init__(self,c,x=None,d=None,bits=None):
        self.code=c; self.x=dict(x or {});self.d=dict(d or {});self.bits=dict(bits or {});self.writes=[];self.reads=[];self.calls=[];self.stack=[];self.retstack=[];self.iram={};self.selects=[]
    def get(self,d):return self.d.get(d,0)
    def put(self,d,v):
        self.d[d]=v&255
        if d==0x96:self.selects.append(v&255)
    @property
    def dp(self):return self.get(0x82)|self.get(0x83)<<8
    @dp.setter
    def dp(self,v):self.put(0x82,v);self.put(0x83,v>>8)
    def run(self,start,stop=None,stub=(),limit=50000):
        p=start
        for _ in range(limit):
            at=p
            if at==stop:return ('stop',at)
            op=self.code[p];p+=1
            def b():
                nonlocal p
                v=self.code[p];p+=1;return v
            def word():return b()*256+b()
            def rel(off):
                nonlocal p
                p=(p+(off if off<128 else off-256))&65535
            def bit(k):return (self.get(0xe0)>>(k-0xe0))&1 if 0xe0<=k<=0xe7 else self.bits.get(k,0)
            if op==0x90:self.dp=word()
            elif op==0xe0:self.put(0xe0,self.x.get(self.dp,0));self.reads.append(self.dp)
            elif op==0xf0:self.x[self.dp]=self.get(0xe0);self.writes.append((self.dp,self.get(0xe0)))
            elif op==0xe4:self.put(0xe0,0)
            elif op==0x74:self.put(0xe0,b())
            elif op==0x75:d=b();self.put(d,b())
            elif op==0xe5:self.put(0xe0,self.get(b()))
            elif op==0xf5:self.put(b(),self.get(0xe0))
            elif op==0x05:d=b();self.put(d,self.get(d)+1)
            elif op==0xa3:self.dp=(self.dp+1)&65535
            elif op==0x44:self.put(0xe0,self.get(0xe0)|b())
            elif op==0x54:self.put(0xe0,self.get(0xe0)&b())
            elif op==0x04:self.put(0xe0,self.get(0xe0)+1)
            elif op==0x14:self.put(0xe0,self.get(0xe0)-1)
            elif op==0x24:self.put(0xe0,self.get(0xe0)+b())
            elif 0x78<=op<=0x7f:self.put(op-0x78,b())
            elif 0xf8<=op<=0xff:self.put(op-0xf8,self.get(0xe0))
            elif 0xe8<=op<=0xef:self.put(0xe0,self.get(op-0xe8))
            elif 0x88<=op<=0x8f:self.put(b(),self.get(op-0x88))
            elif op==0xf6:self.iram[self.get(0)]=self.get(0xe0)
            elif 0xd8<=op<=0xdf:
                off=b();d=op-0xd8;self.put(d,self.get(d)-1)
                if self.get(d):rel(off)
            elif op==0xc0:self.stack.append(self.get(b()))
            elif op==0xd0:self.put(b(),self.stack.pop())
            elif op in (0x20,0x30):
                k=b();off=b()
                if bool(bit(k))==(op==0x20):rel(off)
            elif op in (0xc2,0xd2):self.bits[b()]=int(op==0xd2)
            elif op in (0x60,0x70,0x80):
                off=b()
                if op==0x80 or (op==0x60 and not self.get(0xe0)) or (op==0x70 and self.get(0xe0)):rel(off)
            elif op==0x12:
                t=word();self.calls.append((at,t,self.get(0x96),self.get(7)))
                if t not in stub:self.retstack.append(p);p=t
            elif op==0x02:p=word()
            elif op==0x22:
                if not self.retstack:return ('ret',at)
                p=self.retstack.pop()
            elif op==0x32:return ('reti',at)
            elif op==0:pass
            else:raise ValueError(f'Unsupported {op:02x} at {at:04x}')
        raise ValueError(f'limit {p:04x}')

VECTORS={'w1b0':[(0,0xa1b8,None),(3,0x6e58,0x6f4a),(0x13,0x9012,0x906a)],'w1b1':[(0,0x22b2,None),(3,0x230f,0x233a),(0x13,0x1cbf,0x1d0d)],'w2':[(0,0xcf3e,None),(3,0x976a,0x97d8),(0xb,0x22,0x22),(0x13,0x7391,0x7447),(0x1b,0x2a,0x2a),(0x23,0xdf52,0xdf52),(0x2b,0xdf51,0xdf51),(0x3b,0x6e5d,0x6f1e),(0x43,0x8721,0x87a3)]}
BOOTS={'w1b0':(0xa1b8,0xa6a2,0xd000,0xefff,0x5f,[(0xf0f4,1),(0xf1f4,1),(0xf2f4,0),(0xf3f4,0)]),'w1b1':(0x22b2,0x2282,0xd000,0xefff,0x4b,[(0xfc3d,0xcf)]+[(a,1) for a in (0xf0f4,0xf1f4,0xf2f4,0xf3f4)]),'w2':(0xcf3e,0x7c56,0x3000,0x4fef,0x6f,[])}
IRQ={'w1b0':(0x9012,0x906a,[(0xfc3b,0xa58c,None),(0xf7f0,0x3572,None),(0xf3f0,0x59d3,3),(0xf0f0,0x59d3,0),(0xf1f0,0x59d3,1)]),'w1b1':(0x1cbf,0x1d0d,[(0xf7f0,0x16,None),(0xf0f0,0xfb3,0),(0xf1f0,0xfb3,1),(0xf2f0,0xfb3,2)])}
class Tests(unittest.TestCase):
    def test_vectors(self):
        for name,rows in VECTORS.items():
            c,n=IM[name]
            for v,t,end in rows:
                self.assertEqual(c[v:v+3],bytes((2,t>>8,t&255)));self.assertIn(v,n);self.assertIn(t,n)
                if end is not None:self.assertEqual(c[end],0x32);self.assertIn(end,n)
    def test_boot_clear(self):
        for name,(start,stop,lo,hi,sp,prefix) in BOOTS.items():
            v=VM(IM[name][0],{lo-1:0x55,hi+1:0xaa});self.assertEqual(v.run(start,stop),('stop',stop))
            self.assertEqual(v.iram,{i:0 for i in range(1,256)})
            self.assertEqual(v.writes,prefix+[(i,0) for i in range(lo,hi+1)])
            self.assertEqual(v.get(0x81),sp);self.assertEqual(v.x[lo-1],0x55);self.assertEqual(v.x[hi+1],0xaa)
    def test_irq_dispatch(self):
        for name,(start,end,rows) in IRQ.items():
            for active in itertools.product((0,1,255),repeat=len(rows)):
                for e6 in (0,1,2,3,255):
                    d={0xe0:0xa7,0xf0:0x51,0x82:0x33,0x83:0x22,0xd0:0x10,0x96:0x55,0xe6:e6}
                    v=VM(IM[name][0],dict(zip([r[0] for r in rows],active)),d)
                    self.assertEqual(v.run(start,stub={r[1] for r in rows}),('reti',end));self.assertEqual(v.stack,[])
                    self.assertEqual([(t,sel) for _,t,sel,_ in v.calls],[(t,sel if sel is not None else 0x55) for (_,t,sel),a in zip(rows,active) if a])
                    self.assertEqual(v.writes,[(0xfc17,e6 if name=='w1b0' else 0)])
                    self.assertEqual([v.get(i) for i in (0xe0,0xf0,0x82,0x83,0xd0)],[d[i] for i in (0xe0,0xf0,0x82,0x83,0xd0)])
    def test_b1_vector3(self):
        for event,saved in itertools.product((0,1,255),range(256)):
            v=VM(IM['w1b1'][0],{0xf8f0:event},d={0xd2:saved,0xe0:0x32,0xd0:0x10})
            self.assertEqual(v.run(0x230f,stub=(0x152e,)),('reti',0x233a));self.assertEqual(v.writes,[(0xfc17,saved)] if event else []);self.assertEqual(len(v.calls),int(bool(event)))
    def test_w2_vector3(self):
        # Stub callees; check bit priority and exact observed writes, not register W1C semantics.
        for high,low,busy,gate in itertools.product(range(256),(0,0x80,0xff),(0,1),(0,1)):
            v=VM(IM['w2'][0],{0x000e:low,0x000f:high,0x35b5:busy},bits={0x71:gate,0x72:1})
            self.assertEqual(v.run(0x976a,stub=(0xde95,0xce9c,0xdce4)),('reti',0x97d8))
            calls=[];writes=[];bits={0x71:gate,0x72:1}
            if high&0x10:calls.append(0xde95);bits.update({0x70:1,0x75:1})
            elif high&0x20:
                calls.append(0xce9c)
                if gate:bits[0x75]=1
            elif high&1:writes.append((0xf,1));bits[0x72]=0;calls.append(0xdce4)
            if low&0x80:
                writes.append((0xe,0x80))
                if busy:bits.update({0x72:1,0x75:1});calls.append(0xdce4)
            self.assertEqual(v.writes,writes);self.assertEqual(v.bits,bits);self.assertEqual([t for _,t,_,_ in v.calls],calls)
            self.assertEqual((v.get(0x32),v.get(0x33)),(low,high))
    def test_callback_save_restore(self):
        for hi,lo in itertools.product(range(256),range(256)):
            v=VM(IM['w2'][0],d={6:hi,7:lo,0x68:0x11,0x69:0x22});self.assertEqual(v.run(0xdca2),('ret',0xdcac))
            self.assertEqual(v.writes,[(0x3422,hi),(0x3423,lo)]);self.assertEqual(v.bits[0x15],1)
            self.assertEqual(v.run(0xda0e),('ret',0xda1b));self.assertEqual((v.get(0x68),v.get(0x69)),(hi,lo));self.assertEqual(v.bits[0x15],0)
    def test_irq_gate(self):
        for mode,initial in itertools.product((0,1),range(256)):
            v=VM(IM['w2'][0],d={0xe8:initial},bits={0:mode,0xa8:1,0xaf:1});self.assertEqual(v.run(0xdc55),('ret',0xdc5f));self.assertEqual(v.get(0xe8),2);self.assertEqual(v.bits[0xa8],0);self.assertEqual(v.bits[0xaf],0)
            self.assertEqual(v.run(0x002e),('ret',0x003a));self.assertEqual(v.bits[0xaf],1);self.assertEqual(v.get(0xe8),3 if mode else 2);self.assertEqual(v.bits[0xa8],0 if mode else 1)
    def test_d2db(self):
        for flag,hi,lo in itertools.product((0,1),range(256),range(256)):
            v=VM(IM['w2'][0],{0x3422:hi,0x3423:lo},d={0x68:0xaa,0x69:0x55},bits={0x15:flag});self.assertEqual(v.run(0xd2db,stub=(0xdcd9,)),('ret',0xd2f0))
            self.assertEqual((v.get(0x68),v.get(0x69)),(hi,lo) if flag else (0xbb,0x21));self.assertEqual(v.bits[0x15],0);self.assertEqual(v.get(7),0x24 if flag else 0x40);self.assertEqual(v.writes,[])
    def test_d53f(self):
        for flag,initial in itertools.product((0,1),range(256)):
            v=VM(IM['w2'][0],{0x346c:initial},d={0x68:0x12,0x69:0x34},bits={0x10:flag})
            self.assertEqual(v.run(0xd53f,stub=(0xdf21,0xdcd9,0xd4ef,0xddc2)),('ret',0xd552));self.assertEqual(v.writes,[] if flag else [(0x346c,0),(0x7cdc,1)]);self.assertEqual((v.get(0x68),v.get(0x69)),(0x12,0x34) if flag else (0xc4,0x28))
            if not flag:self.assertEqual([t for _,t,_,_ in v.calls],[0xdf21,0xdcd9,0xd5da,0xd4ef,0xddc2])
    def test_d4ef(self):
        for flag,v0 in itertools.product((0,1),range(256)):
            v=VM(IM['w2'][0],{0x346c:v0},bits={0:flag});self.assertEqual(v.run(0xd4ef,stop=0xcd42,stub=(0xcc4f,0xd48a)),('stop',0xcd42));self.assertEqual([t for _,t,_,_ in v.calls],[] if not flag else [0xd48a if v0 else 0xcc4f])

def csvout(path,fields,rows):
    with path.open('w',newline='',encoding='utf-8') as f:w=csv.writer(f);w.writerow(fields);w.writerows(rows)
def hx(x):return '' if x is None else f'{x:04X}'
def main():
    global IM
    ap=argparse.ArgumentParser();ap.add_argument('baseline');ap.add_argument('audit');ap.add_argument('out',type=Path);a=ap.parse_args();a.out.mkdir(parents=True,exist_ok=True)
    base=checked(load_image(a.baseline),BASELINE);assert base[0x10000:0x1fffc]==base[0x30000:0x3fffc];dec=decoder(a.audit)
    b0=decode_w1(base[:0x20000]);b1=decode_w1(base[0x20000:0x40000]);w2=base[0x10000:0x10000+0xdf65];n0=expand(b0,dec,0)[0];n1=extend(b1,dec,expand(b1,dec,1)[0])[0];n2=w2_nodes(w2,a.audit);IM={'w1b0':(b0,n0),'w1b1':(b1,n1),'w2':(w2,n2)}
    csvout(a.out/'vectors.csv',['block','vector','target','reti','vector_bytes'],((name,hx(v),hx(t),hx(end),c[v:v+3].hex()) for name,rows in VECTORS.items() for c,n in [IM[name]] for v,t,end in rows))
    csvout(a.out/'boot_ranges.csv',['block','entry','next','xdata_first','xdata_last','bytes','SP'],((name,hx(start),hx(stop),hx(lo),hx(hi),hi-lo+1,hx(sp)) for name,(start,stop,lo,hi,sp,_) in BOOTS.items()))
    csvout(a.out/'irq_dispatch.csv',['block','entry','event_address','call_target','SFR96_selected'],((name,hx(start),hx(addr),hx(t),hx(sel)) for name,(start,end,rows) in IRQ.items() for addr,t,sel in rows))
    # Full candidate direct reads/writes; no physical aliases inferred. Bit operands separated by opcode/mnemonic.
    selectors=[]
    for name,(c,n) in IM.items():
        for p,(l,s,t) in sorted(n.items()):
            if any(k in s for k in ('0x96','0x97','0xE6','0xA8','0xE8','0xAF')):selectors.append((name,hx(p),s,c[p:p+l].hex()))
    csvout(a.out/'selector_refs_local.csv',['block','offset','mnemonic','bytes'],selectors)
    # Test the proposed uniform address translation against nearby/control offsets.
    maps={}
    for name,(c,n) in IM.items():
        d=defaultdict(list)
        for p,addr,kind,args,aligned,_ in idioms(c,n):
            if aligned:d[addr,kind,args].append(p)
        maps[name]=d
    alias=[];matches=[]
    for delta in (0,0x6000,0x7000,0x7f00,0x8000,0x8100,0x9000,0xa000):
        for name in ('w1b0','w1b1'):
            pairs=[]
            for (addr,kind,args),ps in sorted(maps[name].items()):
                qs=maps['w2'].get((addr-delta,kind,args))
                if qs:
                    pairs.append(kind);matches.append((name,hx(delta),hx(addr),hx(addr-delta),kind,args,';'.join(map(hx,ps)),';'.join(map(hx,qs))))
            alias.append((name,hx(delta),len(pairs),pairs.count('read'),len(pairs)-pairs.count('read')))
    csvout(a.out/'alias_controls.csv',['block','subtract_from_w1','matched_keys','plain_reads','other_operations'],alias)
    csvout(a.out/'alias_matches.csv',['block','subtract_from_w1','w1_address','w2_address','operation','operand','w1_offsets','w2_cpu'],matches)
    csvout(a.out/'branch_scope.csv',['block','candidate_nodes','direct_targets','outside_payload','not_decoded','indirect_jump_sites'],((name,len(n),sum(t is not None for l,s,t in n.values()),sum(t is not None and not 0<=t<len(c) for l,s,t in n.values()),sum(t is not None and t not in n for l,s,t in n.values()),sum(s=='JMP @A+DPTR' for l,s,t in n.values())) for name,(c,n) in IM.items()))
    result=unittest.TextTestRunner(verbosity=2).run(unittest.defaultTestLoader.loadTestsFromTestCase(Tests));summary={'baseline':BASELINE,'nodes':{k:len(n) for k,(c,n) in IM.items()},'vector_entries':sum(map(len,VECTORS.values())),'irq_dispatch_cases':(3**5+3**4)*5,'b1_vector3_cases':768,'boot_cases':3,'w2_vector3_cases':3072,'callback_save_restore_cases':65536,'irq_gate_cases':512,'d2db_cases':131072,'d53f_cases':512,'d4ef_cases':512,'tests_run':result.testsRun,'tests_pass':result.wasSuccessful(),'physical_validation':False}
    (a.out/'summary.json').write_text(json.dumps(summary,indent=2)+'\n');return int(not result.wasSuccessful())
if __name__=='__main__':sys.exit(main())
