#!/usr/bin/env python3
"""Hash-pinned W1 FDxx event/registration/reset survey. No device I/O, no patches.
W1 addresses are decoded offsets; W2 addresses are CPU offsets. Tests use synthetic
RAM or an explicitly hypothetical indexed aperture, never hardware timing/semantics.
"""
import argparse, itertools, json, re, sys, unittest, hashlib
from pathlib import Path
from register_compare import checked, load_image, BASELINE, decode_w1, decoder, w2_nodes, local_xdata, csvout, hx
from phase3 import expand
from complete_gpio import extend
from vm_w1 import VM
COUNTS={}
class Indexed(VM):
    """Only FD56/FDB8 and A6 have synthetic per-selector read behavior."""
    def __init__(self,c,x,d,rows):
        super().__init__(c,x,d);self.rows=rows;self.x=Aperture(self.x,self);self.selects=[]
    def get(self,a):
        if a==0xa6 and 0<=self.d.get(0x96,0)<len(self.rows):return 1<<self.d.get(0x96,0)
        return super().get(a)
    def put(self,a,v):
        super().put(a,v)
        if a==0x96:self.selects.append(v&255)
class Aperture(dict):
    def __init__(self,x,v):super().__init__(x);self.v=v
    def get(self,a,default=None):
        i=self.v.d.get(0x96,0)
        if a in (0xfd56,0xfdb8) and i<len(self.v.rows):return self.v.rows[i][0 if a==0xfd56 else 1]
        return super().get(a,default)
def mem(v,a,n):return bytes(v.x.get(a+i,0) for i in range(n))
def pair(v,hi,lo):return v.get(hi)*256+v.get(lo)
def initnode(x,a,cb,nxt,prev):
    x.update({a+i:b for i,b in enumerate(cb.to_bytes(2,'big')+nxt.to_bytes(2,'big')+prev.to_bytes(2,'big'))})
class Tests(unittest.TestCase):
    def test_irq_event_prefix(self):
        count=0
        for bank,i,down,other,busy,status,dev in itertools.product(range(2),range(4),(0,1,255),(0,1,255),(0,1,255),(0,1,255),(0,1,255)):
            x={0xfddd:down,0xfddc:other,0xfd50:status,0xfd11:dev,0xecab+i:busy}
            v=VM(B[bank],x,{0x96:i},bits={0x43:int(bool(busy))})
            end=(0x59fc,0xfd9)[bank]
            self.assertEqual(v.run((0x59d3,0xfb3)[bank],stop=end),('stop',end))
            exp=[(0xfddd if dev else 0xfddc,1)] if down and other and not busy and status else []
            self.assertEqual(v.writes,exp);count+=1
        COUNTS['irq_event_prefix']=count
    def test_registration(self):
        count=0
        for bank,i,busy,mode in itertools.product(range(2),range(4),(0,1),(0,1,255)):
            if bank==1 and i==3:continue # no bank1 IRQ selector3 demonstrated
            head=(0xe7d9,0xd25b)[bank];a=(0xec8c,0xd211)[bank]+6*i
            x={0xecab+i:busy,0xfdfc:mode};initnode(x,head,0x1234,head,head);initnode(x,a,0x5678,0xaaaa,0xbbbb)
            v=VM(B[bank],x,{0x96:i,0xa2:0x11,0xa3:0x22,0xa1:0x33,0x2c:head>>8,0x2d:head&255,0x3b:head>>8,0x3c:head&255},bits={0x43:busy})
            end=(0x5a79,0x1003)[bank]
            self.assertEqual(v.run((0x5a3c,0xfe8)[bank],stop=end),('stop',end))
            if busy:self.assertEqual(v.writes,[]);self.assertEqual(pair(v,0xa3,0xa2),0x2211)
            else:
                self.assertEqual(mem(v,a,6),b'\x56\x78'+head.to_bytes(2,'big')*2)
                self.assertEqual(mem(v,head,6),b'\x12\x34'+a.to_bytes(2,'big')*2)
                self.assertEqual(v.x[0xfd34],2)
                if bank==0:
                    self.assertEqual(v.x[0xecab+i],1);self.assertEqual(v.x[0xfda2],1)
                    self.assertEqual(pair(v,0xa3,0xa2),0x7306 if mode else 0xa189)
                    if mode:self.assertEqual(v.x[0xfc19],i);self.assertEqual(v.get(0xa1),7)
                else:self.assertEqual(v.bit(0x43),1);self.assertEqual(pair(v,0xa3,0xa2),0x2251)
            count+=1
        COUNTS['registration']=count
    def test_generation_fragment(self):
        count=0
        for bank,i,val in itertools.product(range(2),range(4),range(256)):
            v=VM(B[bank],{0xfdf3:val},{0x96:i,0x97:0xa5})
            start,end,log=(0x5ae8,0x5b42,0xa952) if bank==0 else (0x1036,0x1090,0x262d)
            self.assertEqual(v.run(start,stop=end,stub=(log,)),('stop',end))
            expected=[];sel=0xa5
            if val in (1,2) and i<3:expected=[(0xfd45,0x17),(0xfd08,0x24),(0xfd09,0xe4)];sel=1
            if val==3 and i<2:expected=[(0xfd45,0x17+i)];sel=0
            self.assertEqual(v.writes,expected);self.assertEqual(v.get(0x97),sel)
            self.assertEqual([r for _,t,r in v.calls if t==log],[0x30+val] if val in (1,2,3) else [])
            count+=1
        COUNTS['generation_fragment']=count
    def test_noevent(self):
        count=0
        for bank,i in itertools.product(range(2),range(4)):
            v=VM(B[bank],{0xfddd:0,0xfddc:0},{0x96:i})
            start,stub=(0x5a2d,()) if bank==0 else (0xfd9,(0x2114,0x25ad,0x262d))
            self.assertEqual(v.run(start,stub=stub)[0],'ret')
            self.assertEqual(v.writes,[(0xfd4c,0xcf),(0xfd4d,255),(0xfd4e,255),(0xfd4f,255)])
            count+=1
        COUNTS['noevent']=count
    def test_down_branch(self):
        count=0
        for i,mode,mask,old in itertools.product(range(4),(0,1,255),(0,1,2,4,8,255),(0,85,255)):
            x={0xfddd:1,0xfdfc:mode,0xec8a:old,0xfc38:255,0xe7e5:255,0xecaa:255}
            v=VM(B[0],x,{0x96:i,0xa6:mask});self.assertEqual(v.run(0x5a79,stub=(0x9cea,0xa8d1))[0],'ret')
            if mode:
                e=[(0xfd00,0x13)]+([(0xf3f4,1)] if i==3 else [])+[(0xeca9,1),(0xfc38,0),(0xe7e5,0),(0xecaa,0)]
            else:e=[(0xfdf4,1),(0xec8a,old&~mask)]
            self.assertEqual(v.writes,e+[(0xfda1,1),(0xfdf0,0x80)]);count+=1
        for i,old in itertools.product(range(3),(0,1)):
            v=VM(B[1],{0xfddd:1},{0x96:i},bits={0x41:old});self.assertEqual(v.run(0x1003,stub=(0x2114,0x25ad))[0],'ret')
            self.assertEqual(v.writes,[(0xfdf4,1),(0xfdf0,0x80)]);self.assertEqual(v.bit(0x41),1);count+=1
        COUNTS['down_branch']=count
    def test_gen_tail(self):
        count=0
        for i,mode,fd50,fda6,old,mask in itertools.product(range(4),(0,1),(0,1),(0,1),(0,255),(0,1,2,4,8,255)):
            v=VM(B[0],{0xfdfc:mode,0xfd50:fd50,0xfda6:fda6,0xec8a:old},{0x96:i,0xa6:mask})
            self.assertEqual(v.run(0x5b42)[0],'ret')
            exp=[] if mode else [(0xec8a,old|mask)]
            if not(mode or fd50 or fda6):exp+=[(0xfda1,1)]
            self.assertEqual(v.writes,exp+[(0xfddc,1)]);count+=1
        COUNTS['gen_tail']=count
    def test_global_reset_gate(self):
        count=0
        for down,mode,hi,lo in itertools.product((0,1,255),(0,1,255),(0,0x73,255),(0,6,255)):
            v=VM(B[0],{0xfddd:down,0xfdfc:mode},{0xa3:hi,0xa2:lo})
            self.assertEqual(v.run(0x59fc,stop=0x5a2d,stub=(0x5b83,0xa8d1,0x9cea,0x9a62)),('stop',0x5a2d))
            want=bool(down and mode and hi==0x73 and lo==6)
            self.assertEqual([t for _,t,_ in v.calls if t==0x9a62],[0x9a62] if want else [])
            self.assertEqual(v.writes,[(0xfdf4,1),(0xfc8c,0x64)] if want else []);count+=1
        COUNTS['global_reset_gate']=count
    def test_global_reset_sequence(self):
        count=0
        for rows,chip,sel in itertools.product(itertools.product(((0,0),(0,1),(1,0),(1,1)),repeat=4),(0,0x60),(0,1)):
            x={0xfc03:chip,0xf041:0xff,0xf141:0x55,0xf047:0xff,0xf147:0x55,0xfc38:0xff,0xfc02:0xff,0xfc3c:0xff}
            v=Indexed(B[0],x,{0x96:9,0x97:sel,0xa8:0xff},rows)
            self.assertEqual(v.run(0x9a62,stop=0x9a9f,stub=(0x9cea,)),('stop',0x9a9f))
            want=sum(1<<i for i,(a,b) in enumerate(rows) if not a and b)
            self.assertEqual(v.x[0xfcd8],want);self.assertEqual(v.selects,[0,1,2,3,4]);self.assertEqual(v.get(0x97),sel);self.assertEqual(v.bit(0xaf),0)
            expected=[(0xfcd8,0)];m=0
            for i,(a,b) in enumerate(rows):
                if not a and b:m|=1<<i;expected.append((0xfcd8,m))
            if chip!=0x60:expected += [(0xf041,0xbf),(0xf141,0x15)]
            expected += [(0xf047,0x7f),(0xf147,0x55),(0xfc38,0),(0xfc02,2),(0xfc3c,0x60)]
            self.assertEqual(v.writes,expected)
            self.assertEqual([t for _,t,_ in v.calls if t in (0x9fd7,0xaa22)],[0x9fd7,0xaa22]);count+=1
        COUNTS['global_reset_sequence']=count
    def test_host_off_callback_gate(self):
        count=0
        for i,pending,chip,sel in itertools.product(range(4),(0,1,255),(0,0x60),(0,1)):
            x={0xfda1:pending,0xec8b:1,0xfc03:chip,0xf041:0xff,0xf141:0x55,0xf047:0xff,0xf147:0xff}
            v=VM(B[0],x,{0x96:i,0x97:sel});end=0x73d3 if pending else 0x733d
            self.assertEqual(v.run(0x7306,stop=end,stub=(0x9cea,)),('stop',end))
            calls=[t for _,t,_ in v.calls if t in (0x9fd7,0xa939)]
            self.assertEqual(calls,[] if pending else [0x9fd7]+([0xa939] if i==3 else []))
            expected=[] if pending or chip==0x60 else [(0xf041,0xbf),(0xf141,0x15)]
            if not pending:expected += [(0xf047,0x7f),(0xf147,0x7f)]
            self.assertEqual(v.writes,expected);self.assertEqual(v.get(0x97),sel);count+=1
        COUNTS['host_off_callback_gate']=count
    def test_mode2_bank1(self):
        count=0
        for rows in itertools.product(((0,0),(0,1),(1,0),(1,1)),repeat=3):
            v=Indexed(B[1],{}, {0x96:9,0xa8:255},rows)
            self.assertEqual(v.run(0x1bba,stop=0x1be8,stub=(0x2114,)),('stop',0x1be8));self.assertEqual(v.selects,[0,1,2,3]);self.assertEqual(v.bit(0xaf),0)
            self.assertEqual(v.x[0xfcd8],sum(1<<i for i,(a,b) in enumerate(rows) if not a and b));count+=1
        # Terminal write helper in b1; calling context intentionally not inferred.
        for dp in (0xfc38,0xf8f0,0xe000):
            v=VM(B[1],{}, {0x82:dp&255,0x83:dp>>8});self.assertEqual(v.run(0x234d)[0],'ret');self.assertEqual(v.writes,[(dp,0),(0xfc02,2),(0xfc3c,0x60)]);count+=1
        COUNTS['mode2_bank1']=count
    def test_entry_evidence(self):
        for bank,rows in [(0,[(0x9040,0x59d3),(0x904c,0x59d3),(0x9058,0x59d3),(0x5a2a,0x9a62),(0x9a90,0x9fd7),(0x9a93,0xaa22)]),(1,[(0x1ce3,0xfb3),(0x1cef,0xfb3),(0x1cfb,0xfb3),(0xff4,0x1f59)])]:
            for p,t in rows:self.assertIn(p,N[bank]);self.assertEqual(B[bank][p:p+3],b'\x12'+t.to_bytes(2,'big'))
        for bank,p,t in [(0,0x5a60,0x7306),(0,0x5a68,0xa189),(1,0xff7,0x2251)]:
            self.assertEqual(B[bank][p:p+6],bytes((0x75,0xa3,t>>8,0x75,0xa2,t&255)));self.assertIn(t,N[bank]);self.assertIn(p,N[bank]);self.assertIn(p+3,N[bank])
        self.assertEqual(B[0][0x971f:0x9727],b'\n@m srst');self.assertEqual(B[0][0x406f:0x4073],b' gen');self.assertEqual(B[1][0xe8a:0xe8e],b' gen')
        COUNTS['entry_evidence']=16

def main():
    global B,N
    ap=argparse.ArgumentParser();ap.add_argument('baseline');ap.add_argument('audit');ap.add_argument('out',type=Path);args=ap.parse_args();args.out.mkdir(parents=True,exist_ok=True)
    base=checked(load_image(args.baseline),BASELINE);assert base[0x10000:0x1fffc]==base[0x30000:0x3fffc];dec=decoder(args.audit)
    B=[decode_w1(base[i*0x20000:(i+1)*0x20000]) for i in range(2)];N=[expand(c,dec,i)[0] for i,c in enumerate(B)];N[1]=extend(B[1],dec,N[1])[0]
    w2=base[0x10000:0x10000+0xdf65];n2=w2_nodes(w2,args.audit)
    targets={0xfddd,0xfddc,0xfdf3,0xfdf4,0xfdf0,0xfd45,0xfd08,0xfd09,0xfd4c,0xfd4d,0xfd4e,0xfd4f,0xfd50,0xfd11,0xfdfc,0xfda1,0xfda2,0xfda3,0xfd34,0xfd56,0xfdb8,0xfc19,0xfc8c,0xfcd8,0xfc02,0xfc38,0xfc3c,0xec8a,0xf3f4}
    rows=[]
    for i,(c,n) in enumerate(zip(B,N)):
        for p,a,op,v,anchor in local_xdata(c,n):
            if a in targets:rows.append((i,hx(p),hx(a),op,'' if v is None else f'{v:02X}',hx(anchor)))
    csvout(args.out/'w1_event_refs.csv',['bank','decoded_offset','XDATA','operation','constant_if_resolved','anchor'],sorted(set(rows)))
    # W2 comparison: exact same literal addresses and low-byte correspondence under FDxx -> 63xx.
    # This is not a map; no runtime connection inferred from coincident low bytes.
    compared=[]
    for p,a,op,v,anchor in local_xdata(w2,n2):
        if a in targets or (a+0x9a00 in targets and 0x6300<=a<=0x63ff):compared.append((hx(p),hx(a),op,'' if v is None else f'{v:02X}',hx(anchor),'same_address' if a in targets else 'FDxx_minus_9A00'))
    csvout(args.out/'w2_comparison.csv',['cpu','XDATA','operation','constant_if_resolved','anchor','comparison_only'],sorted(set(compared)))
    raw=[]
    for name,c,n in [('w1b0',B[0],N[0]),('w1b1',B[1],N[1]),('w2',w2,n2)]:
        for m in re.finditer(rb'\x90(..)',c,re.S):
            a=int.from_bytes(m[1],'big')
            if a in targets or 0x634c<=a<=0x634f:raw.append((name,hx(m.start()),hx(a),m.start() in n))
    csvout(args.out/'literal_survey.csv',['block','offset','DPTR_literal','aligned_candidate'],raw)
    with (args.out/'tests.txt').open('w',encoding='utf-8') as f:
        result=unittest.TextTestRunner(stream=f,verbosity=2).run(unittest.defaultTestLoader.loadTestsFromTestCase(Tests))
    summary={'baseline':BASELINE,'w1_nodes':[len(x) for x in N],'w2_nodes':len(n2),'tests_run':result.testsRun,'tests_pass':result.wasSuccessful(),'cases':COUNTS,'total_cases':sum(COUNTS.values()),'physical_validation':False,'w1_resolved_refs':len(set(rows)),'w2_comparison_refs':len(set(compared)),'w2_same_address_refs':sum(1 for x in set(compared) if x[-1]=='same_address')}
    (args.out/'summary.json').write_text(json.dumps(summary,indent=2,sort_keys=True)+'\n');print(json.dumps(summary));return int(not result.wasSuccessful())
if __name__=='__main__':sys.exit(main())
