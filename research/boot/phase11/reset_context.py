#!/usr/bin/env python3
"""Bounded offline W1 mode dispatch/reset evidence; no hardware or firmware I/O."""
import argparse, csv, itertools, json, re, sys, unittest
from pathlib import Path
from register_compare import checked, load_image, BASELINE, decode_w1, decoder, local_xdata, csvout, hx
from phase3 import expand
from complete_gpio import extend
from vm_reset import VM
COUNTS={}
class Tests(unittest.TestCase):
    def test_mode_dispatch(self):
        count=0
        for bank,value in itertools.product(range(2),range(256)):
            targets=((0x8a40,0x9a62,0x93a2,0xad4d),(0x19b3,0x1bba,0x1df0,0x2779))[bank]
            # Start at the actual FC02 read; default is a call, stop at entry.
            v=VM(B[bank],{0xfc02:value});target=targets[value if value<3 else 3]
            self.assertEqual(v.run((0xa6a8,0x2297)[bank],stop=target),('stop',target))
            self.assertEqual(v.reads,[0xfc02]);self.assertEqual(v.writes,[]);count+=1
        COUNTS['mode_dispatch']=count
    def test_mode2_calls(self):
        seqs=((0x622e,0xa5d4,0x869d,0xacd0,0xa999,0xad85,0xad8c,0x94cc,0xa7e9,0x6c49),(0x2114,0x271b,0x2475,0x15bf,0x214c,0x278f,0x2796,0x10c1))
        for bank in range(2):
            v=VM(B[bank],{0xfcd8:0xa5});end=(0x93c3,0x1e0f)[bank];seq=seqs[bank]
            self.assertEqual(v.run((0x93a2,0x1df0)[bank],stop=end,stub=seq),('stop',end))
            self.assertEqual([x[1] for x in v.calls],list(seq));self.assertEqual(v.get(0xa8),5);self.assertEqual(v.x[0xfcd8],0xa5)
        COUNTS['mode2_calls_stubbed']=2
    def test_mode2_consumes_selector(self):
        count=0
        for bank,mask in itertools.product(range(2),range(256)):
            v=VM(B[bank],{0xfc02:2,0xfcd8:mask})
            if bank==0:
                self.assertEqual(v.run(0x622e,stop=0x6259),('stop',0x6259));self.assertEqual(v.writes,[(0xfc3d,0x87),(0xfc02,0xff),(0xe7d5,0xff),(0xe7d6,0xff),(0xe7d3,0x80),(0xe7d4,0),(0xe7d7,0),(0xe7d8,0),(0xfc04,0x33),(0xfc05,0xe9)])
            else:
                self.assertEqual(v.run(0x271b,stub=(0x2114,)),('ret',0x2728));self.assertEqual(v.writes,[(0xfc02,0xff)])
            self.assertEqual(v.x[0xfcd8],mask);count+=1
        COUNTS['mode2_selector_and_mask']=count
    def test_fcd8_gate(self):
        count=0
        # All mask pairs with FDA1=0 and FDFE=0, plus representative secondary paths.
        for mask,sel in itertools.product(range(256),repeat=2):
            v=VM(B[0],{0xfda1:0,0xfcd8:mask,0xfdfe:0},{0xa6:sel})
            if mask&sel:
                self.assertEqual(v.run(0xa189,stop=0x8fb7,stub=(0x921a,)),('stop',0x8fb7));self.assertEqual(v.writes,[])
            else:
                self.assertEqual(v.run(0xa189,stub=(0x921a,)),('ret',0xa1b7));self.assertEqual(v.writes,[(0xfd17,4)]);self.assertEqual((v.get(0xa3),v.get(0xa2)),(0x91,0x1a))
            self.assertEqual(v.x[0xfcd8],mask);count+=1
        for mask,sel,down,other in itertools.product((0,1,128,255),(0,1,128,255),(0,1,255),(0,1,255)):
            v=VM(B[0],{0xfda1:down,0xfcd8:mask,0xfdfe:other},{0xa6:sel})
            target=0x8fb7 if down or mask&sel else 0x985b if other else None
            actual=v.run(0xa189,stop=target,stub=(0x921a,));self.assertEqual(actual,('stop',target) if target else ('ret',0xa1b7))
            self.assertEqual(v.writes,[] if target else [(0xfd17,4)])
            self.assertEqual(v.reads,[0xfda1] if down else [0xfda1,0xfcd8] if mask&sel else [0xfda1,0xfcd8,0xfdfe]);count+=1
        COUNTS['fcd8_gate']=count
    def test_mask_clear(self):
        count=0
        for mask,sel in itertools.product(range(256),repeat=2):
            v=VM(B[0],{0xfcd8:mask},{0xa6:sel});self.assertEqual(v.run(0x9cbf,stop=0x9ccb),('stop',0x9ccb));self.assertEqual(v.writes,[(0xfcd8,mask&(~sel&255))]);count+=1
        COUNTS['mask_clear']=count
    def test_bank1_reset_tail(self):
        count=0
        for e6,mask,init in itertools.product(range(256),(0,0x5a,255),(0,128,255)):
            v=VM(B[1],{0xfcd8:mask,0xfc38:255,0xf047:init,0xf147:init,0xf247:init},{0xe6:e6,0x97:0x55});self.assertEqual(v.run(0x1be8,stop=0x1c12,stub=(0x2114,)),('stop',0x1c12))
            expected=[(0xf047,init&127),(0xf147,init&127)]+([(0xf247,init&127)] if e6==3 else [])+[(0xfc38,0),(0xfc02,2),(0xfc3c,0x60)]
            self.assertEqual(v.writes,expected);self.assertEqual(v.x[0xfcd8],mask);self.assertEqual(v.get(0x97),0);count+=1
        COUNTS['bank1_reset_tail']=count
    def test_bank1_signature(self):
        for old in range(256):
            v=VM(B[1],{0xfcd8:old});self.assertEqual(v.run(0x0369,stub=(0x2114,)),('ret',0x0379));self.assertEqual(v.writes,[(0xfcd7,0x4a),(0xfcd8,0x4d)]);self.assertEqual(v.dp,0xfcd9);self.assertEqual(v.bit(6),1)
        COUNTS['bank1_signature']=256
    def test_reinit_loops(self):
        expected=[(0xfd40,0x93)]*3+[(0xfd45,0x31),(0xfd13,4),(0xfd02,0x76),(0xfd0f,3)]*3
        for bank in range(2):
            v=VM(B[bank],{0xfcd8:0x55,0xfd05:255},{0xe0:0});end=(0x6d0a,0x1131)[bank];self.assertEqual(v.run((0x6cb2,0x10f2)[bank],stop=end,stub=(0x5974,)),('stop',end));self.assertEqual(v.writes,expected+([(0xfd05,0xbf)]*4 if bank==0 else []));self.assertEqual(v.x[0xfcd8],0x55);self.assertEqual(v.get(0x96),4 if bank==0 else 3);self.assertEqual(v.get(0x97),0 if bank==0 else 1)
        COUNTS['reinit_loops_flat_model']=2
    def test_reset_labels_and_edges(self):
        for bank,offset,expected in [(1,0x1a4c,b'\n@M init - reset'),(1,0x1a5d,b'\n@M loop'),(1,0x1a66,b'\n@M srst'),(1,0x1a6f,b'\npwr on all (rst)'),(0,0x3f29,b' exit '),(0,0x3f23,b' kill')]:self.assertEqual(B[bank][offset:offset+len(expected)+1],expected+b'\0')
        for bank,p,t in [(0,0xa6bc,0x93a2),(0,0x93a2,0x622e),(0,0xad40,0x9cb1),(0,0xa19c,0x8fb7),(0,0xa1a5,0x985b),(1,0x22ab,0x1df0),(1,0x1df7,0x271b),(1,0x1c0f,0x234d)]:self.assertEqual(N[bank][p][2],t)
        COUNTS['structural_labels_edges']=14

def main():
    global B,N
    p=argparse.ArgumentParser();p.add_argument('baseline');p.add_argument('audit');p.add_argument('out',type=Path);a=p.parse_args();a.out.mkdir(parents=True,exist_ok=True)
    base=checked(load_image(a.baseline),BASELINE);dec=decoder(a.audit);B=[decode_w1(base[i*0x20000:(i+1)*0x20000]) for i in range(2)];N=[expand(c,dec,i)[0] for i,c in enumerate(B)];N[1]=extend(B[1],dec,N[1])[0]
    targets={0xfc02,0xfc03,0xfc38,0xfc3c,0xfcd7,0xfcd8,0xfcd9,0xfd56,0xfdb8,0xfda1,0xfdfe}
    rows=[];raw=[];sfr=[]
    for i,(c,n) in enumerate(zip(B,N)):
        for p,a0,op,v,anchor in local_xdata(c,n):
            if a0 in targets:rows.append((i,hx(p),hx(a0),op,'' if v is None else f'{v:02X}',hx(anchor)))
        for m in re.finditer(rb'\x90(..)',c,re.S):
            a0=int.from_bytes(m[1],'big')
            if a0 in targets:raw.append((i,hx(m.start()),hx(a0),m.start() in n))
        for p,(l,ins,t) in sorted(n.items()):
            if re.search(r'(?<![0-9A-Fa-f])0x(?:96|97|A6|E6)(?![0-9A-Fa-f])',ins):sfr.append((i,hx(p),ins))
    csvout(a.out/'reset_refs.csv',['bank','decoded_offset','XDATA','operation','constant_if_resolved','anchor'],sorted(set(rows)))
    csvout(a.out/'reset_literals.csv',['bank','offset','DPTR_literal','aligned_candidate'],raw)
    csvout(a.out/'context_sfr_refs.csv',['bank','offset','instruction'],sfr)
    with (a.out/'tests.txt').open('w',encoding='utf-8') as f:r=unittest.TextTestRunner(stream=f,verbosity=2).run(unittest.defaultTestLoader.loadTestsFromTestCase(Tests))
    summary={'baseline':BASELINE,'tests_run':r.testsRun,'tests_pass':r.wasSuccessful(),'cases':COUNTS,'total_cases':sum(COUNTS.values()),'resolved_rows':len(set(rows)),'raw_literals':len(raw),'sfr_refs':len(sfr),'w1_nodes':[len(x) for x in N],'physical_validation':False}
    (a.out/'summary.json').write_text(json.dumps(summary,indent=2,sort_keys=True)+'\n');print(json.dumps(summary));return int(not r.wasSuccessful())
if __name__=='__main__':sys.exit(main())
