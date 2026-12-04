#!/usr/bin/env python3
"""Offline bounded execution of original W1 pad-control fragments, not hardware.
Reads only hash-pinned baseline ZIP. Stops before unmodeled instructions; stubs
explicitly selected diagnostic calls. SFR and IRAM distinct (register bank 0).
"""
import argparse, csv, hashlib, json, unittest
from pathlib import Path
from register_compare import checked, load_image, BASELINE, decode_w1, decoder
from phase3 import expand

class VM:
    def __init__(self,code,x=None,d=None,bits=None):
        self.code=code;self.x=dict(x or {});self.d=dict(d or {});self.bits=dict(bits or {});self.a=0;self.c=0;self.pc=0;self.stack=[];self.writes=[];self.calls=[];self.reads=[]
    def get(self,d):return self.a if d==0xe0 else self.d.get(d,0)
    def put(self,d,v):
        if d==0xe0:self.a=v&255
        else:self.d[d]=v&255
    @property
    def dp(self):return self.get(0x82)|self.get(0x83)<<8
    @dp.setter
    def dp(self,v):self.put(0x82,v);self.put(0x83,v>>8)
    def run(self,start,stop=None,stub=(),limit=500):
        self.pc=start
        for _ in range(limit):
            at=self.pc
            if at==stop:return ('stop',at)
            op=self.code[at];self.pc+=1
            def b():v=self.code[self.pc];self.pc+=1;return v
            def word():return b()*256+b()
            def rel(d):self.pc=(self.pc+(d if d<128 else d-256))&65535
            def add(v,carry=0):
                s=self.a+v+carry;self.a=s&255;self.c=int(s>255)
            if op==0x90:self.dp=word()
            elif op==0xe0:self.a=self.x.get(self.dp,0);self.reads.append((self.dp,self.a))
            elif op==0xf0:self.x[self.dp]=self.a;self.writes.append((self.dp,self.a))
            elif op==0x74:self.a=b()
            elif op==0xe4:self.a=0
            elif op==0x04:self.a=(self.a+1)&255
            elif op==0xa3:self.dp=(self.dp+1)&65535
            elif op==0x54:self.a &= b()
            elif op==0x44:self.a |= b()
            elif op==0x64:self.a ^= b()
            elif op==0x24:add(b())
            elif op==0x25:add(self.get(b()))
            elif op==0x34:add(b(),self.c)
            elif op==0x35:add(self.get(b()),self.c)
            elif 0x28<=op<=0x2f:add(self.get(op-0x28))
            elif op==0xe5:self.a=self.get(b())
            elif op==0xf5:self.put(b(),self.a)
            elif op==0x75:d=b();self.put(d,b())
            elif op==0x05:d=b();self.put(d,self.get(d)+1)
            elif 0x78<=op<=0x7f:self.put(op-0x78,b())
            elif 0xa8<=op<=0xaf:self.put(op-0xa8,self.get(b()))
            elif 0xf8<=op<=0xff:self.put(op-0xf8,self.a)
            elif 0xe8<=op<=0xef:self.a=self.get(op-0xe8)
            elif op==0xa4:
                val=self.a*self.get(0xf0);self.a=val&255;self.put(0xf0,val>>8);self.c=0
            elif op==0xc3:self.c=0
            elif op==0x94:
                val=self.a-b()-self.c;self.a=val&255;self.c=int(val<0)
            elif op in (0x20,0x30):
                bit=b();offset=b();v=(self.a>>(bit-0xe0))&1 if 0xe0<=bit<=0xe7 else self.bits.get(bit,0)
                if bool(v)==(op==0x20):rel(offset)
            elif op in (0xc2,0xd2):self.bits[b()]=int(op==0xd2)
            elif op in (0x40,0x50,0x60,0x70,0x80):
                offset=b()
                if op==0x80 or (op==0x60 and self.a==0) or (op==0x70 and self.a!=0) or (op==0x40 and self.c) or (op==0x50 and not self.c):rel(offset)
            elif op==0xb4:
                v=b();offset=b();self.c=int(self.a<v)
                if self.a!=v:rel(offset)
            elif op==0x12:
                target=word();self.calls.append((at,target,self.get(6)*256+self.get(7)))
                if target not in stub:self.stack.append(self.pc);self.pc=target
            elif op==0x02:self.pc=word()
            elif op==0x22:
                if not self.stack:return ('ret',at)
                self.pc=self.stack.pop()
            else:raise ValueError(f'Unsupported instruction {op:02x} at {at:04x}')
        raise ValueError(f'step limit at {self.pc:04x}')

# Independent expected sequences, manually transcribed from selected fragments.
B0_MUX=[(0xfb0f,0x0c),(0xfb0d,0x0d),(0xfb0b,0),(0xfb0c,10),(0xfb0a,1),(0xfb0e,11),(0xfb13,19),(0xfb07,7),(0xfb01,129),(0xfb09,9),(0xfb11,17),(0xfb12,18),(0xfb13,19)]
B0_PAD=[(p,8) for p in (0xfa09,0xfa11,0xfa12,0xfa13,0xfa0e,0xfa0c,0xfa0d)]+[(0xfa85,0),(0xfa80,13),(0xfa81,3),(0xfa82,13),(0xfa83,3)]+[(p,8) for p in (0xfa00,0xfa0a,0xfa01,0xfa0b,0xfa13,0xfa07)]
B1_MUX=[(0xfb0b,0),(0xfb0c,10),(0xfb0a,1),(0xfb0e,11),(0xfb09,3),(0xfb11,8),(0xfb12,9),(0xfb13,17),(0xfb07,7)]
B1_PAD=[(0xfa85,3),(0xfa80,13),(0xfa81,3),(0xfa82,13),(0xfa83,3)]+[(p,8) for p in (0xfa00,0xfa0a,0xfa01,0xfa0b,0xfa03,0xfa08,0xfa09,0xfa11)]+[(0xfa07,24)]
SAVED=[(0xfa12,0xfcd0),(0xfa02,0xfcd1),(0xfa0a,0xfcd2),(0xfa0b,0xfcd3),(0xfa10,0xfcd4)]
class Tests(unittest.TestCase):
    def test_initialization(self):
        v=VM(B0);self.assertEqual(v.run(0x86a0),('ret',0x8727));self.assertEqual(v.writes,B0_MUX+B0_PAD)
        v=VM(B1);self.assertEqual(v.run(0x15db,stop=0x163c),('stop',0x163c));self.assertEqual(v.writes,B1_MUX+B1_PAD)
    def test_save_restore(self):
        for mode in (0,0x60,255):
            for e6 in (0,1,2,3,255):
                for seed in range(16):
                    original={pad:(seed*17+i*37)&255 for i,(pad,_) in enumerate(SAVED)}
                    v=VM(B0,original|{0xfb20:0,0xfc03:mode},{0xe6:e6})
                    self.assertEqual(v.run(0x8d64),('ret',0x8dca))
                    want=[(shadow,original[pad]) for pad,shadow in SAVED]+[(0xfb12,0x12),(0xfb02,2),(0xfb0f,10),(0xfb0d,11),(0xfb10,16)]
                    if mode==0x60:want += [(0xfa12,0x18)]
                    want += [(0xfa02,0x1b),(0xfa0a,0x0c),(0xfa0b,0x0c),(0xfa10,3)]
                    self.assertEqual(v.writes,want)
                    v.writes=[];self.assertEqual(v.run(0xa009),('ret',0xa039))
                    want=[(0xfb20,0)]
                    if e6 in (2,3):
                        pad=12 if e6==2 else 14;want += [(0xfb0f,pad),(0xec88+e6-2,pad),(0xfa00+pad,9)]
                    want += [(0xfb0d,13)]
                    want += [(p,original[p]) for p in (0xfa0a,0xfa0b,0xfa10,0xfa02,0xfa12)]
                    self.assertEqual(v.writes,want)
                    self.assertEqual({p:v.x[p] for p in original},original)
    def test_indexed_pad_all_256(self):
        for i in range(256):
            v=VM(B1,{0xf787:i});self.assertEqual(v.run(0x14c3),('ret',0x14d3));self.assertEqual(v.writes,[(0xfa00+2*i,10)])
    def test_port_pair(self):
        for a in range(256):
            for b in (0,1,255):
                v=VM(B1,{0xf011:a,0xf111:b});self.assertEqual(v.run(0x2450),('ret',0x2474));want=[]
                for x,p in [(a,0xfa00),(b,0xfa0a)]:want.extend([(p,24)] if x else [(p,8),(p+1,24)])
                self.assertEqual(v.writes,want)
    def test_conditional_pad13(self):
        for gate in range(256):
            for a,b in [(0,0),(1,0),(0,1),(255,255)]:
                v=VM(B0,{0xf19f:gate,0xf211:a,0xf311:b});self.assertEqual(v.run(0xa480),('ret',0xa4a6));self.assertEqual(v.writes,[] if not gate else [(0xfa0d,24 if a or b else 8),(0xf19f,10)])
    def test_led_table_init(self):
        v=VM(B0,{0xebc6+i:255 for i in range(4)});self.assertEqual(v.run(0x9f72),('ret',0x9fa4));self.assertEqual(v.writes,[(0xebc6+i,0) for i in range(4)]+[(0xec88,12),(0xec89,14),(0xec86,0),(0xeca4,1),(0xec87,10),(0xeca5,11)])
    def test_copy_labels(self):
        for p,a,s in [(0x1829,0x12e0,b'\nBegin to Copy Data: '),(0x1c4a,0x12f6,b'\nCopy complete! '),(0x1d43,0x1307,b'\nResume the Copy process! ')]:
            self.assertEqual(B1[p-4:p+3],bytes([0x7e,a>>8,0x7f,a&255,0x12,0x21,0x14]));self.assertEqual(B1[a:].split(b'\0')[0],s)
    def test_copy_start_sample(self):
        # Execute GPIO sample and branch through log to next state; only logger and 2767 helper stubbed.
        for sample in range(256):
            v=VM(B1,{0xfa05:0x55,0xfaa5:sample,0xfba0:0x21,0xd23b:3,0xd24f:4},bits={2:0})
            self.assertEqual(v.run(0x17ff,stub=(0x2767,0x2114)),('ret',0x1858));self.assertEqual(v.x[0xfa05],0x55);self.assertEqual(v.x[0xd261],0x55)
            if sample==0:
                self.assertIn((0x1829,0x2114,0x12e0),v.calls);self.assertEqual(v.x[0xfba0],0xa1);self.assertEqual(v.x[0xd23b],0);self.assertEqual(v.x[0xd24f],0);self.assertEqual(v.get(0x1a)*256+v.get(0x1b),0x1c14)
            else:self.assertFalse(any(t==0x2114 for _,t,_ in v.calls));self.assertEqual(v.x[0xfba0],0x21)
            self.assertEqual(v.x[0xfa9e],5)

if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('baseline');p.add_argument('audit');p.add_argument('out',type=Path);a=p.parse_args();a.out.mkdir(parents=True,exist_ok=True)
    base=checked(load_image(a.baseline),BASELINE);B0=decode_w1(base[:0x20000]);B1=decode_w1(base[0x20000:0x40000]);dec=decoder(a.audit)
    rows=[]
    for bank,c,points in [(0,B0,[0x869d,0x86a0,0x8d64,0xa009,0xa06b,0x9f72,0xa480,0x7dc5]),(1,B1,[0x14c3,0x15db,0x2450,0x17e0,0x17ff,0x1c14,0x1d0e,0x1829,0x1c4a,0x1d43])]:
        n,e,*_=expand(c,dec,bank)
        for addr in points:
            incoming=';'.join(f'{src:04X}:{kind}' for src,t,kind in sorted(e) if t==addr)
            rows.append((bank,f'{addr:04X}',addr in n,incoming))
    with (a.out/'entry_evidence.csv').open('w',newline='') as f:w=csv.writer(f);w.writerow(['bank','w1_offset','candidate_boundary','incoming_direct_edges']);w.writerows(rows)
    suite=unittest.defaultTestLoader.loadTestsFromTestCase(Tests);res=unittest.TextTestRunner(verbosity=2).run(suite);raise SystemExit(not res.wasSuccessful())
