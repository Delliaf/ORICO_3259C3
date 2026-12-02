#!/usr/bin/env python3
"""Bounded execution of original W2 IDDQ and W1 GPIO/LED fragments.
Synthetic byte-addressable memory only. Helpers explicitly stubbed; no hardware.
"""
import argparse, csv, json, unittest
from pathlib import Path
from register_compare import checked, load_image, BASELINE, decode_w1, idioms, sha, local_xdata, decoder

class VM:
    def __init__(self,code,x=None,d=None):
        self.code=code;self.x=dict(x or {});self.d=dict(d or {});self.a=0;self.c=0;self.pc=0;self.stack=[];self.writes=[];self.calls=[]
    def get(self,d):return self.a if d==0xe0 else self.d.get(d,0)
    def put(self,d,v):
        if d==0xe0:self.a=v&255
        else:self.d[d]=v&255
    @property
    def dp(self):return self.get(0x82)|self.get(0x83)<<8
    @dp.setter
    def dp(self,v):self.put(0x82,v);self.put(0x83,v>>8)
    def run(self,p,stub=(),limit=500):
        self.pc=p
        for _ in range(limit):
            at=self.pc;op=self.code[at];self.pc+=1
            def b():v=self.code[self.pc];self.pc+=1;return v
            def word():return b()*256+b()
            def rel(d):self.pc=(self.pc+(d if d<128 else d-256))&65535
            def add(v,carry=0):
                s=self.a+v+carry;self.a=s&255;self.c=int(s>255)
            if op==0x90:self.dp=word()
            elif op==0xe0:self.a=self.x.get(self.dp,0)
            elif op==0xf0:self.x[self.dp]=self.a;self.writes.append((self.dp,self.a))
            elif op==0x74:self.a=b()
            elif op==0xe4:self.a=0
            elif op==0x54:self.a &= b()
            elif op==0x44:self.a |= b()
            elif op==0x64:self.a ^= b()
            elif op==0x24:add(b())
            elif op==0x34:add(b(),self.c)
            elif 0x28<=op<=0x2f:add(self.get(op-0x28))
            elif op==0xe5:self.a=self.get(b())
            elif op==0xf5:self.put(b(),self.a)
            elif 0x78<=op<=0x7f:self.put(op-0x78,b())
            elif 0xa8<=op<=0xaf:self.put(op-0xa8,self.get(b()))
            elif 0xf8<=op<=0xff:self.put(op-0xf8,self.a)
            elif 0xe8<=op<=0xef:self.a=self.get(op-0xe8)
            elif op in (0x20,0x30):
                bit=b();offset=b();assert 0xe0<=bit<=0xe7
                if bool(self.a&(1<<(bit-0xe0)))==(op==0x20):rel(offset)
            elif op in (0x60,0x70,0x80):
                offset=b()
                if op==0x80 or (op==0x60 and self.a==0) or (op==0x70 and self.a!=0):rel(offset)
                if self.pc==at:return 'self_loop',at
            elif op==0xb4:
                v=b();offset=b();self.c=int(self.a<v)
                if self.a!=v:rel(offset)
            elif op==0x12:
                target=word()
                if target in stub:self.calls.append((target,self.get(6)*256+self.get(7)))
                else:self.stack.append(self.pc);self.pc=target
            elif op==0x22:
                if not self.stack:return 'ret',at
                self.pc=self.stack.pop()
            else:raise ValueError(f'Unsupported instruction {op:02x} at {at:04x}')
        raise ValueError('step limit')

class Checks(unittest.TestCase):
    def test_enter_iddq_all_65536(self):
        # Independent oracle for bit preservation, no rail model.
        for phy in range(256):
            for ctrl in range(256):
                v=VM(W2,{0x7280:phy,0x7072:ctrl});self.assertEqual(v.run(0xcc4f,(0xddae,0xd6ef)),('ret',0xcc6e))
                want=[] if phy&32 else [(0x7072,ctrl&252),(0x7280,phy|32)]
                self.assertEqual(v.writes,want)
                self.assertEqual([x[0] for x in v.calls],[] if phy&32 else [0xddae,0xd6ef])
                if not phy&32:self.assertEqual(v.calls[-1][1],0xafbb)
    def test_exit_iddq_all_65536(self):
        for phy in range(256):
            for ctrl in range(256):
                v=VM(W2,{0x7280:phy,0x7072:ctrl});self.assertEqual(v.run(0xd0d9,(0xddae,0xd6ef)),('ret',0xd0f1))
                self.assertEqual(v.writes,[(0x7072,ctrl|3),(0x7280,phy&223)])
                self.assertEqual(v.calls[-1],(0xd6ef,0xafcd))
    def test_7072_pulse_256(self):
        for ctrl in range(256):
            v=VM(W2,{0x7072:ctrl});self.assertEqual(v.run(0xd8c3),('ret',0xd8d2));self.assertEqual(v.writes,[(0x7072,ctrl|3),(0x7072,ctrl&252),(0x7072,ctrl|3)])
    def test_gpio_bonding_64(self):
        # 4 chip bond values x 2 GPIO sample states x 2 sample states x 4 saved combinations.
        for bond in range(4):
            for gpio3 in (0,1):
                for gpio8 in (0,1):
                    for a,b in [(0,0),(8,9),(0x55,0xaa),(255,255)]:
                        v=VM(W1,{0xfbff:bond,0xfaa6:gpio3,0xfab3:gpio8,0xfa06:a,0xfa13:b});end=v.run(0x844b,(0x9cea,0xa5f7,0xa952))
                        common=[(0xfb03,6),(0xfb08,0x13),(0xfa06,0),(0xfa13,0),(0xfc8a,0x32)]
                        if bond!=3:self.assertEqual(end,('self_loop',0x849e));self.assertEqual(v.writes,common)
                        elif gpio3 or gpio8:self.assertEqual(end,('self_loop',0x84d4));self.assertEqual(v.writes,common)
                        else:self.assertEqual(end,('ret',0x84e2));self.assertEqual(v.writes,common+[(0xfa06,a),(0xfa13,b)])
    def test_led_lookup_64(self):
        for index in range(4):
            for status in (0,1,2,255):
                for pad_a,pad_b in [(0,1),(10,11),(12,14),(0x13,0x12)]:
                    v=VM(W1,{0xebc6+index:status,0xec86+index:pad_a,0xeca4+index:pad_b},{0x96:index});self.assertEqual(v.run(0x921a,(0x9cea,0xa8d1,0xa5f7)),('ret',0x926a))
                    self.assertEqual(v.writes,[(0xfa00+pad_a,8 if status==1 else 9),(0xfa00+pad_b,9)])
    def test_original_labels(self):
        self.assertEqual(W2[0xafbb:0xafcd],b'u3_enter_iddq_all\0')
        self.assertEqual(W2[0xafcd:].split(b'\0')[0],b'u3_exit_iddq_all');self.assertEqual(W1[0x862d:].split(b'\0')[0],b'\naGMUX_BOND = ');self.assertEqual(W1[0x868d:].split(b'\0')[0],b'\n@g led s')
    def test_idiom_alignment_not_raw(self):
        c=bytes.fromhex('90 72 80 e0 44 20 f0 22');a=list(idioms(c,{0:None,3:None,4:None,6:None}));self.assertEqual(a[0][1:5],(0x7280,'rmw_or','20',True));self.assertFalse(list(idioms(c,{}))[0][4]);self.assertEqual(a[0][5],sha(c[:7]))
    def test_local_dptr_high_increment(self):
        c=bytes.fromhex('90 F0 F4 74 01 F0 05 83 F0 22');n={0:(3,'MOV DPTR,#0xF0F4',None),3:(2,'MOV A,#0x01',None),5:(1,'MOVX @DPTR,A',None),6:(2,'INC 0x83',None),8:(1,'MOVX @DPTR,A',None),9:(1,'RET',None)}
        self.assertEqual(list(local_xdata(c,n)),[(5,0xf0f4,'write',1,0),(8,0xf1f4,'write',1,0)])
        n[10]=(2,'SJMP 0x0008',8);self.assertEqual(list(local_xdata(c,n)),[(5,0xf0f4,'write',1,0)])
    def test_cross_family_summary(self):
        s=json.loads((OUT/'summary.json').read_text());self.assertEqual(s['baseline'],BASELINE);self.assertEqual(len(s['inventory']),31);self.assertEqual(s['cross_aligned_idioms'],590);self.assertEqual(s['orico_dictionary_addresses'],1607);self.assertEqual(s['orico_local_sites'],6987)
        with (OUT/'idioms_local.csv').open() as f:rows=list(csv.DictReader(f))
        for k,arg in [('rmw_and','DF'),('rmw_or','20')]:
            names={r['image'] for r in rows if r['family']=='578' and r['xdata']=='7280' and r['operation']==k and r['operand']==arg and r['candidate_aligned']=='True'};self.assertEqual(len(names),13)
        a={r['xdata'] for r in rows if r['family']=='W1' and r['candidate_aligned']=='True'};b={r['xdata'] for r in rows if r['family']=='W2' and r['candidate_aligned']=='True'};self.assertEqual(len(a),558);self.assertEqual(len(b),689);self.assertFalse(a&b)

if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('baseline');p.add_argument('out',type=Path);a=p.parse_args();OUT=a.out;base=checked(load_image(a.baseline),BASELINE);W1=decode_w1(base[:0x20000]);W2=base[0x10000:0x20000];unittest.main(argv=['fragment_checks'],verbosity=2)
