#!/usr/bin/env python3
"""Bounded 8051 fragment checks and string cross-references; no hardware model or I/O."""
import argparse, csv, re, json, unittest
from pathlib import Path
from phase3 import expand, csvout, hx
from w1_flow import decoder
from vendor_compare import checked, load_image, BASELINE
from window1_codec import transform, verify_inner

class VM:
    def __init__(self,code):
        self.code=code;self.iram=bytearray(256);self.sfr=bytearray(128);self.x=bytearray(65536);self.a=0;self.c=0;self.sp=0x40;self.pc=0;self.writes=[];self.skipped=[]
    def get(self,d):
        return self.a if d==0xe0 else self.sp if d==0x81 else self.iram[d] if d<128 else self.sfr[d-128]
    def put(self,d,v):
        v &=255
        if d==0xe0:self.a=v
        elif d==0x81:self.sp=v
        elif d<128:self.iram[d]=v
        else:self.sfr[d-128]=v
    @property
    def dp(self):return self.get(0x83)*256+self.get(0x82)
    @dp.setter
    def dp(self,v):self.put(0x82,v);self.put(0x83,v>>8)
    def push(self,v):self.sp+=1;self.iram[self.sp]=v
    def pop(self):v=self.iram[self.sp];self.sp-=1;return v
    def pushpc(self,p):self.push(p&255);self.push(p>>8)
    def bit(self,b):return (self.get((b&0xf8) if b>=128 else (0x20+b//8))>>(b&7))&1
    def setbit(self,b,v):
        d=(b&0xf8) if b>=128 else (0x20+b//8);self.put(d,(self.get(d)&~(1<<(b&7)))|((v&1)<<(b&7)))
    def run(self,start,stop=None,stub=()):
        self.pc=start
        for _ in range(5000):
            if self.pc==stop:return ('stop',self.pc)
            p=self.pc;op=self.code[p];self.pc+=1
            def b():v=self.code[self.pc];self.pc+=1;return v
            def word():return b()*256+b()
            def rel(d):self.pc=(self.pc+(d if d<128 else d-256))&65535
            if op==0x90:self.dp=word()
            elif op==0x74:self.a=b()
            elif op==0x75:d=b();self.put(d,b())
            elif op==0x85:s=b();self.put(b(),self.get(s))
            elif op==0xe5:self.a=self.get(b())
            elif op==0xf5:self.put(b(),self.a)
            elif 0x78<=op<=0x7f:self.iram[op-0x78]=b()
            elif 0x88<=op<=0x8f:self.put(b(),self.iram[op-0x88])
            elif 0xf8<=op<=0xff:self.iram[op-0xf8]=self.a
            elif op==0xe0:self.a=self.x[self.dp]
            elif op==0xf0:self.x[self.dp]=self.a;self.writes.append((self.dp,self.a))
            elif op==0xe4:self.a=0
            elif op==0xa3:self.dp=(self.dp+1)&65535
            elif op==0x93:self.a=self.code[(self.dp+self.a)&65535]
            elif 0x68<=op<=0x6f:self.a ^= self.iram[op-0x68]
            elif op==0x64:self.a ^= b()
            elif op==0xc0:self.push(self.get(b()))
            elif op==0xd0:self.put(b(),self.pop())
            elif op in (0x40,0x50,0x60,0x70,0x80):
                d=b()
                if op==0x80 or (op==0x40 and self.c) or (op==0x50 and not self.c) or (op==0x60 and self.a==0) or (op==0x70 and self.a!=0):rel(d)
            elif op in (0x20,0x30):
                bit=b();d=b()
                if self.bit(bit)==int(op==0x20):rel(d)
            elif op in (0xc2,0xd2):self.setbit(b(),int(op==0xd2))
            elif op in (0xc3,0xd3):self.c=int(op==0xd3)
            elif op==0x73:self.pc=(self.dp+self.a)&65535;return ('jump',self.pc)
            elif op==0x12:
                t=word()
                if t in stub:self.skipped.append(t)
                else:self.pushpc(self.pc);self.pc=t
            elif op==0x22:
                if self.sp==0x40:return ('ret',p)
                self.pc=self.pop()*256+self.pop()
            else:raise ValueError(f'Unsupported {op:02x} at {p:04x}')
        raise ValueError('step limit')

def get_banks(base):
    result=[]
    for bank in (0,1):
        off=bank*0x20000+0x1000;raw=base[off:off+0xeffc];end=(len(raw.rstrip(b'\0'))+3)&~3;c=transform(raw[:end]);assert verify_inner(c);result.append(c[:-4])
    return result

def string_refs(c,dec,nodes,logger):
    # Match exact code-pointer argument construction followed by direct LCALL to known logger.
    for m in re.finditer(rb'\n@[ -~]{3,80}\x00',c):
        p=m.start();msg=m.group()[1:-1].decode('ascii');pattern=bytes([0x7e,p>>8,0x7f,p&255,0x12,logger>>8,logger&255]);hits=list(re.finditer(re.escape(pattern),c))
        if hits:
            for h in hits:
                q=h.start();yield (hx(p),msg,hx(q),hx(q+4),str(all(x in nodes for x in (q,q+2,q+4))))
        else:yield(hx(p),msg,'','','False')

def parse_table(c,p):
    d={};q=p
    for _ in range(256):
        t=int.from_bytes(c[q:q+2],'big')
        if t==0:return d,int.from_bytes(c[q+2:q+4],'big'),q+4
        key=c[q+2]
        if key in d:raise ValueError('duplicate key')
        d[key]=t;q+=3
    raise ValueError('no terminator')

class Checks(unittest.TestCase):
    def test_inline_switch_all_keys(self):
        c=BANKS[0];table,default,end=parse_table(c,0x4751);self.assertEqual(end,0x4770);self.assertEqual(len(table),9)
        for key in range(256):
            v=VM(c);v.a=key;v.pushpc(0x4751);self.assertEqual(v.run(0x7ce6),('jump',table.get(key,default)));self.assertEqual(v.sp,0x40)
    def test_dispatcher_both_banks(self):
        for bank,start,hi,lo in [(0,0x93c3,0x2c,0x2d),(1,0x1e0f,0x3b,0x3c)]:
            for current,next_,fn in [(0xd100,0xd200,0x1234),(0xd252,0xd25b,0x2601),(0xe7d9,0xec1a,0xad44),(0xe7d9,0xe7d9,0xada0)]:
                v=VM(BANKS[bank]);v.put(hi,current>>8);v.put(lo,current);v.x[current+2:current+4]=next_.to_bytes(2,'big');v.x[next_:next_+2]=fn.to_bytes(2,'big')
                self.assertEqual(v.run(start),('jump',fn));self.assertEqual(v.get(hi)*256+v.get(lo),next_);self.assertEqual(v.sp,0x42);self.assertEqual(v.pop()*256+v.pop(),start);self.assertEqual(v.bit(0xaf),1)
    def test_vbus_bit_all_values(self):
        for a in range(256):
            v=VM(W2);v.x[2]=a;v.setbit(7,int(bool(a&16)));v.c=int(bool(a&16));v.run(0xd903);expected=int(not bool(a&16));self.assertEqual((v.c,v.bit(7)),(expected,expected));self.assertFalse(v.writes)
    def test_vbus_dispatch(self):
        for status in (0,1,255):
            for sample in (0,16,255):
                v=VM(W2);v.x[0x7e27]=status;v.x[2]=sample;v.put(0x68,0xaa);v.put(0x69,0x55)
                v.run(0xb899,stub=(0xdd40,0xd735,0xddae,0xd6ef))
                if sample&16:want=0xd2db;calls=[0xddae,0xd6ef];label=0xc598 if status==0 else 0xc5ac;self.assertEqual(v.iram[6]*256+v.iram[7],label)
                elif status==0:want=0xd53f;calls=[0xdd40,0xd735]
                else:want=0xaa55;calls=[]
                self.assertEqual(v.get(0x68)*256+v.get(0x69),want);self.assertEqual(v.skipped,calls)
    def test_f3_path(self):
        for flag in (0,1,255):
            for busy in (0,1,255):
                v=VM(BANKS[0]);v.x[0xf69d]=flag;v.x[0xf311]=busy;v.run(0xa0fb,stub=(0x9cea,));want=[] if not flag else [(0xf300,0x93),(0xf3f4,0)]+([(0xf3dc,0x81)] if busy else [])+[(0xf69d,0x19)];self.assertEqual(v.writes,want)
                self.assertEqual(v.skipped,[] if not flag else [0x9cea]);self.assertEqual((v.get(0x3f),v.get(0x40)),(0,0) if not flag else (0x7d,0xc5))
    def test_f1_path(self):
        for flag in (0,1):
            for mask in range(32):
                v=VM(BANKS[0]);v.x[0xf69d]=flag
                vals=[(mask>>i)&1 for i in range(5)]
                for a,b in zip((0xf2fc,0xf211,0xf3fc,0xf311,0xf111),vals):v.x[a]=b
                v.run(0x95a5,stub=(0x9cea,));off=flag and not ((vals[0] and vals[1]) or (vals[2] and vals[3]));want=([(0xf100,0x93),(0xf1f4,0)]+([(0xf1dc,0x81)] if vals[4] else [])) if off else [];want+=([(0xf69d,0x19)] if flag else []);self.assertEqual(v.writes,want)
    def test_log_labels(self):
        for addr,txt,site in [(0x3d55,b'\n@pwr hst off(init)\0',0x6d11),(0x3d69,b'\n@s3 hst(dev) mode\0',0xa103),(0x3d7c,b'\n@s1 hst(dev) mode\0',0x95c5),(0x3db8,b'\n@pwr hst on\0',0xaa22),(0x3dc5,b'\n@pwr hst off\0',0xa939),(0x3de7,b'\n@pwr dev on\0',0x9fd7),(0x865b,b'\n@G GPIO-3/8 = \0',0x84a0)]:
            self.assertEqual(BANKS[0][addr:addr+len(txt)],txt);self.assertEqual(BANKS[0][site:site+7],bytes([0x7e,addr>>8,0x7f,addr&255,0x12,0x9c,0xea]))
        self.assertEqual(W2[0xc598:0xc5ac],b'vbus_debounce_1 !!!\0');self.assertEqual(W2[0xc5ac:0xc5c0],b'vbus_debounce_0 !!!\0')
    def test_graph_no_overlap_and_no_inline_data(self):
        for bank,c in enumerate(BANKS):
            n,e,*_=expand(c,DEC,bank);ranges=set()
            for p,(length,_,_) in n.items():
                r=set(range(p,p+length));self.assertFalse(ranges&r);ranges|=r
            if bank==0:
                self.assertFalse(ranges&set(range(0x4751,0x4770)));self.assertEqual(sum(p==0x474e and k=='inline-switch' for p,t,k in e),10)

if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('audit');p.add_argument('baseline');p.add_argument('out',type=Path);a=p.parse_args();a.out.mkdir(parents=True,exist_ok=True);base=checked(load_image(a.baseline),BASELINE);BANKS=get_banks(base);W2=base[0x10000:0x20000];assert W2[:0xfffc]==base[0x30000:0x3fffc];DEC=decoder(a.audit)
    for bank,c in enumerate(BANKS):
        n,*_=expand(c,DEC,bank);csvout(a.out/f'w1b{bank}_debug_labels.csv',['string_offset','label','arg_site','logger_call','decoded_boundary'],string_refs(c,DEC,n,(0x9cea,0x2114)[bank]))
    unittest.main(argv=['phase3_checks'],verbosity=2)
