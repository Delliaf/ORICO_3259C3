#!/usr/bin/env python3
"""Bounded offline original-instruction transport tests. No device I/O.
DPTR0/1 selector model is inferred from AB00; no silicon/timing simulation.
"""
import argparse,csv,json,itertools,unittest,sys
from pathlib import Path
from register_compare import checked,load_image,BASELINE,decode_w1,decoder,w2_nodes,local_xdata
from phase3 import expand
from complete_gpio import extend

class VM:
    def __init__(self,code,x=None,d=None,bits=None):
        self.code=code;self.x=dict(x or {});self.d=dict(d or {});self.bits=dict(bits or {});self.c=0;self.stack=[];self.ret=[];self.writes=[];self.reads=[];self.calls=[]
    def get(self,a):return self.d.get(a,0)
    def put(self,a,v):self.d[a]=v&255
    def raddr(self,r):return (self.get(0xd0)&0x18)+r
    def r(self,r):return self.get(self.raddr(r))
    def setr(self,r,v):self.put(self.raddr(r),v)
    def bit(self,k):return (self.get(k&0xf8)>>(k&7))&1 if k>=0x80 else self.bits.get(k,0)
    def setbit(self,k,v):
        if k>=0x80:self.put(k&0xf8,(self.get(k&0xf8)&~(1<<(k&7)))|(v<<(k&7)))
        else:self.bits[k]=v
    @property
    def dp(self):
        s=self.get(0x86);assert s in (0,1);a=0x82+2*s;return self.get(a)|(self.get(a+1)<<8)
    @dp.setter
    def dp(self,v):
        s=self.get(0x86);assert s in (0,1);a=0x82+2*s;self.put(a,v);self.put(a+1,v>>8)
    @property
    def a(self):return self.get(0xe0)
    @a.setter
    def a(self,v):self.put(0xe0,v)
    def run(self,start,stop=None,stub=(),limit=20000):
        p=start
        for _ in range(limit):
            at=p
            if at==stop:return ('stop',at)
            op=self.code[p];p+=1
            def b():
                nonlocal p
                v=self.code[p];p+=1;return v
            def word():return b()*256+b()
            def rel(v):
                nonlocal p
                p=(p+(v if v<128 else v-256))&65535
            def add(v,carry=0):
                n=self.a+v+carry;self.a=n;self.c=int(n>255)
            if op==0:pass
            elif op==0x90:self.dp=word()
            elif op==0xe0:self.a=self.x.get(self.dp,0);self.reads.append(self.dp)
            elif op==0xf0:self.x[self.dp]=self.a;self.writes.append((self.dp,self.a))
            elif op==0x93:self.a=self.code[(self.dp+self.a)&65535]
            elif op==0xa3:self.dp=(self.dp+1)&65535
            elif op==0xe4:self.a=0
            elif op==0x74:self.a=b()
            elif op==0xe5:self.a=self.get(b())
            elif op==0xf5:self.put(b(),self.a)
            elif op==0x75:a=b();self.put(a,b())
            elif op==0x85:a=b();self.put(b(),self.get(a))
            elif op==0x05:a=b();self.put(a,self.get(a)+1)
            elif op==0x15:a=b();self.put(a,self.get(a)-1)
            elif op==0x04:self.a+=1
            elif op==0x14:self.a-=1
            elif op==0x54:self.a &= b()
            elif op==0x44:self.a |= b()
            elif op==0x64:self.a ^= b()
            elif op==0x65:self.a ^= self.get(b())
            elif op==0x24:add(b())
            elif op==0x34:add(b(),self.c)
            elif op==0x35:add(self.get(b()),self.c)
            elif 0x28<=op<=0x2f:add(self.r(op-0x28))
            elif 0x38<=op<=0x3f:add(self.r(op-0x38),self.c)
            elif 0x48<=op<=0x4f:self.a |= self.r(op-0x48)
            elif 0x78<=op<=0x7f:self.setr(op-0x78,b())
            elif 0x08<=op<=0x0f:self.setr(op-8,self.r(op-8)+1)
            elif 0x88<=op<=0x8f:self.put(b(),self.r(op-0x88))
            elif 0xa8<=op<=0xaf:self.setr(op-0xa8,self.get(b()))
            elif 0xe8<=op<=0xef:self.a=self.r(op-0xe8)
            elif 0xf8<=op<=0xff:self.setr(op-0xf8,self.a)
            elif op==0xa4:v=self.a*self.get(0xf0);self.a=v;self.put(0xf0,v>>8);self.c=0
            elif op==0xc3:self.c=0
            elif op==0x94:v=self.a-b()-self.c;self.a=v;self.c=int(v<0)
            elif op==0xb4:v=b();off=b();self.c=int(self.a<v);rel(off) if self.a!=v else None
            elif 0xd8<=op<=0xdf:
                off=b();r=op-0xd8;self.setr(r,self.r(r)-1)
                if self.r(r):rel(off)
            elif op in (0x20,0x30):
                k=b();off=b()
                if bool(self.bit(k))==(op==0x20):rel(off)
            elif op in (0xc2,0xd2):self.setbit(b(),int(op==0xd2))
            elif op==0xa2:self.c=self.bit(b())
            elif op==0x92:self.setbit(b(),self.c)
            elif op in (0x40,0x50,0x60,0x70,0x80):
                off=b()
                if op==0x80 or (op==0x40 and self.c) or (op==0x50 and not self.c) or (op==0x60 and not self.a) or (op==0x70 and self.a):rel(off)
            elif op==0xc0:self.stack.append(self.get(b()))
            elif op==0xd0:self.put(b(),self.stack.pop())
            elif op==0x12:
                t=word();self.calls.append((at,t,self.r(7)))
                if t not in stub:self.ret.append(p);p=t
            elif op==0x02:p=word()
            elif op==0x22:
                if not self.ret:return ('ret',at)
                p=self.ret.pop()
            elif op==0x32:return ('reti',at)
            else:raise ValueError(f'Unsupported {op:02x} at {at:04x}')
        raise ValueError(f'limit {p:04x}')

COUNTS={}
class Tests(unittest.TestCase):
    def test_record_init(self):
        v=VM(W2);self.assertEqual(v.run(0xb10b),('ret',0xb14c))
        self.assertEqual(v.writes,[(0x3fe3+8*i+j,b) for i in range(64) for j,b in ((0,0),(1,255),(4,0))]+[(0x4b07,255)]);COUNTS['record_init']=1
    def test_record_select(self):
        cases=0
        for raw,busy,gate,other in itertools.product(range(256),(0,1,255),(0,1),(0,1,255)):
            index=raw&31;first=0x3fe3+8*index;chosen=first+(0x100 if busy else 0)
            x={0x7808:raw,first:busy,first+0x100:other,chosen+1:0x55,chosen+2:0xaa,chosen+3:0x99,chosen+4:0x77,0x7806:(raw*7)&255,0x780f:(raw*13)&255,0x780e:(raw*19)&255}
            v=VM(W2,x,d={i:0x5a for i in range(0x3c,0x40)},bits={0x1a:gate,0x1b:0});self.assertEqual(v.run(0x6dbb,stop=0x6e55),('stop',0x6e55))
            expect=[(0x3fe0,first>>8),(0x3fe1,first&255)]
            if busy:expect += [(first+4,1),(0x3fe0,chosen>>8),(0x3fe1,chosen&255)]
            expect += [(chosen,1),(chosen+1,x[0x7806]),(chosen+4,0),(chosen+2,x[0x780f]),(chosen+3,x[0x780e])]
            self.assertEqual(v.writes,expect);self.assertNotIn(first+0x100,v.reads);self.assertEqual(v.bits[0x1b],gate);self.assertEqual([v.get(i) for i in range(0x3c,0x40)],[0 if gate else 0x5a]*4);cases+=1
        COUNTS['record_select']=cases
    def test_copy_two_dptr(self):
        for ea,count in itertools.product((0,1),range(256)):
            n=count or 256;src=0x31f0;dst=0x53f0;x={(src+i):(i*17+count)&255 for i in range(n)};v=VM(W2,x,d={3:count,4:dst>>8,5:dst&255,6:src>>8,7:src&255,0xa8:ea<<7})
            self.assertEqual(v.run(0xab00),('ret',0xab1b));self.assertEqual(v.writes,[(dst+i,x[src+i]) for i in range(n)]);self.assertEqual(v.reads,[src+i for i in range(n)]);self.assertEqual(v.bit(0xaf),ea);self.assertEqual(v.get(0x86),0);self.assertEqual(v.dp,dst+n);self.assertEqual(v.get(0x84)|(v.get(0x85)<<8),src+n)
        COUNTS['copy_two_dptr']=512
    def test_code_copy(self):
        for ea,count in itertools.product((0,1),range(256)):
            n=count or 256;src=0x5be0;dst=0x3bf0;v=VM(W2,d={3:count,4:dst>>8,5:dst&255,6:src>>8,7:src&255,0xa8:ea<<7})
            self.assertEqual(v.run(0xab1c),('ret',0xab38));self.assertEqual(v.writes,[(dst+i,W2[src+i]) for i in range(n)]);self.assertEqual(v.bit(0xaf),ea)
        COUNTS['copy_code']=512
    def test_response(self):
        for mode,hi,lo,status in itertools.product((0,1),(0,1,128,255),range(256),(0,1,255)):
            v=VM(W2,d={4:hi,5:lo,7:status,0xa8:0xff},bits={0:mode});self.assertEqual(v.run(0x8d26),('ret',0x003a))
            prefix=[(0x3518,status),(0x3519,hi),(0x351a,lo)];data=[4,0,hi,lo,0,0,0,status]
            expect=prefix+([(0x5074,lo),(0x5075,hi)]+[(0x5400+i,b) for i,b in enumerate(data)]+[(0x5037,0x80)] if mode else [(0x0068,8)]+[(0x1480+i,b) for i,b in enumerate(data)]+[(0x006b,0)])
            self.assertEqual(v.writes,expect);self.assertEqual(v.bit(0xaf),1)
        COUNTS['response']=6144
    def test_irq500x(self):
        for a,b,c in itertools.product((0,2,4,6,32,34,36,38,255),(0,2,16,18,128,130,144,146,255),range(256)):
            v=VM(W2,{0x5004:a,0x5005:b,0x5006:c,0x4c43:0x55,0x4c44:0xaa},d={0xd0:0,0xe0:0x33,0xf0:0x66,0x82:0x11,0x83:0x22},bits={0x72:1});self.assertEqual(v.run(0x6e5d,stub=(0xdce4,)),('reti',0x6f1e))
            expect=[];flags={0x72:1};logs=[]
            if c&1:expect += [(0x5006,1),(0x4c44,0)];flags.update({0x71:1,0x75:1})
            if a&2:expect += [(0x5004,2),(0x4c43,0)];flags.update({0x72:0,0x73:1,0x75:1});logs.append(0x57)
            elif a&4:expect += [(0x5004,4),(0x4c43,0)];flags.update({0x72:0,0x74:1,0x75:1});logs.append(0x48)
            elif a&32:expect += [(0x5004,32)];flags.update({0x0e:1,0x75:1});logs.append(0x44)
            if b&2:expect += [(0x5005,2),(0x4c44,0)]
            elif b&16:expect += [(0x5005,16)];flags.update({0x72:1,0x75:1});logs.append(0x55)
            elif b&128:expect += [(0x5005,128)];flags[0x72]=0;logs.append(0x4c)
            self.assertEqual(v.writes,expect);self.assertEqual(v.bits,flags);self.assertEqual([r for _,_,r in v.calls],logs);self.assertEqual([v.get(i) for i in (0xd0,0xe0,0xf0,0x82,0x83)],[0,0x33,0x66,0x11,0x22])
        COUNTS['irq500x']=9*9*256
    def test_irq7018(self):
        for global_status,event,mode,flag,seed in itertools.product((0,1,0x80,0x81),range(256),(0,3),(0,1),(0,0x55,255)):
            x={0x7000:global_status,0x7018:event,0x7096:seed,0x7097:seed^255}|{0x4b00+i:seed^i for i in range(4)}|{0x634c+i:(seed+i*17)&255 for i in range(4)}
            v=VM(W2,x,d={0x34:mode},bits={0x7d:flag});self.assertEqual(v.run(0x7391,stub=(0xdeb4,0xc98e)),('reti',0x7447));want=[];calls=[];flags={0x7d:flag}
            if global_status&0x80:calls.append(0xdeb4)
            if global_status&1:
                if event&0x80:
                    want.append((0x7018,0x80))
                    if mode==3:
                        calls.append(0xc98e)
                        if flag:flags.update({0x7c:1,0x75:1})
                if event&2:want += [(0x7018,2)]+[(0x4b00+i,x[0x4b00+i]|x[0x634c+i]) for i in range(4)]+[(0x4b04,seed),(0x4b05,seed^255),(0x78e4,0x40)]
                if event&8:want += [(0x7018,8),(0x78e3,0x40)]
            self.assertEqual(v.writes,want);self.assertEqual([t for _,t,_ in v.calls],calls);self.assertEqual(v.bits,flags)
        COUNTS['irq7018']=12288
    def test_irq7ce0(self):
        for event,detail,gate,mode,lun in itertools.product(range(256),range(4),(0,1),(0,3),(0,14)):
            x={0x7ce0:event,0x7cd0:detail,0x7cd4:detail,0x7cfc:gate,0x35b3:0x80};v=VM(W2,x,d={0x34:mode,0x47:lun},bits={0x7d:1});self.assertEqual(v.run(0x8721),('reti',0x87a3));want=[];flags={0x7d:1}
            if event:
                if event&1:
                    want += [(0x7ce0,1),(0x35b8,detail)]
                    if detail==0:want.append((0x35b2,1))
                elif event&16:
                    m=0x80|(2 if detail&1 else 1);want += [(0x7ce0,16),(0x35bc,detail),(0x35b3,m)]
                    if not detail&2:want.append((0x35b3,m|4))
                want.append((0x7ce0,0))
            if gate:
                want.append((0x7cfc,1))
                if mode==3 and lun==14:flags.update({0x7d:0,0x7c:1,0x75:1})
            self.assertEqual(v.writes,want);self.assertEqual(v.bits,flags)
        COUNTS['irq7ce0']=8192
    def test_command_stage_and_snapshot(self):
        # No stubs; MMIO represented by stable byte values, not hardware behavior.
        cases=0
        for port,ea,irq,e8 in itertools.product(range(256),(0,1),(0,1),(0,2,3,255)):
            src=[(port+i*29)&255 for i in range(12)];mask=(ea<<7)|irq|0x24
            v=VM(W2,{0x342c+i:b for i,b in enumerate(src)}|{0x3513:port},d={0xa8:mask,0xe8:e8},bits={0x0b:0})
            self.assertEqual(v.run(0xc27d),('ret',0xd734))
            self.assertEqual(v.writes,[(0x7018,0x21)]+[(0x6300+i,b) for i,b in enumerate(src)]+[(0x6310,8),(0x6311,0),(0x6312,port),(0x6313,0x27)])
            self.assertEqual((v.get(0xa8),v.get(0xe8),v.bits[0x0b]),(mask,e8,0))
            # Simulate a distinct returned frame, not completion of the staged command.
            ret=[(port+i*13)&255 for i in range(16)];v=VM(W2,{0x6300+i:b for i,b in enumerate(ret)}|{0x6312:port},d={0xa8:mask,0xe8:e8},bits={0x0b:0})
            self.assertEqual(v.run(0xcc8e),('ret',0xd734));self.assertEqual(v.writes,[(0x342c+i,b) for i,b in enumerate(ret)]+[(0x343c,port)]+[(0x6300+i,0) for i in range(19)]+[(0x7018,0x21)])
            self.assertEqual((v.get(0xa8),v.get(0xe8),v.bits[0x0b]),(mask,e8,0));cases+=2
        COUNTS['command_stage_and_snapshot']=cases
    def test_w1_prefix(self):
        cases=0
        for a,b,busy,fd50,fd11,port in itertools.product((0,1,255),(0,1,255),(0,1,255),(0,1),(0,1),range(4)):
            x={0xfddd:a,0xfddc:b,0xecab+port:busy,0xfd50:fd50,0xfd11:fd11}
            for code,start,stop,flag in ((B0,0x59d3,0x59fc,0),(B1,0x0fb3,0x0fd9,busy!=0)):
                v=VM(code,x,d={0x96:port},bits={0x43:int(flag)});self.assertEqual(v.run(start,stop),('stop',stop));want=[(0xfddd if fd11 else 0xfddc,1)] if a and b and not busy and fd50 else [];self.assertEqual(v.writes,want);cases+=1
        COUNTS['w1_prefix']=cases
    def test_w1_fallback(self):
        v=VM(B0,{0xfddd:0,0xfddc:0});self.assertEqual(v.run(0x5a2d),('ret',0x5b82));self.assertEqual(v.writes,[(0xfd4c,0xcf),(0xfd4d,255),(0xfd4e,255),(0xfd4f,255)])
        v=VM(B1,{0xfddd:0,0xfddc:0});self.assertEqual(v.run(0x0fd9,stub=(0x2114,0x25ad,0x262d)),('ret',0x10b6));self.assertEqual(v.writes,[(0xfd4c,0xcf),(0xfd4d,255),(0xfd4e,255),(0xfd4f,255)]);COUNTS['w1_fallback']=2

def hx(x):return f'{x:04X}'
def csvout(path,fields,rows):
    with path.open('w',newline='',encoding='utf-8') as f:w=csv.writer(f);w.writerow(fields);w.writerows(rows)
def main():
    global W2,B0,B1
    p=argparse.ArgumentParser();p.add_argument('baseline');p.add_argument('audit');p.add_argument('out',type=Path);a=p.parse_args();a.out.mkdir(parents=True,exist_ok=True)
    base=checked(load_image(a.baseline),BASELINE);assert base[0x10000:0x1fffc]==base[0x30000:0x3fffc];dec=decoder(a.audit);B0=decode_w1(base[:0x20000]);B1=decode_w1(base[0x20000:0x40000]);W2=base[0x10000:0x1df65];n0=expand(B0,dec,0)[0];n1=extend(B1,dec,expand(B1,dec,1)[0])[0];n2=w2_nodes(W2,a.audit)
    images={'w1b0':(B0,n0),'w1b1':(B1,n1),'w2':(W2,n2)}
    targets={0x3fe0,0x3fe1,0x7808,0x7806,0x780e,0x780f,0x7043,0x704a,0x5004,0x5005,0x5006,0x7000,0x7018,0x634c,0x634d,0x634e,0x634f,0x7096,0x7097,0x78e3,0x78e4,0x7ce0,0x7cd0,0x7cd4,0x7cfc,0x35b2,0x35b3,0x35b8,0x35bc,0x5074,0x5075,0x5037,0x5400,0x1480,0x0068,0x006b,0x342c,0x343c,0x3513,0x6300,0x6310,0x6311,0x6312,0x6313,0x6387,0xfddd,0xfddc,0xfd50,0xfd11,0xfdfc,0xfd4c,0xfd4d,0xfd4e,0xfd4f}|set(range(0x4b00,0x4b08))
    csvout(a.out/'target_refs.csv',['block','pc_or_offset','xdata','operation','constant_A','anchor'],((name,hx(pc),hx(addr),op,'?' if val is None else f'{val:02X}',hx(anchor)) for name,(c,n) in images.items() for pc,addr,op,val,anchor in local_xdata(c,n) if addr in targets))
    entries={'w1b0':[0x59d3,0x5898,0x5b74],'w1b1':[0x0fb3,0x1097],'w2':[0xb10b,0x6d99,0x6dbb,0xab00,0xab1c,0x8d26,0x6e5d,0x7391,0x8721,0xb5eb,0xc27d,0xcc8e,0xd4b3,0xd724,0xd3cd,0xd912,0xdd22,0x721d,0x7f5d]}
    csvout(a.out/'entry_refs.csv',['block','pc_or_offset','candidate_boundary','direct_incoming'],((name,hx(t),t in n,';'.join(hx(p) for p,(l,s,d) in sorted(n.items()) if d==t)) for name,ts in entries.items() for c,n in [images[name]] for t in ts))
    res=unittest.TextTestRunner(verbosity=2).run(unittest.defaultTestLoader.loadTestsFromTestCase(Tests));summary={'baseline':BASELINE,'nodes':{name:len(n) for name,(c,n) in images.items()},'cases':COUNTS,'total_cases':sum(COUNTS.values()),'tests_run':res.testsRun,'tests_pass':res.wasSuccessful(),'physical_validation':False}
    (a.out/'summary.json').write_text(json.dumps(summary,indent=2,sort_keys=True)+'\n');return int(not res.wasSuccessful())
if __name__=='__main__':sys.exit(main())
