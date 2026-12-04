#!/usr/bin/env python3
"""Offline original-instruction bounded lifecycle tests. VM copied from project phase7/transport.py, extended only for observed opcodes; no device I/O."""
import argparse, csv, json, itertools, unittest, sys
from pathlib import Path
from register_compare import checked,load_image,BASELINE,decoder,w2_nodes,local_xdata
from transport import csvout,hx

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
            elif op==0x13:
                c=self.a&1;self.a=(self.a>>1)|(self.c<<7);self.c=c
            elif op==0x33:
                c=self.a>>7;self.a=(self.a<<1)|self.c;self.c=c
            elif op==0xc4:self.a=(self.a>>4)|(self.a<<4)
            elif op==0xf4:self.a ^= 255
            elif op==0xb3:self.c ^= 1
            elif op==0xd3:self.c=1
            elif 0x58<=op<=0x5f:self.a &= self.r(op-0x58)
            elif op==0x25:add(self.get(b()))
            elif 0x98<=op<=0x9f:
                v=self.a-self.r(op-0x98)-self.c;self.a=v;self.c=int(v<0)
            elif 0xb8<=op<=0xbf:
                v=b();off=b();r=self.r(op-0xb8);self.c=int(r<v)
                if r!=v:rel(off)
            elif 0xc8<=op<=0xcf:
                r=op-0xc8;v=self.r(r);self.setr(r,self.a);self.a=v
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
P=0x3fe3
MASK=0x4b00

def slot(i):return P+i*8

def set_record(x,i,data):x.update({slot(i)+j:v for j,v in enumerate(data)})
def record(x,i):return [x.get(slot(i)+j,0) for j in range(8)]

class Tests(unittest.TestCase):
    def test_mask_first_nonzero(self):
        n=0
        for vals in itertools.product((0,1,128,255),repeat=4):
            x={MASK+i:v for i,v in enumerate(vals)};v=VM(W2,x);v.run(0xc685)
            self.assertEqual(v.r(7),next((i for i,b in enumerate(vals) if b),255));self.assertEqual(v.writes,[]);n+=1
        COUNTS['mask_first_nonzero']=n
    def test_promotion_and_clear(self):
        n=0
        for i,busy,mask,tail in itertools.product(range(32),(0,1,255),(0,1,0x55,0xaa,255),(0,1,2,3)):
            # 6841 only if state=3. 68C9 hardware readiness is outside model.
            old=[3,0x2a,0x11,0x22,busy,5,6,7];shadow=[tail,0x9b,0x43,0x54,0,0x65,0x76,0x87];x={MASK+i//8:mask};set_record(x,i,old);set_record(x,i+32,shadow)
            p=slot(i);v=VM(W2,x,d={6:p>>8,7:p&255,0xe0:p>>8,0x35:i,0xa8:0xff});self.assertEqual(v.run(0x6841,stop=0x68c9),('stop',0x68c9))
            self.assertEqual(record(v.x,i),shadow if busy else [0,255,*old[2:]]);self.assertEqual(record(v.x,i+32),shadow)
            self.assertEqual(v.x[MASK+i//8],mask&~(1<<(i%8)));self.assertEqual(v.x[0x4b08],i//8);self.assertEqual(v.x[0x4b09],1<<(i%8));self.assertEqual(v.x[0x78e5],128)
            n+=1
        COUNTS['promotion_and_clear']=n
    def test_state3_mask_guard(self):
        n=0
        for i,state,mask,shadow_present in itertools.product(range(32),(0,1,2,3,255),(0,1,0x55,0xaa,255),(0,1)):
            p=slot(i);a=[state,0x12,0x34,0x56,shadow_present,7,8,9];b=[1,0x98,0x76,0x54,0,3,2,1];x={MASK+i//8:mask};set_record(x,i,a);set_record(x,i+32,b)
            v=VM(W2,x,d={6:p>>8,7:p&255,0xe0:p>>8,0x35:i,0xa8:0xff});self.assertEqual(v.run(0x77e0,stop=0x7855),('stop',0x7855))
            release=state==3 and not mask&(1<<(i%8));self.assertEqual(record(v.x,i),(b if shadow_present else [0,255,*a[2:]]) if release else a);self.assertEqual(record(v.x,i+32),b);self.assertEqual(v.x[MASK+i//8],mask);self.assertEqual(v.x.get(0x78e5,0),128 if release else 0);n+=1
        COUNTS['state3_mask_guard']=n
    def test_mask_state0_and3(self):
        n=0
        for byte,mask,state,shadow_present in itertools.product(range(4),range(256),(0,3),(0,1)):
            x={MASK+j:(mask if j==byte else 0) for j in range(4)};expected={};shadows={}
            for i in range(32):
                a=[state,0x10+i,0x20+i,0x40+i,shadow_present,0x60+i,0x80+i,0xa0+i];b=[1,0x20+i,0x40+i,0x60+i,0,0x80+i,0xa0+i,0xc0+i];set_record(x,i,a);set_record(x,i+32,b);expected[i]=(b if shadow_present else [0,255,*a[2:]]) if state==3 and i//8==byte and mask&(1<<(i%8)) else a;shadows[i+32]=b
            v=VM(W2,x,d={0xa8:0xff});self.assertEqual(v.run(0x4500)[0],'ret');self.assertEqual(v.c,int(mask==0));self.assertEqual(v.x[0x4b08],byte if mask else 255)
            self.assertEqual([v.x[MASK+j] for j in range(4)],[0]*4)
            for i,a in expected.items():self.assertEqual(record(v.x,i),a)
            for i,b in shadows.items():self.assertEqual(record(v.x,i),b)
            n+=1
        COUNTS['mask_state0_and3']=n
    def test_fis_completion_gate(self):
        n=0
        for fis,flag,wait,old in itertools.product(range(256),(0,1),(0,1),(0,0x55,255)):
            x={0x6313:fis,0x7e19:wait,0x3415:old,0x4c06:0xaa};v=VM(W2,x,bits={0x7c:flag},d={0x6c:0x11,0x6d:0x22});self.assertEqual(v.run(0xb781),('ret',0xb7b9))
            if fis==0x34:want=[(0x4c06,0)]
            elif flag:want=[(0x4c06,1),(0x3415,old|4)]
            elif not wait:want=[(0x4c06,2),(0x3415,old|0x10)]
            else:want=[]
            self.assertEqual(v.writes,want);self.assertEqual((v.get(0x6c),v.get(0x6d)),(0xd8,0x83) if want else (0x11,0x22));n+=1
        COUNTS['fis_completion_gate']=n
    def test_state1_2_gate(self):
        n=0
        for i,state in itertools.product(range(32),(1,2)):
            x={MASK+i//8:1<<(i%8)};set_record(x,i,[state,8,9,10,0,0,0,0]);v=VM(W2,x);self.assertEqual(v.run(0x4500,stop=0x4569),('stop',0x4569));self.assertEqual(v.x[0x3fe0]*256+v.x[0x3fe1],slot(i));self.assertEqual(v.x[slot(i)],state);n+=1
        COUNTS['state1_2_gate']=n
    def test_state_transition(self):
        n=0
        for i in range(32):
            x={0x4b07:i};set_record(x,i,[1,7,8,9,0,0,0,0]);v=VM(W2,x);self.assertEqual(v.run(0x811f,stop=0x8150),('stop',0x8150));self.assertEqual(v.writes,[(slot(i),2)]);n+=1
        COUNTS['state_transition']=n
    def test_tag_prefix_and_lun_status(self):
        n=0
        for i,tag,idx,status in itertools.product(range(64),(0,0x1234,0xffff),range(16),(0,1,0xff)):
            p=slot(i);x={0x3fe0:p>>8,0x3fe1:p&255,0x3488+idx:status};set_record(x,i,[2,7,tag>>8,tag&255,0,0,0,0]);v=VM(W2,x,d={0x40:idx});self.assertEqual(v.run(0x5618,stop=0x5642),('stop',0x5642));self.assertEqual(v.writes,[(0x351f,tag>>8),(0x3520,tag&255),(0x3521,status)]);n+=1
        COUNTS['tag_prefix_and_lun_status']=n
    def test_invalid_state_halts(self):
        n=0
        for state in (0,2,3,4,255):
            p=slot(0);v=VM(W2,{p:state,0x4b07:0});self.assertEqual(v.run(0x811f,stop=0xd6b7),('stop',0xd6b7));self.assertEqual(v.x[0x3fd0],0x20);self.assertEqual(v.x[p],state);n+=1
        COUNTS['invalid_state_halts']=n

    def test_mask_state1_2_response_and_release(self):
        n=0
        for i,state,mode,lun,shadow_present in itertools.product(range(32),(1,2),(0,1),(0,3,7),(0,1)):
            tag=(i*131+0xabcd)&65535;hi=tag>>8;lo=tag&255
            a=[state,0x12,hi,lo,shadow_present,7,8,9];b=[1,0x98,0x76,0x54,0,3,2,1]
            x={MASK+j:(1<<(i%8) if j==i//8 else 0) for j in range(4)}|{0x780d:lun<<5,0x780c:2,0x781b:0,0x41e3+lun:8,0x3488+lun:0x55,0x50e5:1,0x006b:128,0x4b07:77};set_record(x,i,a);set_record(x,i+32,b)
            v=VM(W2,x,bits={0:mode},d={0xa8:0xff});self.assertEqual(v.run(0x4500)[0],'ret');self.assertEqual(v.c,0)
            self.assertEqual(record(v.x,i),b if shadow_present else [0,255,*a[2:]]);self.assertEqual(record(v.x,i+32),b);self.assertEqual(v.x[MASK+i//8],0);self.assertEqual(v.x[0x4b07],255);self.assertEqual(v.x[0x41e3+lun],7)
            addr=0x5400 if mode else 0x1480
            data=[v.x.get(addr+j,0) for j in range(16 if state==2 else 34)]
            self.assertEqual(data[:4],[3,0,hi,lo]);self.assertEqual(data[6],0 if state==2 else 2)
            if state==2:self.assertEqual(data[4:],[0]*12);self.assertEqual(v.x[0x3488+lun],0x55)
            else:
                sense=W2[0x5beb+3*0x29:0x5bee+3*0x29];self.assertEqual(data[14:16],[0,18]);self.assertEqual(data[16],0x70);self.assertEqual([data[18],data[28],data[29]],list(sense));self.assertEqual(v.x[0x3488+lun],0)
                self.assertLess(v.writes.index((0x3488+lun,0x29)),v.writes.index((addr+6,2)));self.assertLess(v.writes.index((addr+6,2)),v.writes.index((0x3488+lun,0)))
            trigger=(0x5037,128) if mode else (0x006b,0)
            self.assertLess(v.writes.index(trigger),v.writes.index((slot(i),0)))
            n+=1
        COUNTS['mask_state1_2_response_and_release']=n
    def test_state2_to3_response(self):
        n=0
        for i,mode,lun,tag in itertools.product(range(32),(0,1),(0,7),(0,0x1357,0xffff)):
            hi,lo=tag>>8,tag&255;x={0x4b07:i,0x780d:lun<<5,0x780c:2,0x781b:0,0x41e3+lun:5,0x50e6:8,0x50e5:1,0x007b:1,0x006b:128};set_record(x,i,[2,7,hi,lo,0,0,0,0]);v=VM(W2,x,bits={0:mode},d={0xa8:0xff});self.assertEqual(v.run(0x7bb2,stop=0x7c4c),('stop',0x7c4c))
            addr=0x5400 if mode else 0x1480;self.assertEqual([v.x[addr+j] for j in range(16)],[3,0,hi,lo]+[0]*12);self.assertEqual(v.x[slot(i)],3);self.assertEqual(v.x[0x41e3+lun],4);self.assertLess(v.writes.index((0x5037,128) if mode else (0x006b,0)),v.writes.index((slot(i),3)));n+=1
        COUNTS['state2_to3_response']=n

    def test_sata_status_error_mapping_and_preservation(self):
        n=0
        for status,error,direction in itertools.product(range(256),range(256),(0,1)):
            # Inputs are arbitrary snapshots, not claimed physically realizable FISes.
            if status&128:code=0x2c
            elif status&32:code=0x26
            elif not status&1:code=None
            else:code=next((v for b,v in ((128,0x2b),(64,0x15 if direction else 0x23),(32,0x20),(16,3),(8,0x27),(4,0x28),(2,1)) if error&b),0x2e)
            lun=(status^error)&7;addr=0x3488+lun
            v=VM(W2,{addr:0x55,0x3456:0x66,0x3508:0x77},d={7:status,5:error,0x40:lun,0x41:0x99,0x42:0},bits={2:direction});self.assertEqual(v.run(0xa178),('ret',0xa1d0));self.assertEqual(v.writes,[(addr,code)] if code is not None else []);self.assertEqual(v.get(0x42),int(code is not None));self.assertEqual(v.get(0x41),3 if code is not None else 0x99)
            self.assertEqual(v.run(0xd16b),('ret',0xd182));self.assertEqual(v.x[addr],code if code is not None else 0);self.assertEqual(v.get(0x42),int(code is not None));self.assertEqual((v.get(0x54),v.get(0x55)),(0xdf,0x5e));n+=1
        COUNTS['sata_status_error_mapping_and_preservation']=n

def main():
    global W2
    p=argparse.ArgumentParser();p.add_argument('baseline');p.add_argument('audit');p.add_argument('out',type=Path);a=p.parse_args();a.out.mkdir(parents=True,exist_ok=True)
    base=checked(load_image(a.baseline),BASELINE);assert base[0x10000:0x1fffc]==base[0x30000:0x3fffc];W2=base[0x10000:0x1df65];n=w2_nodes(W2,a.audit)
    assert W2[0xde75:0xde7d]==bytes(1<<i for i in range(8))
    entries=[0x3c4f,0x3c6c,0x4500,0x4569,0x45c0,0x4623,0x680b,0x6841,0x77bc,0x77e0,0x811f,0x835e,0x9a64,0x9c17,0x9f3b,0xb69a,0xb781,0xb9aa,0xc685,0xc7b7,0xd2c5,0xd6a7,0xd883,0x5618,0xa178,0xccac,0xd16b,0x8247,0x8f96,0x97dc]
    csvout(a.out/'entry_refs.csv',['cpu','candidate_boundary','direct_incoming'],((hx(t),t in n,';'.join(hx(pc) for pc,(l,s,d) in sorted(n.items()) if d==t)) for t in entries))
    targets=set(range(0x4b00,0x4b10))|set(range(0x3fe0,0x3fe3))|set(range(0x41e3,0x41eb))|{0x351e,0x7808,0x78e0,0x78e1,0x78e3,0x78e4,0x78e5,0x4c06,0x3415,0x6313,0x630c,0x704b,0x3fd0}
    csvout(a.out/'target_refs.csv',['cpu','xdata','op','constant_A','anchor'],((hx(pc),hx(addr),op,'?' if val is None else f'{val:02X}',hx(anchor)) for pc,addr,op,val,anchor in local_xdata(W2,n) if addr in targets))
    res=unittest.TextTestRunner(verbosity=2).run(unittest.defaultTestLoader.loadTestsFromTestCase(Tests));summary={'baseline':BASELINE,'w2_nodes':len(n),'cases':COUNTS,'total_cases':sum(COUNTS.values()),'tests_run':res.testsRun,'tests_pass':res.wasSuccessful(),'physical_validation':False}
    (a.out/'summary.json').write_text(json.dumps(summary,indent=2,sort_keys=True)+'\n');return int(not res.wasSuccessful())
if __name__=='__main__':sys.exit(main())
