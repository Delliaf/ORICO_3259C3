"""Offline W04 follow-up: extend candidate control flow and verify bounded fragments."""
import hashlib, re, sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[2]/'tools'))
import audit
SHA='6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f'

def expand(c):
    end=0xdf65
    vectors=[0,3,0xb,0x13,0x1b,0x23,0x2b,0x33,0x3b,0x43,0x4b,0x53,0x5b,0x63,0x6b,0x73,0x7b]
    seeds=[x for x in vectors if c[x] in (2,0x22,0x32)]+[0x20ad,0xd042,0xd349,0xc946,0xc8fe,0xce0f,0xddf8,0xdd9a,0x48ea,0x208c,0x7f42,0x5d06,0x5d97]
    matches=list(re.finditer(rb'\x75\x5c(.)\x75\x5d(.)',c[:end],re.S))
    for i in range(32):
        s,e,k,o=audit.trace(c,seeds,end)
        print(f'round {i}: {len(s)} instructions, {len(o)} bytes, {len(k)} overlaps')
        new=set()
        for m in matches:
            t=int.from_bytes(m.group(1)+m.group(2),'big')
            if m.start() in s and m.start()+3 in s and 0<t<end and t not in s:new.add(t)
        if 0x7742 in s:
            assert c[0x772d:0x7730]==b'\xb4\x0d\x00'
            for p in range(0x7743,0x776a,3):
                assert c[p]==2
                if p not in s:new.add(p)
        if not new:return s,o,k
        print('new candidate seeds:',','.join(f'{x:04X}' for x in sorted(new)))
        seeds+=sorted(new)
    raise RuntimeError('fixed point not reached')

class CPU:
    """Small subset, no interrupts/MMIO; stop at explicit boundary."""
    def __init__(self,c):self.c=c;self.a=0;self.cy=0;self.dp=0;self.r=[0]*8;self.d=bytearray(256);self.x=bytearray(65536);self.calls=[]
    def get(self,d):return self.dp&255 if d==0x82 else self.dp>>8 if d==0x83 else self.d[d]
    def put(self,d,v):
        if d==0x82:self.dp=(self.dp&0xff00)|v
        elif d==0x83:self.dp=(self.dp&255)|(v<<8)
        else:self.d[d]=v
    def bit(self,b):return ((self.a>>(b-0xe0))&1) if 0xe0<=b<=0xe7 else ((self.d[0x20+b//8]>>(b%8))&1)
    def run(self,p,stop):
        stack=[]
        for _ in range(200):
            if p==stop:return
            o,b,z=self.c[p:p+3];p+=1
            def rel(v):return v if v<128 else v-256
            if o==0x90:self.dp=b*256+z;p+=2
            elif o==0xe0:self.a=self.x[self.dp]
            elif o==0xf0:self.x[self.dp]=self.a
            elif o==0xe4:self.a=0
            elif o==0x74:self.a=b;p+=1
            elif o==0x75:self.put(b,z);p+=2
            elif o==0xe5:self.a=self.get(b);p+=1
            elif o==0xf5:self.put(b,self.a);p+=1
            elif 0x78<=o<=0x7f:self.r[o-0x78]=b;p+=1
            elif 0xe8<=o<=0xef:self.a=self.r[o-0xe8]
            elif 0xf8<=o<=0xff:self.r[o-0xf8]=self.a
            elif 0x88<=o<=0x8f:self.put(b,self.r[o-0x88]);p+=1
            elif o==0xa3:self.dp=(self.dp+1)&65535
            elif o==0x44:self.a|=b;p+=1
            elif o==0xc3:self.cy=0
            elif o==0x94:
                n=self.a-b-self.cy;self.a=n&255;self.cy=int(n<0);p+=1
            elif o in (0x25,0x34):
                n=self.a+(self.get(b) if o==0x25 else b+self.cy);self.a=n&255;self.cy=int(n>255);p+=1
            elif o in (0x20,0x30):p+=2;p+=rel(z) if self.bit(b)==(o==0x20) else 0
            elif o in (0x60,0x70,0x50):
                take=(self.cy==0) if o==0x50 else ((self.a==0)==(o==0x60));p+=1;p+=rel(b) if take else 0
            elif o==0x80:p+=1;p+=rel(b)
            elif o==0x02:p=b*256+z
            elif o==0x12:self.calls.append(b*256+z);stack.append(p+2);p=b*256+z
            elif o==0x22:
                if not stack:raise RuntimeError('unexpected return')
                p=stack.pop()
            elif o==0xc2:self.d[0x20+b//8]&=~(1<<(b%8));p+=1
            else:raise RuntimeError(f'unmodeled {o:02x} at {p-1:04x}')
        raise RuntimeError('step limit')

def fragments(c):
    n=0
    # WCE template already copied, execute actual conditional reporting path.
    for start,stateaddr in [(0x6a09,0x4c75),(0x6a22,0x4e04),(0x6a3b,0x4e04)]:
        for value in range(256):
            v=CPU(c);v.x[stateaddr]=value;v.x[0x3525:0x3527]=b'\x3a\x10';v.x[0x3a12]=0x10;v.run(start,0x6a52)
            assert v.x[0x3a12]==(0x14 if value==0 else 0x10);n+=1
    # MODE SELECT parser, stop before subsequent acceptance / error.
    for value in range(256):
        for cap in (0,1):
            v=CPU(c);v.a=value;v.d[0x21]=0x80 if cap else 0;v.run(0x0a0f,0x0a1d)
            assert v.x[0x4c5b]==int(not value&4);n+=1
    # D16B calls CCAC only when prior error flag is zero; test real subroutines.
    for lun in range(16):
        for error in range(256):
            v=CPU(c);v.d[0x40]=lun;v.d[0x42]=error;v.d[0x46]=0xff;v.x[0x3488:0x3498]=b'\xaa'*16;v.x[0x3456]=v.x[0x3508]=0xff;v.run(0xd16b,0xd182)
            assert v.x[0x3488:0x3498]==bytes(0 if i==lun and lun<15 and error==0 else 0xaa for i in range(16))
            assert v.d[0x42]==error and v.d[0x46]==v.x[0x3456]==v.x[0x3508]==0
            assert v.calls==([0xccac,0xdc01] if error==0 else [0xdc01]);n+=1
    return n

def main():
    d=audit.load(sys.argv[1]);assert hashlib.sha256(d).hexdigest()==SHA
    c=d[0x10000:0x20000];assert c[:0xfffc]==d[0x30000:0x3fffc]
    s,o,k=expand(c);assert not k
    print('candidate coverage:',len(o)/0xdf65)
    bitops={0x10,0x20,0x30,0x72,0x82,0x92,0xa0,0xa2,0xb0,0xb2,0xc2,0xd2}
    hits=[i for i in range(0xdf64) if c[i] in bitops and c[i+1]==0x19]
    assert hits==[0x94b5,0xc088] and all(i in s for i in hits)
    print('direct bit19 matches:',[(f'{i:04X}',audit.dec(c,i)[1]) for i in hits])
    print('PASS:',fragments(c),'bounded fragment cases; no hardware model')
if __name__=='__main__':main()
