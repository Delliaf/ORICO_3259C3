"""Bounded instruction tests, original firmware only; CC8E stubbed, no MMIO model."""
import hashlib, sys, zipfile
from pathlib import Path
SHA = '6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f'
def load(path):
    p = Path(path)
    if zipfile.is_zipfile(p):
        with zipfile.ZipFile(p) as z:
            ds = [z.read(next(n for n in z.namelist() if n.endswith(s))) for s in ('orico_spi_1.bin','orico_spi_2.bin')]
        if ds[0] != ds[1]: raise ValueError('dumps differ')
        d = ds[0]
    else: d = p.read_bytes()
    if len(d) != 0x80000 or hashlib.sha256(d).hexdigest() != SHA: raise ValueError('wrong baseline')
    return d
class CPU:
    def __init__(self,c):
        self.c=c; self.a=0; self.r7=0; self.dp=0; self.iram=bytearray(256); self.x=bytearray(65536); self.carry=0; self.calls=[]
    def bit(self,b):
        return (self.a>>(b-0xe0))&1 if 0xe0<=b<=0xe7 else (self.iram[0x20+b//8]>>(b%8))&1
    def setbit(self,b,v):
        addr=0x20+b//8; mask=1<<(b%8); self.iram[addr]=(self.iram[addr]&~mask)|(mask if v else 0)
    def run(self,p,stops=()):
        for _ in range(100):
            if p in stops:return p
            o,b,z=self.c[p:p+3]; p+=1
            def rel(n):return n if n<128 else n-256
            if o==0x22:return p-1
            elif o==0x90:self.dp=b*256+z;p+=2
            elif o==0xe0:self.a=self.x[self.dp]
            elif o==0xf0:self.x[self.dp]=self.a
            elif o==0x54:self.a &= b;p+=1
            elif o==0x44:self.a |= b;p+=1
            elif o==0x24:self.a=(self.a+b)&255;p+=1
            elif o==0x14:self.a=(self.a-1)&255
            elif o==0x64:self.a ^= b;p+=1
            elif o==0xff:self.r7=self.a
            elif o==0xe5:self.a=self.iram[b];p+=1
            elif o==0x75:self.iram[b]=z;p+=2
            elif o in (0x20,0x30):p+=2;p+=rel(z) if self.bit(b)==(o==0x20) else 0
            elif o in (0x60,0x70):p+=1;p+=rel(b) if (self.a==0)==(o==0x60) else 0
            elif o==0x80:p+=1;p+=rel(b)
            elif o==0x02:p=b*256+z
            elif o==0xbf:p+=2;p+=rel(z) if self.r7!=b else 0
            elif o in (0xd2,0xc2):self.setbit(b,o==0xd2);p+=1
            elif o==0xc3:self.carry=0
            elif o==0x12:
                target=b*256+z
                if target!=0xcc8e:raise ValueError(f'unmodeled call {target:04x}')
                self.calls.append(target);p+=2
            else:raise ValueError(f'unmodeled {o:02x} at {p-1:04x}')
        raise ValueError('step limit')
def run(d):
    c=d[0x10000:0x20000]; other=d[0x30000:0x40000]; count=0
    for a,b in [(0xb8d0,0xb907),(0xdda4,0xddae),(0x29cf,0x29ea),(0x2a2d,0x2a52),(0x94a7,0x94bd),(0xd042,0xd05c)]:
        assert c[a:b]==other[a:b];count+=1
    for ready in (0,1):
        for timer in (0,1):
            for status in range(256):
                v=CPU(c);v.x[0x7098]=ready;v.x[0x7e2d]=timer;v.x[0x343a]=status;v.iram[0x6c:0x6e]=b'\xb8\xd0';v.run(0xb8d0)
                expected=(0xd883 if status&0xe1==0x40 else 0xcbad) if ready else (0xb8d0 if timer else 0xcbad)
                assert int.from_bytes(v.iram[0x6c:0x6e],'big')==expected
                assert v.x[0x3414]==(0 if expected!=0xcbad else (0x40 if ready else 0x20))
                assert v.calls==([0xcc8e] if ready else []);count+=1
    for busy in (0,1):
        v=CPU(c);v.setbit(0x10,busy);v.iram[0x54:0x56]=b'\xdd\xa4';v.run(0xdda4)
        assert v.iram[0x54:0x56]==(b'\xdd\xa4' if busy else b'\xdf\x45');count+=1
    for start,stops in [(0x29cf,(0x2a21,0x29f4,0x29f2,0x29f7,0x29ea,0x2b87)),(0x2a2d,(0x2ae1,0x2a69,0x2a7d,0x2a8b,0x2a99,0x2a9b,0x2a52,0x2b87))]:
        for pc in range(4):
            v=CPU(c);v.x[0x35e1]=(pc<<6)|8;assert v.run(start,stops)==(0x2b87 if start==0x29cf else 0x2a52);count+=1
    for mode in (0,0x40):
        for fua in (0,8):
            v=CPU(c);v.iram[0x48]=mode;v.x[0x35e0]=fua;v.run(0x94a7)
            assert v.bit(0x19)==bool(mode and fua);assert v.bit(2)==(not mode);count+=1
    print(f'PASS: {count} bounded cases (6 cross-bank spans, 1024 status/timer cases, 2 gate cases, 8 mode-page dispatch cases, 4 flag cases). CC8E stub; no device I/O.')
if __name__=='__main__':run(load(sys.argv[1]))
