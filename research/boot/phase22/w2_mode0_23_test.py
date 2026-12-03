#!/usr/bin/env python3
"""Original W2 mode0 ingress to local READ/WRITE response and retirement.
Explicit aperture data/readbacks, no physical USB/DMA. Prefix compared to C.
Run with Phase10 VM and Phase2 audit.py on PYTHONPATH."""
import argparse,ctypes as C,hashlib,json,subprocess,tempfile
from pathlib import Path
from itertools import product
from audit import load
import vm_w1
BASE='6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f'
ZIP='81c287b77dfb050ee8c3ea184bc5c863466ef1245a30c0f3fc4c08531e87c311'
src=Path(vm_w1.__file__).read_bytes();assert hashlib.sha256(src).hexdigest()=='814ff9bf97790a4d59a6b0d961480fb1e86f9b7c89acb8a20df93ce772f94c3e'
s=src.decode()
def change(old,new):
    global s
    assert s.count(old)==1,old
    s=s.replace(old,new)
change('at=p\n','at=p\n            self.pcs.append(at)\n')
change('elif op==0xc0:self.stack.append(self.get(b()))','elif op==0xc0:self.push(self.get(b()))')
change('elif op==0xd0:self.put(b(),self.stack.pop())','elif op==0xd0:self.put(b(),self.pop())')
change('if t not in stub:self.ret.append(p);p=t','if t not in stub:self.push(p&255);self.push(p>>8);p=t')
change("if not self.ret:return ('ret',at)\n                p=self.ret.pop()","if self.get(0x81)==self.entry_sp:return ('ret',at)\n                p=self.pop()*256+self.pop()")
change('elif op==0x02:p=word()','elif op==0x73:p=(self.dp+self.a)&65535\n            elif op==0x02:p=word()')
change('elif op==0x54:self.a &= b()','elif op==0x54:self.a &= b()\n            elif op==0x55:self.a &= self.get(b())\n            elif op==0x95:v=self.a-self.get(b())-self.c;self.a=v;self.c=int(v<0)\n            elif op==0x42:a=b();self.put(a,self.get(a)|self.a)\n            elif op==0xc5:a=b();v=self.get(a);self.put(a,self.a);self.a=v\n            elif op==0x53:a=b();self.put(a,self.get(a)&b())')
change('elif op==0xe5:self.a=self.get(b())','elif op==0xe5:self.a=self.get(b())\n            elif op in (0xe6,0xe7):self.a=self.get(self.r(op-0xe6))')
ns={};exec(compile(s,'<bounded-stack-vm>','exec'),ns)
class VM(ns['VM']):
    def __init__(self,*a,**kw):super().__init__(*a,**kw);self.pcs=[];self.entry_sp=self.get(0x81)
    def push(self,v):
        sp=self.get(0x81)+1;assert sp<128;self.put(0x81,sp);self.put(sp,v)
    def pop(self):
        sp=self.get(0x81);assert sp>self.entry_sp;v=self.get(sp);self.put(0x81,sp-1);return v
    def bit(self,k):return (self.get(0x20+k//8)>>(k%8))&1 if k<128 else super().bit(k)
    def setbit(self,k,v):
        if k<128:
            a=0x20+k//8;self.put(a,(self.get(a)&~(1<<(k%8)))|((v&1)<<(k%8)))
        else:super().setbit(k,v)
    def pair(self,a):return self.get(a)*256+self.get(a+1)
    def call(self,entry,stop=None):
        self.pcs=[];self.writes=[];self.reads=[];r=self.run(entry,stop=stop)
        assert r[0]==('stop' if stop is not None else 'ret'),r
        return r
    def foreground(self):
        assert self.call(0x6a76)==('ret',0x6b43);assert self.get(0x81)==self.entry_sp
ADAPTER='''#include <stdint.h>
uint8_t x[65536],d[256],wv[512];uint16_t wa[512];unsigned wn;uint8_t force_fatal;
uint8_t jm_xread(uint16_t a){if(a==0x7804&&force_fatal)return 0xc0;return x[a];}
void jm_xwrite(uint16_t a,uint8_t v){x[a]=v;wa[wn]=a;wv[wn++]=v;}
uint8_t jm_sread(uint8_t a){return d[a];}
void jm_swrite(uint8_t a,uint8_t v){d[a]=v;}
'''
def main():
    p=argparse.ArgumentParser();p.add_argument('baseline',type=Path);p.add_argument('output',type=Path);a=p.parse_args()
    assert hashlib.sha256(a.baseline.read_bytes()).hexdigest()==ZIP
    raw=load(str(a.baseline));assert len(raw)==524288 and hashlib.sha256(raw).hexdigest()==BASE
    code=raw[0x10000:0x1df65];assert code==raw[0x30000:0x3df65]
    counts=dict(prefix=0,guards=0,fatal=0,ordered_writes=0,registered=0,descriptors=0,good=0,check_condition=0,recovery_good=0,zero=0,retired=0,repeated=0,status_reads=0,deferred=0,negative=0)
    with tempfile.TemporaryDirectory() as td:
        td=Path(td);(td/'a.c').write_text(ADAPTER);so=td/'r.so'
        subprocess.run(['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-pedantic','-shared','-fPIC',str(Path(__file__).with_name('jm_w2_mode0_23.c')),str(td/'a.c'),'-o',str(so)],check=True)
        lib=C.CDLL(str(so));lib.jm_w2_mode0_receive.argtypes=[];lib.jm_w2_mode0_receive.restype=C.c_uint8
        x=(C.c_uint8*65536).in_dll(lib,'x');d=(C.c_uint8*256).in_dll(lib,'d');wa=(C.c_uint16*512).in_dll(lib,'wa');wv=(C.c_uint8*512).in_dll(lib,'wv');wn=C.c_uint.in_dll(lib,'wn');fatal=C.c_uint8.in_dll(lib,'force_fatal')
        def compare(v,entry,expected,stop):
            C.memset(x,0,65536);C.memset(d,0,256);wn.value=0;fatal.value=int(expected==3)
            for k,b in v.x.items():x[k]=b
            for k,b in v.d.items():d[k]=b
            assert lib.jm_w2_mode0_receive()==expected
            v.call(entry,stop)
            assert v.writes==list(zip(wa[:wn.value],wv[:wn.value])),(v.writes,list(zip(wa[:wn.value],wv[:wn.value])))
            for k in (0xe8,0xa8,0x86):assert v.get(k)==d[k],(hex(k),v.get(k),d[k])
            counts['ordered_writes']+=wn.value;counts['prefix']+=1
        # Four IE.0/EA combinations and four PSW banks; other IE bits retained.
        for n,seed,ie,bank in product((0,3,4,31,32,255),(0,0x55,0xff),(0x04,0x05,0x84,0x85),range(4)):
            v=VM(code,x={0x005b:0x80,0x0058:n,0x7800:seed,**{0x1f00+i:(seed+i*17)&255 for i in range(32)}},d={0x81:0x6f,0xa8:ie,0xe8:3,0xd0:bank<<3})
            compare(v,0x6595,0,0x65e4)
            assert v.get(0xa8)==(ie|0x81) and v.get(0xe8)==2 and v.get(0x81)==0x6f
        for busy,ready in ((1,1),(1,0),(0,0)):
            v=VM(code,x={0x7026:busy,0x005b:ready<<7},d={0x81:0x6f,0xa8:0x85,0xe8:3})
            compare(v,0x6595,1 if busy else 2,0x6669 if busy else 0x65e4);counts['guards']+=1
        class Fatal(dict):
            def get(self,k,default=0):return 0xc0 if k==0x7804 else super().get(k,default)
        v=VM(code,x={0x005b:0x80},d={0x81:0x6f,0xa8:0x85,0xe8:3});v.x=Fatal(v.x)
        compare(v,0x6595,3,0xd6a7);counts['fatal']+=1
        def fixture():
            v=VM(code,x={0x3fae:31,0x3fad:31,0x78e0:0,0x78e2:0,0x78e1:0,0x006b:0x80,0x007b:1,0x5082:255,0x7019:255,0x5056:128,0x4c43:0},d={0x81:0x6f,0xa8:0x85,0xe8:3,0x34:3,0x47:0,0x44:8,**{0x4a+i:i for i in range(8)}})
            v.setbit(0x0f,1);v.setbit(0x7b,1);assert v.run(0xd600)==('ret',0xd612);return v
        def register(v,slot,lane,op,tag,existing=0):
            p=bytearray(31);p[1:4]=bytes((tag>>8,tag&255,1));p[8]=lane
            r=bytearray(32);r[1:3]=p[1:3];r[15]=op
            if op:r[16:31]=bytes(range(16,31));r[16]&=0xfe
            v.x.update({0x7026:0,0x005b:0x80,0x0058:32,0x1f00:1,0x3487:7,0x7806:slot,0x780c:0,0x780d:(lane<<5)|0x1b,0x78e0:existing,0x78e2:0,0x7036:0x40 if op in (8,0x28,0x88) else 0x80 if op else 0,0x7037:0,0x78e5:0,0x4b0c:0,0x4c9a+120*lane:9,0x70b7:1,**{0x70c0+i:i+1 for i in range(6)}})
            v.x.update({0x1f01+i:b for i,b in enumerate(p)})
            # Independently supplied device slot. No software origin implied.
            v.x.update({0x3000+32*slot+i:b for i,b in enumerate(r)})
            compare(v,0x6a76,0,0x65e4)
            assert 0xab86 in v.pcs and 0x9cdf not in v.pcs
            assert v.run(0x65e4,stop=0x6a83)==('stop',0x6a83)
            assert 0x54d0 in v.pcs and v.bit(0x23)
            if not existing:assert v.x[0x3fcf]==slot
            counts['registered']+=1
            return r
        def stage(v,slot,lane,r):
            v.x.update({0x78e0:1,0x78e2:1,0x7026:1,0x7806:slot,0x780c:0x21,0x780d:lane<<5})
            assert v.run(0x6a83)==('ret',0x6b43)
            assert bytes(v.x[0x35d0+i] for i in range(32))==r and v.get(0x40)==lane
        def finish(v,slot,lane,op,r,scenario,pending=0):
            err=0
            if op:
                v.call(0x6a76,0x7779)
                v.x.update({0x7060:0,0x7061:0,0x7062:0,0x7063:0 if scenario=='zero' else 8})
                assert v.run(0x7779)==('ret',0x6b43)
                if scenario=='zero':assert v.pair(0x5c)==0xa58d;err=4;counts['zero']+=1
                else:
                    assert v.pair(0x5c)==0xcc0f
                    v.foreground();assert v.pair(0x5c)==0x9530
                    v.x[0x006b]=0x80;v.foreground();assert v.pair(0x5c)==0x673b
                    v.foreground();assert v.pair(0x5c)==0xabd3 and v.x[0x6313]==0x27;counts['descriptors']+=1
                    v.x[0x7098]=0;v.foreground();assert v.pair(0x5c)==0xabd3
                    v.x[0x7098]=1;v.x[0x7097]=0x40
                    if scenario=='good':v.x[0x7096]=0x40;v.foreground()
                    else:
                        later={'error':0x41,'changed':0x40,'changed_error':0x80}[scenario]
                        class Samples(dict):
                            def __init__(self,x):super().__init__(x);self.samples=[]
                            def get(self,k,default=0):
                                if k==0x7096:
                                    val=0x41 if not self.samples else later;self.samples.append(val);return val
                                return super().get(k,default)
                        v.x=Samples(v.x);v.foreground();assert v.x.samples==[0x41,later];counts['status_reads']+=2;v.x=dict(v.x)
                        assert 0xb085 in v.pcs and 0xa178 in v.pcs
                        err=0x2c if scenario=='changed_error' else (0x15 if v.bit(2) else 0x23) if scenario=='error' else 0
                        if scenario=='changed':counts['recovery_good']+=1
            else:
                for token in (0x7b0d,0x8aae,0x48ea,0x5db6,0xdf45):assert v.pair(0x54)==token;v.foreground()
            assert v.pair(0x5c)==0xa58d and v.get(0x42)==bool(err)
            v.x.update({0x7026:0,0x6387:0,0x714c:0,0x006b:0x80,0x007b:1,0x781b:0x20,0x7806:slot,0x780d:lane<<5,0x780c:0x21})
            old=v.x[0x41e3+lane];v.foreground();assert v.pair(0x5c)==0xb974
            assert bytes(v.x[0x4b10+i] for i in range(16))==bytes((3,0,r[1],r[2],0,0,2 if err else 0,0,0,0,0,0,0,0,0,18 if err else 0))
            length=34 if err else 16
            assert v.x[0x0068]==length and bytes(v.x[0x1480+i] for i in range((length+3)&~3))==bytes(v.x[0x4b10+i] for i in range((length+3)&~3))
            if err:
                at=0x5beb+((3*err)&255);assert [v.x[0x4b20+i] for i in (0,2,7,12,13)]==[0x70,code[at],0x0a,code[at+1],code[at+2]]
            assert v.x[0x41e3+lane]==(old-1)&255
            v.x.update({0x7026:1,0x006b:0,0x78e0:pending,0x78e2:pending});v.foreground();assert v.pair(0x5c)==0xb974
            v.x[0x006b]=0x80;v.foreground();assert v.pair(0x5c)==0x551c and not v.bit(0x23) and not v.bit(0x24) and v.x[0x3fcf]==255
            assert v.bit(0x20)==bool(pending)
            counts['retired']+=1;counts['check_condition']+=bool(err);counts['good']+=not err
        def command(v,slot,lane,op,tag,scenario):
            r=register(v,slot,lane,op,tag);stage(v,slot,lane,r);finish(v,slot,lane,op,r,scenario)
        for op,scenario in product((8,10,0x28,0x2a,0x88,0x8a),('good','error','changed','changed_error','zero')):
            command(fixture(),31,3,op,0x1234,scenario)
        for slot,lane in product((0,31),(0,7)):
            v=fixture();command(v,slot,lane,0,0x1234,'good');command(v,(slot+1)&31,(lane+1)&7,0x28,0x5678,'good');counts['repeated']+=1
        # Actual deferred selection in mode0, same CPU, two registered slots.
        for first,second,lanes in product((0x28,0x2a),(0x28,0x2a),((0,7),(7,0))):
            lane1,lane2=lanes;v=fixture();r1=register(v,31,lane1,first,0x1234);stage(v,31,lane1,r1)
            r2=register(v,0,lane2,second,0x5678,existing=1)
            assert v.x[0x3fcf]==31 and v.bit(0x24) and v.x[0x3faf]==0 and v.x[0x3fae]==1
            assert bytes(v.x[0x35d0+i] for i in range(32))==r1
            v.x.update({0x7806:31,0x780d:lane1<<5,0x780c:0x2d})
            finish(v,31,lane1,first,r1,'good',pending=1)
            v.x.update({0x7026:0,0x005b:0,0x78e0:1,0x78e1:0,0x78e2:1})
            assert v.run(0x6a76,stop=0x6a83)==('stop',0x6a83) and v.pair(0x58)==0x5215
            assert v.run(0x6a83)==('ret',0x6b43)
            # Explicit selected slot readback, not a 7818 hardware model.
            v.x.update({0x7806:0,0x780d:lane2<<5,0x780c:0x21})
            assert v.run(0x6a76,stop=0x6a83)==('stop',0x6a83)
            assert v.bit(0x23) and v.x[0x3fcf]==0 and v.pair(0x58)==0xc041
            stage(v,0,lane2,r2);finish(v,0,lane2,second,r2,'good');counts['deferred']+=1
        # Transient mutant inputs: changed receive mask / wrong copy length.
        for address,byte in ((0xaba7,0x40),(0xabb6,0x1e)):
            bad=bytearray(code);bad[address]=byte
            v=VM(bad,x={0x005b:0x80,0x0058:32,**{0x1f00+i:i for i in range(32)}},d={0x81:0x6f,0xa8:0x85,0xe8:3})
            try:compare(v,0x6595,0,0x65e4)
            except AssertionError:counts['negative']+=1
            else:raise AssertionError('mutant escaped')
    out={'baseline_sha256':BASE,**counts,'scope':'mode0 prefix compared to independent C; original scheduler local READ/WRITE/TUR and status retirement, explicit slot and status observations; no physical wire/DMA/port proof'}
    a.output.write_text(json.dumps(out,sort_keys=True,indent=2)+'\n');print(json.dumps(out,sort_keys=True))
if __name__=='__main__':main()
