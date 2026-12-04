#!/usr/bin/env python3
"""Offline continuous W1 dispatch/RET witness using an IRAM-backed stack.
Strict bounded subset, no interrupt injection, no device IO.
"""
import argparse, hashlib, json, sys
from pathlib import Path
BASE='6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f'
class CPU:
    def __init__(self,code,x,bank,sp):
        self.code=code;self.x=dict(x);self.ram=bytearray(256);self.sfr=bytearray(128)
        self.put(0xd0,bank<<3);self.put(0x81,sp);self.reads=[];self.writes=[];self.pushes=[];self.pops=[];self.jumps=[];self.returns=[];self.steps=0
    def get(self,d):return self.ram[d] if d<128 else self.sfr[d-128]
    def put(self,d,v):
        if d<128:self.ram[d]=v&255
        else:self.sfr[d-128]=v&255
    def raddr(self,r):return (self.get(0xd0)&24)+r
    def r(self,r):return self.get(self.raddr(r))
    @property
    def dp(self):return self.get(0x82)|(self.get(0x83)<<8)
    @dp.setter
    def dp(self,v):self.put(0x82,v);self.put(0x83,v>>8)
    @property
    def a(self):return self.get(0xe0)
    @a.setter
    def a(self,v):self.put(0xe0,v)
    def bit(self,k,v):
        d=(0x20+(k>>3)) if k<128 else k&0xf8
        self.put(d,(self.get(d)&~(1<<(k&7)))|(v<<(k&7)))
    def push(self,v):
        s=(self.get(0x81)+1)&255;self.put(0x81,s);self.ram[s]=v;self.pushes.append((s,v))
    def pop(self):
        s=self.get(0x81);v=self.ram[s];self.put(0x81,s-1);self.pops.append((s,v));return v
    def run(self,p,stop,turns):
        for _ in range(10000):
            if p==stop and len(self.returns)==turns:return
            at=p;op=self.code[p];p+=1;self.steps+=1
            def b():
                nonlocal p
                v=self.code[p];p+=1;return v
            def rel(v):
                nonlocal p
                p=(p+(v if v<128 else v-256))&65535
            def add(v,carry=0):
                t=self.a+v+carry;self.a=t;self.bit(0xd7,int(t>255))
            if op==0x75:d=b();self.put(d,b())
            elif op==0x85:d=b();self.put(b(),self.get(d))
            elif op==0x90:self.dp=(b()<<8)|b()
            elif op==0xc0:self.push(self.get(b()))
            elif op==0xc2:self.bit(b(),0)
            elif op==0xd2:self.bit(b(),1)
            elif op==0xa3:self.dp=(self.dp+1)&65535
            elif op==0xe0:self.a=self.x[self.dp];self.reads.append(self.dp)
            elif op==0xf0:self.x[self.dp]=self.a;self.writes.append((self.dp,self.a))
            elif op==0xe4:self.a=0
            elif op==0xe5:self.a=self.get(b())
            elif op==0xf5:self.put(b(),self.a)
            elif 0xf8<=op<=0xff:self.put(self.raddr(op-0xf8),self.a)
            elif 0x88<=op<=0x8f:self.put(b(),self.r(op-0x88))
            elif 0xe8<=op<=0xef:self.a=self.r(op-0xe8)
            elif 0x48<=op<=0x4f:self.a|=self.r(op-0x48)
            elif op==0x54:self.a&=b()
            elif op==0xc5:d=b();v=self.get(d);self.put(d,self.a);self.a=v
            elif op==0x15:d=b();self.put(d,self.get(d)-1)
            elif 0x28<=op<=0x2f:add(self.r(op-0x28))
            elif 0x38<=op<=0x3f:add(self.r(op-0x38),(self.get(0xd0)>>7)&1)
            elif op in (0x60,0x70):
                v=b()
                if bool(self.a)==(op==0x70):rel(v)
            elif op==0x02:p=(b()<<8)|b()
            elif op==0x73:p=(self.a+self.dp)&65535;self.jumps.append((at,p))
            elif op==0x22:
                hi=self.pop();lo=self.pop();p=(hi<<8)|lo;self.returns.append((at,p))
            else:raise AssertionError((hex(at),hex(op)))
        raise AssertionError('step limit')

def run(root,flash):
    raw=flash.read_bytes();assert hashlib.sha256(raw).hexdigest()==BASE
    sys.path.insert(0,str(root/'research/tools'));from window1_codec import transform,BANKS,verify_inner
    out={'baseline_sha256':BASE,'scope':'continuous original dispatch/JMP/RET, prepared ring, IRAM stack subset; no IRQ, physical SFR, or arbitrary target execution','views':[]}
    for i,(o,n) in enumerate(BANKS):
        c=transform(raw[o:o+n]);assert verify_inner(c)
        start,ret,cur,head=(0x93c0,0x93c3,0x2c,0xe7d9) if i==0 else (0x1e0c,0x1e0f,0x3b,0xd25b)
        handler=0xada0 if i==0 else 0x2615
        entries=[(head,handler)]+ ([(0xe7a2,0xab15),(0xe7a8,0xabd1)] if i==0 else [(0xd205,0x23de)])
        counts=dict.fromkeys(('sessions','turns','steps','reads','writes','pushes','pops','computed_jumps'),0)
        for topology in (entries[:1],entries):
            for bank in range(4):
                for sp in (0x60,0x7d,0x7f,0xfd):
                    for counter in (0,1,0x3fff,0xffff):
                        for guard in (0,1,2):
                            x={}
                            for k,(node,target) in enumerate(topology):
                                for j,v in enumerate((target,topology[(k+1)%len(topology)][0],topology[k-1][0])):
                                    x[node+2*j]=v>>8;x[node+2*j+1]=v&255
                            # Gate known local return paths; no external access or live writes.
                            if i==0:x.update({0xea5b:1,0xe7ae:1})
                            else:x.update({0xd259:counter>>8,0xd25a:counter&255,0xd20d:0x42,0xfd11:int(guard!=0),0xfdfe:int(guard==1),0xfd38:int(guard==2)})
                            cpu=CPU(c,x,bank,sp);cpu.put(cur,head>>8);cpu.put(cur+1,head)
                            cpu.put(0xe6,0x37)
                            turns=len(topology)*3;cpu.run(start,ret,turns)
                            assert cpu.get(0x81)==sp and cpu.get(0xa8)==0x85
                            assert (cpu.get(cur)<<8)|cpu.get(cur+1)==head
                            assert cpu.pushes==[((sp+1)&255,ret&255),((sp+2)&255,ret>>8)]*turns
                            assert cpu.pops==[((sp+2)&255,ret>>8),((sp+1)&255,ret&255)]*turns
                            assert all(p==ret for _,p in cpu.returns)
                            expected=[t for _,t in topology[1:]+topology[:1]]*3
                            assert [p for a,p in cpu.jumps if a==(0x93eb if i==0 else 0x1e37)]==expected
                            if i==0:assert not cpu.writes
                            else:
                                assert (cpu.x[0xd259]<<8)|cpu.x[0xd25a]==(counter+3)&65535
                                assert len(cpu.writes)==6
                                if len(topology)>1:assert cpu.get(0xab)==0x51 and cpu.get(0x96)==0x42
                            counts['sessions']+=1;counts['turns']+=turns;counts['steps']+=cpu.steps;counts['reads']+=len(cpu.reads);counts['writes']+=len(cpu.writes);counts['pushes']+=len(cpu.pushes);counts['pops']+=len(cpu.pops);counts['computed_jumps']+=len(cpu.jumps)
        out['views'].append({'view':i,'counts':counts})
    return out
if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('root',type=Path);p.add_argument('flash',type=Path);a=p.parse_args();print(json.dumps(run(a.root,a.flash),sort_keys=True,indent=2))
