#!/usr/bin/env python3
"""Bounded offline 8051 address-space and projection witness, no device access."""
import argparse,collections,hashlib,json
from pathlib import Path
BASE='6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f'

class CPU:
    def __init__(self,w,bank=0):
        self.w=w;self.iram=bytearray(256);self.sfr=bytearray(128);self.x={};self.a=self.c=self.dp=0;self.bank=bank;self.reads=[];self.writes=[]
    def r(self,n):return self.iram[8*self.bank+n]
    def sr(self,n,v):self.iram[8*self.bank+n]=v&255
    def direct(self,d):
        if d==0xe0:return self.a
        if d==0x82:return self.dp&255
        if d==0x83:return self.dp>>8
        return self.iram[d] if d<128 else self.sfr[d-128]
    def sd(self,d,v):
        v&=255
        if d==0xe0:self.a=v
        elif d==0x82:self.dp=(self.dp&0xff00)|v
        elif d==0x83:self.dp=(self.dp&255)|(v<<8)
        elif d<128:self.iram[d]=v
        else:self.sfr[d-128]=v
    def run(self,p,stop=None):
        for _ in range(160):
            if p==stop:return 'stop'
            op=self.w[p];p+=1
            def b():
                nonlocal p
                v=self.w[p];p+=1;return v
            def rel(v):
                nonlocal p
                p+=v if v<128 else v-256
            if op==0x90:self.dp=(b()<<8)|b()
            elif op==0xe0:self.a=self.x.get(self.dp,0);self.reads.append(('XDATA',self.dp))
            elif op==0xf0:self.x[self.dp]=self.a;self.writes.append((self.dp,self.a))
            elif op==0x93:addr=(self.dp+self.a)&65535;self.a=self.w[addr];self.reads.append(('CODE',addr))
            elif op in (0xe2,0xe3):self.reads.append(('PAGED_UNKNOWN',self.r(op-0xe2)));return 'paged_unknown'
            elif op in (0xe6,0xe7):a=self.r(op-0xe6);self.a=self.iram[a];self.reads.append(('IRAM',a))
            elif op in (0xc6,0xc7):a=self.r(op-0xc6);self.a,self.iram[a]=self.iram[a],self.a
            elif op==0xe5:self.a=self.direct(b())
            elif op==0xf5:self.sd(b(),self.a)
            elif op==0x75:d=b();self.sd(d,b())
            elif op==0x05:d=b();self.sd(d,self.direct(d)+1)
            elif op==0x74:self.a=b()
            elif op==0xe4:self.a=0
            elif op==0xc3:self.c=0
            elif op==0xa3:self.dp=(self.dp+1)&65535
            elif op==0x64:self.a^=b()
            elif op in (0x24,0x25,0x34):v=(self.direct(b()) if op==0x25 else b());v+=self.a+(self.c if op==0x34 else 0);self.c=int(v>255);self.a=v&255
            elif 0x28<=op<=0x2f:v=self.a+self.r(op-0x28);self.c=int(v>255);self.a=v&255
            elif op==0x94:v=self.a-b()-self.c;self.c=int(v<0);self.a=v&255
            elif 0xe8<=op<=0xef:self.a=self.r(op-0xe8)
            elif 0xf8<=op<=0xff:self.sr(op-0xf8,self.a)
            elif 0x88<=op<=0x8f:self.sd(b(),self.r(op-0x88))
            elif 0xb8<=op<=0xbf:
                v=b();off=b();z=self.r(op-0xb8);self.c=int(z<v)
                if z!=v:rel(off)
            elif op==0xb4:
                v=b();off=b();self.c=int(self.a<v)
                if self.a!=v:rel(off)
            elif op in (0x60,0x70,0x50,0x40,0x80):
                off=b()
                if op==0x80 or (op==0x60 and self.a==0) or (op==0x70 and self.a!=0) or (op==0x50 and not self.c) or (op==0x40 and self.c):rel(off)
            elif op==0x22:return 'ret'
            else:raise AssertionError((hex(p-1),hex(op)))
        raise AssertionError('step limit')

def run(flash):
    raw=flash.read_bytes();assert hashlib.sha256(raw).hexdigest()==BASE
    w=raw[0x10000:0x1df65];assert w==raw[0x30000:0x3df65]
    counts=collections.Counter();kinds=collections.Counter()
    for bank in range(4):
        for kind in range(256):
            for low in range(256):
                u=CPU(w,bank);u.sr(1,low);u.sr(2,0x40);u.sr(3,kind);u.x[0x4000+low]=0x9a;u.iram[low]=0x51
                # The pointer can overlap R1/R2/R3; seed registers last and use actual entry values.
                u.sr(1,low);u.sr(2,0x40);u.sr(3,kind);val=u.iram[low]
                out=u.run(0x59f7)
                if kind==0:assert out=='ret' and u.reads==[('IRAM',low)] and u.a==val;space='IRAM'
                elif kind==1:assert out=='ret' and u.reads==[('XDATA',0x4000+low)] and u.a==0x9a;space='XDATA'
                elif kind==0xfe:assert out=='paged_unknown' and u.reads==[('PAGED_UNKNOWN',low)];space='PAGED_UNKNOWN'
                else:assert out=='ret' and u.reads==[('CODE',0x4000+low)] and u.a==w[0x4000+low];space='CODE'
                assert not u.writes;kinds[space]+=1;counts['generic_read']+=1
        for seed in range(256):
            u=CPU(w,bank);v=[seed,(seed+1)&255,(seed+2)&255];u.x.update({0x3450:seed,0x3510:v[0],0x3511:v[1],0x3512:v[2]});assert u.run(0x4c42,0x4c67)=='stop';assert u.iram[0x44]==seed and list(u.iram[0x4a:0x4d])==v and not u.writes;counts['table_load']+=1
            for idx in range(15):
                u=CPU(w,bank);u.sr(7,idx);u.iram[0x4a+idx]=seed;assert u.run(0xa8c3,0xa8cf)=='stop';assert u.writes==[(0x351a,idx),(0x351b,seed)];counts['selected_projection']+=1
                u=CPU(w,bank);u.sr(7,idx);u.iram[0x47]=0x0e;u.iram[0x4a+idx]=seed;assert u.run(0xb18f,0xb1c3)=='stop';assert u.writes==[(0x3513,seed),(0x3514,0)];counts['selected_recovery']+=1
        for idx in range(256):
            for mode in (0,1,2,0x0e):
                u=CPU(w,bank);u.sr(7,idx);u.iram[0x47]=mode;u.x[0x3513]=0x5a
                if idx<15:u.iram[0x4a+idx]=0x34
                assert u.run(0xb18f,0xb1c3)=='stop'
                expected=[(0x3513,0),(0x3514,0x10)] if idx==0x10 or mode!=0x0e else ([(0x3513,0x34),(0x3514,0)] if idx<15 else [(0x3514,0xff)])
                assert u.writes==expected;counts['recovery_guard']+=1
    return {'baseline_sha256':BASE,'cases':dict(counts),'generic_space_counts':dict(kinds),'scope':'original local instruction bodies, separate synthetic spaces; paged MOVX traps, no physical alias, IRQ, bus or USB transport proof'}
if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('flash',type=Path);a=p.parse_args();print(json.dumps(run(a.flash),sort_keys=True,indent=2))
