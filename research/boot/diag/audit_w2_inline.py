#!/usr/bin/env python3
"""Offline original W2 inline constant/selector ABI with a byte stack."""
import argparse, hashlib, json, sys
from pathlib import Path
from audit_w1_return import CPU, BASE

class InlineCPU(CPU):
    def run_inline(self,p,targets):
        code_reads=[];first=True
        for _ in range(512):
            if not first and p in targets:return p,code_reads
            first=False;at=p;op=self.code[p];p+=1;self.steps+=1
            def b():
                nonlocal p
                v=self.code[p];p+=1;return v
            def rel(v):
                nonlocal p
                p=(p+(v if v<128 else v-256))&65535
            def swap(d):
                v=self.get(d);self.put(d,self.a);self.a=v
            if op==0x12:
                t=(b()<<8)|b();self.push(p&255);self.push(p>>8);p=t
            elif op==0x22:hi=self.pop();p=(hi<<8)|self.pop()
            elif op==0xd0:self.put(b(),self.pop())
            elif op==0x73:p=(self.a+self.dp)&65535;self.jumps.append((at,p))
            elif op==0x85:d=b();self.put(b(),self.get(d))
            elif op==0xf5:self.put(b(),self.a)
            elif 0xa8<=op<=0xaf:self.put(self.raddr(op-0xa8),self.get(b()))
            elif 0x88<=op<=0x8f:self.put(b(),self.r(op-0x88))
            elif 0xf8<=op<=0xff:self.put(self.raddr(op-0xf8),self.a)
            elif op==0xe4:self.a=0
            elif op==0x74:self.a=b()
            elif op==0x93:
                addr=(self.dp+self.a)&65535;self.a=self.code[addr];code_reads.append(addr)
            elif op==0xa3:self.dp=(self.dp+1)&65535
            elif op==0xc5:swap(b())
            elif 0xc8<=op<=0xcf:swap(self.raddr(op-0xc8))
            elif op==0xf0:self.x[self.dp]=self.a;self.writes.append((self.dp,self.a))
            elif 0x68<=op<=0x6f:self.a^=self.r(op-0x68)
            elif op==0xb5:
                v=self.get(b());off=b();self.bit(0xd7,int(self.a<v))
                if self.a!=v:rel(off)
            elif op in (0x60,0x70,0x80):
                off=b()
                if op==0x80 or bool(self.a)==(op==0x70):rel(off)
            else:raise AssertionError((hex(at),hex(op)))
        raise AssertionError('step limit')

def run(root,flash):
    raw=flash.read_bytes();assert hashlib.sha256(raw).hexdigest()==BASE
    w=raw[0x10000:0x1df65];assert w==raw[0x30000:0x3df65]
    sys.path.insert(0,str(root/'phase2'));from audit import dec
    lines=(root/'phase15/out/w2_LOCAL.asm').read_text().splitlines();sites={0x5a62:[],0x5ab9:[]};boundaries=set()
    for line in lines:
        a,t=line.split(':',1);a=int(a,16);t=t.strip()
        if t.startswith('.db '):continue
        n,d,target=dec(w,a);assert d==t;boundaries.add(a)
        if t.startswith('LCALL') and target in sites:sites[target].append(a)
    assert len(sites[0x5a62])==17 and len(sites[0x5ab9])==2
    counts=dict.fromkeys(('constant_cases','selector_cases','selector_match','selector_default','steps','code_reads','writes','pushes','pops'),0)
    def totals(cpu,r):
        for k,v in (('steps',cpu.steps),('code_reads',len(r)),('writes',len(cpu.writes)),('pushes',len(cpu.pushes)),('pops',len(cpu.pops))):counts[k]+=v
    for a in sites[0x5a62]:
        assert a+7 in boundaries
        for bank in range(4):
            for sp in (0x60,0x7d,0x7f,0xfd):
                for dest in (0,0xff,0x100,0x34fe,0x4ffe,0xfffc,0xfffd,0xffff):
                    cpu=InlineCPU(w,{},bank,sp);cpu.dp=dest;cpu.put(0xa8,0x85)
                    pc,r=cpu.run_inline(a,{a+7});assert pc==a+7
                    assert r==list(range(a+3,a+7))
                    assert cpu.writes==[((dest+i)&65535,v) for i,v in enumerate(w[a+3:a+7])]
                    assert cpu.get(0x81)==sp and cpu.get(0xa8)==0x85 and cpu.a==0 and cpu.dp==a+7
                    assert len(cpu.pushes)==len(cpu.pops)==10
                    counts['constant_cases']+=1;totals(cpu,r)
    tables=[]
    for a in sites[0x5ab9]:
        p=a+3;table={}
        while True:
            t=int.from_bytes(w[p:p+2],'big')
            if not t:default=int.from_bytes(w[p+2:p+4],'big');break
            key=int.from_bytes(w[p+2:p+4],'big');assert key not in table and t in boundaries;table[key]=t;p+=4
        assert default in boundaries
        for key in range(65536):
            bank=key&3;sp=(0x60,0x7d,0x7f,0xfd)[(key>>2)&3]
            cpu=InlineCPU(w,{},bank,sp);cpu.a=key&255;cpu.put(0xf0,key>>8);cpu.put(0xa8,0x85)
            pc,r=cpu.run_inline(a,set(table.values())|{default})
            assert pc==table.get(key,default) and cpu.get(0x81)==sp and cpu.get(0xa8)==0x85 and cpu.a==0
            assert not cpu.writes and len(cpu.pushes)==len(cpu.pops)==2 and all(a+3<=x<p+4 for x in r)
            counts['selector_cases']+=1;counts['selector_match' if key in table else 'selector_default']+=1;totals(cpu,r)
        tables.append({'caller':f'{a:04X}','key_count':len(table),'targets':sorted({f'{v:04X}' for v in table.values()}),'default':f'{default:04X}'})
    return {'baseline_sha256':BASE,'constant_callers':[f'{a:04X}' for a in sites[0x5a62]],'selector_tables':tables,'counts':counts,'scope':'actual original LCALL, byte stack, CODE fetch and MOVX staging; stop at continuation, no hardware or IRQ'}
if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('root',type=Path);p.add_argument('flash',type=Path);a=p.parse_args();print(json.dumps(run(a.root,a.flash),sort_keys=True,indent=2))
