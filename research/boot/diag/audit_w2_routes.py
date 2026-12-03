#!/usr/bin/env python3
"""Offline W2 indexed dispatch and literal callback provenance, stop at targets."""
import argparse, csv, hashlib, json, sys
from pathlib import Path
from audit_w1_return import CPU, BASE
# entry, selector space/address, index adjustment, table, count, default, computed JMP
TABLES=((0x0c69,'x',0x3508,0,0x0c87,8,0x0f86,0x0c86),(0x0f94,'x',0x3508,0,0x0fb2,9,0x12a8,0x0fb1),(0x1bb4,'x',0x3513,0,0x1bc7,8,0x1e98,0x1bc6),(0x4397,'d',0x41,-1,0x43b0,13,0x44ff,0x43af),(0x5db6,'d',0x46,-1,0x5dcf,11,0x5e93,0x5dce),(0x7729,'d',0x41,-3,0x7743,13,0x77b4,0x7742),(0x7ffd,'d',0x41,-4,0x8014,12,0x807e,0x8013),(0x81b3,'d',0x46,-1,0x81c9,9,0x8222,0x81c8),(0x9537,'d',0x41,-4,0x954e,12,0x9597,0x954d))
# actual first copy, LCALL, originating high byte
CALLERS=((0x6a76,0x6a80,0x58),(0x6a86,0x6a90,0x5c),(0x7710,0x771a,0x54),(0x7a08,0x7a12,0x54),(0x7cc3,0x7ccd,0x60),(0x7cd0,0x7cda,0x68),(0x7ce0,0x7cea,0x6c),(0xd228,0xd232,0x54))
class RouteCPU(CPU):
    def route(self,p,stop=None,callback=False):
        for _ in range(80):
            if p==stop:return p
            at=p;op=self.code[p];p+=1;self.steps+=1
            def b():
                nonlocal p
                v=self.code[p];p+=1;return v
            def rel(v):
                nonlocal p
                p=(p+(v if v<128 else v-256))&65535
            def add(v):
                t=self.a+v;self.a=t;self.bit(0xd7,int(t>255))
            if op==0x90:self.dp=(b()<<8)|b()
            elif op==0x75:d=b();self.put(d,b())
            elif op==0x85:d=b();self.put(b(),self.get(d))
            elif op==0xe0:self.a=self.x[self.dp];self.reads.append(self.dp)
            elif op==0xf0:self.x[self.dp]=self.a;self.writes.append((self.dp,self.a))
            elif op==0xe5:self.a=self.get(b())
            elif op==0x04:self.a+=1
            elif op==0x14:self.a-=1
            elif op==0x24:add(b())
            elif op==0xb4:
                v=b();off=b();self.bit(0xd7,int(self.a<v))
                if self.a!=v:rel(off)
            elif op in (0x40,0x50):
                off=b()
                if bool(self.get(0xd0)&128)==(op==0x40):rel(off)
            elif op==0xa4:
                t=self.a*self.get(0xf0);self.a=t;self.put(0xf0,t>>8);self.bit(0xd7,0)
            elif op==0xc5:d=b();v=self.get(d);self.put(d,self.a);self.a=v
            elif op==0x25:add(self.get(b()))
            elif 0x28<=op<=0x2f:add(self.r(op-0x28))
            elif 0xf8<=op<=0xff:self.put(self.raddr(op-0xf8),self.a)
            elif 0xa8<=op<=0xaf:self.put(self.raddr(op-0xa8),self.get(b()))
            elif 0x88<=op<=0x8f:self.put(b(),self.r(op-0x88))
            elif op==0xe4:self.a=0
            elif op==0x12:
                t=(b()<<8)|b();self.push(p&255);self.push(p>>8);p=t
            elif op==0x73:
                p=(self.dp+self.a)&65535;self.jumps.append((at,p))
                if callback:return p
            elif op==0x02:return (b()<<8)|b()
            else:raise AssertionError((hex(at),hex(op)))
        raise AssertionError('step limit')

def run(root,flash):
    raw=flash.read_bytes();assert hashlib.sha256(raw).hexdigest()==BASE
    w=raw[0x10000:0x1df65];assert w==raw[0x30000:0x3df65]
    sys.path.insert(0,str(root/'phase2'));from audit import dec
    ins={}
    for line in (root/'phase15/out/w2_LOCAL.asm').read_text().splitlines():
        a,t=line.split(':',1);a=int(a,16);t=t.strip()
        if t.startswith('.db '):continue
        n,d,_=dec(w,a);assert d==t;ins[a]=n
    for row in csv.DictReader((root/'phase16/out/w2_orphans.csv').open()):
        a,b=int(row['start'],16),int(row['end_exclusive'],16)
        while a<b:
            assert a not in ins;n,_,_=dec(w,a);ins[a]=n;a+=n
        assert a==b
    counts=dict.fromkeys(('indexed_cases','indexed_hits','indexed_defaults','callback_cases','steps','reads','writes'),0);tables=[];callbacks=[]
    for start,space,addr,adjust,table,n,default,jmp in TABLES:
        targets=[]
        for k in range(n):
            a=table+3*k;assert w[a]==2 and a in ins
            t=int.from_bytes(w[a+1:a+3],'big');assert t in ins;targets.append(t)
        assert default in ins
        for value in range(256):
            idx=(value+adjust)&255
            for bank in range(4):
                c=RouteCPU(w,{addr:value} if space=='x' else {},bank,0x60)
                if space=='d':c.put(addr,value)
                c.put(0xa8,0x85);got=c.route(start,stop=default)
                assert got==(targets[idx] if idx<n else default)
                assert c.jumps==([(jmp,table+3*idx)] if idx<n else [])
                inc=start in (0x0c69,0x0f94)
                assert c.writes==([(addr,(value+1)&255)] if inc else [])
                assert c.reads==([addr,addr] if inc else [addr] if space=='x' else [])
                assert c.get(0xa8)==0x85 and c.get(0x81)==0x60
                counts['indexed_cases']+=1;counts['indexed_hits' if idx<n else 'indexed_defaults']+=1;counts['steps']+=c.steps;counts['reads']+=len(c.reads);counts['writes']+=len(c.writes)
        tables.append({'entry':f'{start:04X}','jump':f'{jmp:04X}','entries':n,'distinct_targets':len(set(targets)),'default':f'{default:04X}'})
    pairs={}
    for r in sorted({r for _,_,r in CALLERS}):
        p=[(a,(w[a+2]<<8)|w[a+5]) for a in sorted(ins) if w[a:a+2]==bytes((0x75,r)) and a+3 in ins and w[a+3:a+5]==bytes((0x75,r+1))]
        assert all(t in ins for _,t in p);pairs[r]=p
    actual=[a for a in sorted(ins) if w[a:a+3]==bytes.fromhex('125ae6')];assert actual==[a for _,a,_ in CALLERS]
    for start,call,r in CALLERS:
        for writer,target in pairs[r]:
            for bank in range(4):
                for sp in (0x60,0x7f):
                    c=RouteCPU(w,{},bank,sp);c.put(0xa8,0x85)
                    assert c.route(writer,stop=writer+6)==writer+6
                    assert c.route(start,callback=True)==target
                    assert c.jumps==[(0x5aeb,target)] and c.a==0 and c.dp==target
                    assert c.get(0x81)==sp+2 and c.pushes==[(sp+1,(call+3)&255),(sp+2,(call+3)>>8)]
                    assert not c.pops and not c.reads and not c.writes and c.get(0xa8)==0x85
                    counts['callback_cases']+=1;counts['steps']+=c.steps
        callbacks.append({'call':f'{call:04X}','origin_high':f'{r:02X}','literal_writers':len(pairs[r]),'distinct_targets':len({t for _,t in pairs[r]})})
    return {'baseline_sha256':BASE,'tables':tables,'callback_callers':callbacks,'literal_writers_unique':sum(map(len,pairs.values())),'counts':counts,'scope':'original table and literal producer/caller prefixes; stop before target body, no reachability or physical mapping proof'}
if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('root',type=Path);p.add_argument('flash',type=Path);a=p.parse_args();print(json.dumps(run(a.root,a.flash),sort_keys=True,indent=2))
