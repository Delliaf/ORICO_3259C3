#!/usr/bin/env python3
"""Offline original clock-context callers and logger failure tails; no device access."""
import argparse,hashlib,itertools,json,sys
from pathlib import Path
BASE='6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f'
def sha(b):return hashlib.sha256(b).hexdigest()
def run(root,backup):
    for sub in ('phase2','phase10','research/tools'):sys.path.insert(0,str(root/sub))
    from audit import load,dec
    from window1_codec import transform,verify_inner
    from diag_uart import Serial
    assert sha(Path(__file__).with_name('diag_uart.py').read_bytes())=='97a69e66fb49014dfbc12923d6b89f7c5341ab2b12923a7605ea386a9e35e272'
    assert sha(backup.read_bytes())=='81c287b77dfb050ee8c3ea184bc5c863466ef1245a30c0f3fc4c08531e87c311'
    raw=load(backup);assert len(raw)==524288 and sha(raw)==BASE
    codes=[];refs={}
    for bank,base in enumerate((0,0x20000)):
        enc=raw[base+0x1000:base+0xfffc];enc=enc[:(len(enc.rstrip(b'\0'))+3)&~3];d=transform(enc);assert verify_inner(d) and transform(d)==enc;codes.append(d[:-4])
        rows={};cursor=0
        for line in (root/f'phase13/out/bank{bank}_lossless_LOCAL.jsonl').read_text().splitlines():
            j=json.loads(line);p=j['offset'];b=bytes.fromhex(j['bytes']);assert p==cursor and d[p:p+len(b)]==b;cursor+=len(b)
            if j['kind'] in ('candidate-code','orphan-code','isolated-ret'):
                n,s,t=dec(d,p);assert n==len(b) and s==j['instruction_or_note'];rows[p]=(n,s,t)
        assert cursor==len(d) and len(rows)==(20911 if bank==0 else 4270)
        if bank==1:
            for target,want in ((0x1859,[0x1c6a,0x1e39]),(0x1c6a,[0x0d1a]),(0x1e39,[0x038a,0x0d2f]),(0x0383,[0x018e,0x01d5]),(0x0d28,[0x0bd7,0x0ca0]),(0x0d12,[0x0bf0,0x0cfe])):
                actual=[p for p,(_,_,t) in sorted(rows.items()) if t==target];assert actual==want;refs[f'{target:04X}']=[f'{p:04X}' for p in actual]
    class Stream(Serial):
        def __init__(self,*a,reply=(),fail=None,**kw):self.direct=[];self.reply=list(reply);self.received=[];self.fail=fail;super().__init__(*a,**kw)
        def put(self,a,v):
            if a in (0xf1,0x8f,0xf2,0xf3):self.direct.append((a,v&255))
            super().put(a,v)
            if a==0x99 and len(self.tx)==self.fail:self.stuck=True
        def get(self,a):
            if a==0xf2 and self.reply:
                v=self.reply.pop(0);self.received.append(v);return v
            return super().get(a)
    counts=dict(full_context=0,caller_exchange=0,caller_log=0,clock_fault=0);c=codes[1]
    for seed,ea in itertools.product(range(256),(0,128)):
        clk=[(seed+17*i)&255 for i in range(7)];ctx=[(seed+31*i)&255 for i in range(4)];data=[(seed+13*i)&255 for i in range(6)];reply=[(seed+43*i)&255 for i in range(6)]
        x={0xfce7:seed,0xd265:0,**dict(zip(range(0xfce0,0xfce7),clk)),**dict(zip(range(0xfcf8,0xfcfc),ctx)),**dict(zip(range(0xf746,0xf74c),data))};d={0xa8:ea|0x15,0xd0:8*(seed%4)}
        direct=[(0xf1,0x82),(0x8f,3)]+[(0xf2,b) for b in clk]+[(0xf3,b) for b in (0x40,0x78,0x7d,1)]+[(0xf1,0x80)]
        writes=[(0xfce7,1),(0xfce7,0),(0xfcf7,0x30)]+list(zip(range(0xd237,0xd23b),ctx))+[(0xfcfc,0x3c),(0xfcf7,0x30),(0xd236,0x3c),(0xfcfc,0x3c),(0xfcf7,0x30),(0xd235,0x3c),(0xd234,ctx[0])]
        v=Stream(c,x=x,d=d);assert v.run(0x1859)==('ret',0x18cf);assert v.direct==direct and v.writes==writes and not v.tx and v.get(0xa8)==ea|0x15;counts['full_context']+=1
        for zero in (False,True):
            xx={**x,**dict(zip(range(0xfcf8,0xfcfc),[0]*4 if zero else ctx))};vv=[0]*4 if zero else ctx;expected=vv.copy()
            if not any(expected):expected[0]=1
            v=Stream(c,x=xx,d=d,reply=reply);assert v.run(0x1c6a)==('ret',0x1cbe)
            assert v.direct==direct+[(0xf1,0x82),(0x8f,3)]+[(0xf2,b) for b in data]+[(0xf3,b) for b in expected]+[(0x8f,1),(0xf1,0x80)]
            assert v.received==reply and not v.reply and [v.x[a] for a in range(0xd249,0xd24f)]==reply and [v.x[a] for a in range(0xd237,0xd23b)]==expected
            assert v.writes[-7:]==[(0xfcf7,0x30)]+list(zip(range(0xd249,0xd24f),reply)) and not v.tx and v.get(0xa8)==ea|0x15;counts['caller_exchange']+=1
        for gate,entry in itertools.product((0,1,255),(0x1e39,0x0383,0x0d28)):
            v=Stream(c,x={**x,0xd265:gate},d=d,delay=seed%2);assert v.run(entry)[0]=='ret'
            # Plain RAM model: FCFC reads back the most recent write, NOT a modeled peripheral result.
            want=f'{ctx[0]&15:X}A:CA:CA'.encode();want=(b'\x08 \n\r'+want) if entry!=0x1e39 else want
            assert bytes(v.tx)==(b'' if gate else want) and v.direct==direct and v.writes==writes+[(a,b) for k in (ctx[0],0x3c,0x3c) for a,b in ((0xfcf8,k),(0xfcfc,0x0a),(0xfcf7,0x30))] and v.get(0xa8)==ea|0x15;counts['caller_log']+=1
    # Clock log tail: explicit permanent TI failure at every transmitted byte.
    for bank,entry,gate in ((0,0x93ed,0xe7e4),(1,0x1d5b,0xd265)):
        x={gate:0,**dict(zip(range(0xfce0,0xfce7),range(7)))};want=b'\n\rclk=06050403020100'
        for fail in range(1,len(want)+1):
            v=Stream(codes[bank],x=x,d={0xa8:0x95},fail=fail)
            try:v.run(entry,limit=1200)
            except ValueError as e:assert str(e).startswith('limit ')
            else:raise AssertionError('unexpected return')
            assert bytes(v.tx)==want[:fail] and v.writes==[(0xfce7,1)] and v.x[0xfce7]==1 and v.get(0xa8)==0x15;counts['clock_fault']+=1
    return {'baseline_sha256':BASE,'cases':counts,'total':sum(counts.values()),'callers':refs,'f3_constant_le':int.from_bytes(bytes([0x40,0x78,0x7d,1]),'little'),'scope':'bounded original entries, plain RAM readback and explicit synthetic F2 replies; no physical arithmetic or UART frequency proof'}
if __name__=='__main__':
    p=argparse.ArgumentParser();[p.add_argument(n,type=Path) for n in ('root','backup','output')];a=p.parse_args();r=run(a.root,a.backup);a.output.write_text(json.dumps(r,sort_keys=True,indent=2)+'\n');print(r)
