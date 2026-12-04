#!/usr/bin/env python3
"""Original UART fault-position and FC03 candidate replay, offline only."""
import argparse, hashlib, itertools, json, sys
from pathlib import Path
BASE='6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f'
def sha(b):return hashlib.sha256(b).hexdigest()
def run(root,backup):
    for sub in ('phase2','phase10','research/tools'):sys.path.insert(0,str(root/sub))
    from audit import load
    from window1_codec import transform,verify_inner
    from diag_uart import Serial,VM
    assert sha(Path(__file__).with_name('diag_uart.py').read_bytes())=='97a69e66fb49014dfbc12923d6b89f7c5341ab2b12923a7605ea386a9e35e272'
    assert sha(backup.read_bytes())=='81c287b77dfb050ee8c3ea184bc5c863466ef1245a30c0f3fc4c08531e87c311'
    raw=load(backup);assert len(raw)==524288 and sha(raw)==BASE
    codes=[]
    for base in (0,0x20000):
        enc=raw[base+0x1000:base+0xfffc];enc=enc[:(len(enc.rstrip(b'\0'))+3)&~3];d=transform(enc);assert verify_inner(d) and transform(d)==enc;codes.append(d[:-4])
    w=raw[0x10000:0x1df65];assert w==raw[0x30000:0x3df65]
    class Fault(Serial):
        def __init__(self,*a,fail=None,**kw):self.fail=fail;super().__init__(*a,**kw)
        def put(self,a,v):
            super().put(a,v)
            if a==0x99 and len(self.tx)==self.fail:self.stuck=True
    counts=dict(w1_hex=0,w1_fault=0,w2_hex=0,w2_fault=0,fc03_candidates=0,gate_alias=0,selector_source=0)
    waits={0x8d14,0x8d1e,0x8d28,0x8d32,0x8d3c,0x8d46,0x8d50,0x8d5a,0x9ab6,0x9ac0,0x9aca,0x9ad4,0xa607,0xa610,0xa8e1,0xa960,0x9d00,0x9d11,0x1aa8,0x1ab2,0x1abc,0x1ac6,0x1ad0,0x1ada,0x1ae4,0x1aee,0x20b3,0x20bd,0x20c7,0x20d1,0x24cb,0x24d4,0x25bd,0x263b,0x212a,0x213b}
    for c,gate,roots,ptr in ((codes[0],0xe7e4,(0xa8d1,0xa5f7,0x9aa1,0x8cfb,0x9cea),0x971f),(codes[1],0xd265,(0x25ad,0x24bb,0x209e,0x1a8f,0x2114),0x1a21)):
        for entry,n in zip(roots[:4],(1,2,4,8)):
            for k,ea,g in itertools.product(range(256),(0,128),(0,1,255)):
                vals=bytes((k+17*i)&255 for i in range(4));d={4+i:b for i,b in enumerate(vals)};d[0xa8]=ea|0x15
                want=vals[-1:].hex()[-1:].upper().encode() if n==1 else vals[-n//2:].hex().upper().encode()
                v=Serial(c,x={gate:g},d=d,delay=1);assert v.run(entry)[0]=='ret'
                assert bytes(v.tx)==(b'' if g else want) and v.get(0xa8)==ea|0x15 and not v.writes and v.reads==[gate] and not any(v.irq_during);counts['w1_hex']+=1
        text=c[ptr:c.index(0,ptr)];message=bytes(b for a in text for b in ([a,13] if a==10 else [a]))
        for entry,n in zip(roots,(1,2,4,8,len(message))):
            d={4:0x12,5:0x34,6:0x56,7:0x78,0xa8:0x95}
            if entry==roots[-1]:d.update({6:ptr>>8,7:ptr&255});want=message
            else:want=b'8' if n==1 else b'78' if n==2 else b'5678' if n==4 else b'12345678'
            for fail in range(1,len(want)+1):
                v=Fault(c,x={gate:0},d=d,fail=fail)
                try:v.run(entry,limit=1200)
                except ValueError as e:assert str(e).startswith('limit ') and int(str(e).split()[-1],16) in waits,(entry,fail,str(e))
                else:raise AssertionError('unexpected return')
                assert bytes(v.tx)==want[:fail] and v.get(0xa8)==0x15 and not any(v.irq_during);counts['w1_fault']+=1
    for k,ea in itertools.product(range(256),(0,128)):
        v=Serial(w,d={7:k,0xa8:ea|0x15},pre_ready=True,delay=1);assert v.run(0xce80)[0]=='ret'
        assert bytes(v.tx)==f'{k:02X} '.encode() and v.get(0xa8)==ea|0x15 and v.irq_during==[ea>>7]*3;counts['w2_hex']+=1
    # W2 waits BEFORE each write. Last byte can remain pending after return.
    for ea,fail in itertools.product((0,128),range(4)):
        v=Fault(w,d={7:0xab,0xa8:ea|0x15},pre_ready=fail!=0,fail=fail or None,stuck=fail==0)
        if fail<3:
            try:v.run(0xce80,limit=1200)
            except ValueError as e:assert str(e) in ('limit dcd9','limit dcdb')
            else:raise AssertionError('unexpected return')
        else:assert v.run(0xce80)[0]=='ret'
        assert bytes(v.tx)==b'AB '[:fail] and v.get(0xa8)==ea|0x15;counts['w2_fault']+=1
    c=codes[0]
    # Normal and alternate entries reaching formerly ambiguous FC03 write sites.
    for k in range(256):
        v=VM(c,d={0x9b:k,0xc1:0x5a});assert v.run(0x183b)[0]=='ret';assert v.writes==[(0xea00+((4*k)&255)+0x66,0x5a)];counts['fc03_candidates']+=1
        v=VM(c,d={0x9b:k,0xe0:k,0xfb:0xa5});assert v.run(0x51df,stop=0x5208)==('stop',0x5208);assert v.writes==[(0xeb64+k,0xa5),(0xeb63+((4*k)&255),0xa5)];counts['fc03_candidates']+=1
        v=VM(c,d={0x9b:k},x={0xfcfc:1,0xeb74+k:1});assert v.run(0x51ee,stop=0x5208)==('stop',0x5208);assert v.writes==[(0xeb1d+k,1)];counts['fc03_candidates']+=1
    c=codes[1]
    for k in range(256):
        v=VM(c,x={0xf787:k});assert v.run(0x0a63,stop=0x0a69)==('stop',0x0a69) and v.get(0x96)==k;counts['selector_source']+=1
        for entry,stop,value in ((0x13d2,0x13d7,0),(0x1910,0x1916,2),(0x2096,0x209b,0),(0x21d9,0x21df,128)):
            v=VM(c,d={0x96:k});assert v.run(entry,stop=stop)==('stop',stop);assert v.writes==[(0xd200+k,value)];counts['gate_alias']+=1
    return {'baseline_sha256':BASE,'cases':counts,'total':sum(counts.values()),'scope':'bounded original logger and local address fragments; synthetic UART readiness, no hardware or IRQ injection','absolute_baud':'unresolved','fc03_local_candidates':'excluded on tested entries; global writers unresolved','gate_alias':'selector 65 on four tested write prefixes; actual reachability unresolved'}
if __name__=='__main__':
    p=argparse.ArgumentParser();[p.add_argument(n,type=Path) for n in ('root','backup','output')];a=p.parse_args();r=run(a.root,a.backup);a.output.write_text(json.dumps(r,sort_keys=True,indent=2)+'\n');print(r)
