#!/usr/bin/env python3
"""Offline original scaling/display code; injected peripheral replies, no device access."""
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
    enc=raw[0x21000:0x2fffc];enc=enc[:(len(enc.rstrip(b'\0'))+3)&~3];d=transform(enc);assert verify_inner(d) and transform(d)==enc;c=d[:-4]
    rr={};cursor=0
    for line in (root/'phase13/out/bank1_lossless_LOCAL.jsonl').read_text().splitlines():
        j=json.loads(line);p=j['offset'];b=bytes.fromhex(j['bytes']);assert p==cursor and d[p:p+len(b)]==b;cursor+=len(b)
        if j['kind'] in ('candidate-code','orphan-code','isolated-ret'):
            n,s,t=dec(d,p);assert n==len(b) and s==j['instruction_or_note'];rr[p]=(n,s,t)
    assert cursor==len(d) and len(rr)==4270
    refs={f'{a:04X}':[f'{p:04X}' for p,(_,_,t) in sorted(rr.items()) if t==a] for a in (0x08c6,0x0d12,0x1499,0x1c6a)}
    assert refs['08C6']==['0D12','0D1D'] and refs['0D12']==['0BF0','0CFE'] and c[0x4a5:0x4aa]==b'/s  \0' and c[0x499:0x4a5]==b' COPY 100% \0'
    assert b'clone' in c[0x125b:0x1280]
    class Reply(dict):
        def __init__(self,x,values):super().__init__(x);self.values=iter(values);self.used=[]
        def __setitem__(self,k,v):
            super().__setitem__(k,v)
            if k==0xfcf7 and v==0x30:
                q=next(self.values);self.used.append(q)
                for i,b in enumerate(q.to_bytes(4,'little')):super().__setitem__(0xfcf8+i,b)
    class Stream(Serial):
        def __init__(self,*a,**kw):self.direct=[];super().__init__(*a,**kw)
        def put(self,a,v):
            if a in (0xf1,0x8f,0xf2,0xf3):self.direct.append((a,v&255))
            super().put(a,v)
    counts=dict(scale=0,display=0,adjustment=0,fd98_handoff=0,fd98_nonprogress=0,init=0,clone_prefix=0)
    # Each division-like stage is supplied an independent synthetic response.
    for stage,q,high in itertools.product(range(3),list(range(0,1025))+[65535,65536,0xffffffff],(0,1)):
        vals=[1000]*stage+[q]+[0]*3
        if high and stage==0:expected=1
        elif q<=999:expected=stage
        else:expected=min(stage+1,3)
        # If first result is skipped due to high byte, second supplied value is zero.
        expected=min(expected,3);source=[11,22,33,44,55,high]
        v=Stream(c,x=dict(zip(range(0xd249,0xd24f),source)),d={0xa8:0x95});v.x=Reply(v.x,vals)
        assert v.run(0x08c6,stop=0x096c)==('stop',0x096c)
        assert v.x[0xd247]==b'KMGT'[expected],(stage,q,high,expected,v.x[0xd247])
        assert len(v.x.used)==expected+1 and v.direct==[(0xf1,0x82),(0x8f,3)]+[(0xf2,b) for b in source]
        assert v.writes==[(0xfcfc,0),(0xfcfd,2),(0xfcf7,0x20)]+[(a,b) for _ in range(expected+1) for a,b in ((0xfcfc,0xe8),(0xfcfd,3),(0xfcf7,0x30))]+[(0xd247,b'KMGT'[expected])]
        assert v.get(0xa8)==0x95 and not v.tx;counts['scale']+=1
    # Display uses low nibbles (not a general decimal parser); leading zero suppression.
    for a,b,k,unit,gate in itertools.product((0,1,16,255),(0,1,16,255),(0,9,10,255),b'KMGT',(0,1,255)):
        x={0xd244:a,0xd243:b,0xd242:k,0xd247:2,0xd246:5,0xd245:unit,0xd250:10,0xd265:gate}
        v=Stream(c,x=x,d={0xa8:0x95});assert v.run(0x09d4)[0]=='ret'
        want=(f'{a&15:X}' if a else ' ')+(f'{b&15:X}' if a or b else ' ')+f'{k&15:X}.25{chr(unit)}B'
        assert bytes(v.tx)==(b'' if gate else want.encode()) and v.get(0xa8)==0x95
        expected=10 if unit!=ord('M') else 11 if a>=3 else 9
        assert v.x[0xd250]==expected;counts['display']+=1
    for a,old in itertools.product(range(256),range(256)):
        v=Stream(c,x={0xd245:ord('M'),0xd244:a,0xd250:old});assert v.run(0x0a2a)[0]=='ret'
        expect=min(old+1,255) if a>=3 else old-1 if old>=2 else old
        assert v.x[0xd250]==expect and v.writes==([] if expect==old else [(0xd250,expect)]);counts['adjustment']+=1
    for k,g in itertools.product(range(256),(0,1,255)):
        v=Stream(c,x={0xf743:g,0xfd98:1,0xd250:k});assert v.run(0x2670)[0]=='ret'
        assert v.writes==([(0xfd98,k)] if g else []);counts['fd98_handoff']+=1
    for g in (1,255):
        v=Stream(c,x={0xf743:g,0xfd98:0,0xd250:45});
        try:v.run(0x2670,limit=500)
        except ValueError as e:assert str(e) in ('limit 2676','limit 2679','limit 267a'),str(e)
        else:raise AssertionError('unexpected return')
        assert not v.writes;counts['fd98_nonprogress']+=1
    for k in range(256):
        for start,stop in ((0x11c1,0x11c7),(0x123a,0x124e)):
            v=Stream(c,x={0xd250:k});assert v.run(start,stop=stop)==('stop',stop);assert v.writes==[(0xd250,45)];counts['init']+=1
        v=Stream(c,x={0xfce7:k},bits={2:1});assert v.run(0x1681,stop=0x1698)==('stop',0x1698);assert v.writes==[(0xf7d8,255),(0xf73f,16),(0xf743,8),(0xfce7,128)];counts['clone_prefix']+=1
    return {'baseline_sha256':BASE,'cases':counts,'total':sum(counts.values()),'callers':refs,'scope':'original scaling and display fragments; synthetic independent replies, not arithmetic semantics or baud proof'}
if __name__=='__main__':
    p=argparse.ArgumentParser();[p.add_argument(n,type=Path) for n in ('root','backup','output')];a=p.parse_args();r=run(a.root,a.backup);a.output.write_text(json.dumps(r,sort_keys=True,indent=2)+'\n');print(r)
