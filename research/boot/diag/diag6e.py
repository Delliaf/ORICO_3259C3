#!/usr/bin/env python3
"""Offline DF state dispatch and bounded read/metadata fragments. No device I/O."""
import argparse,hashlib,itertools,json,sys
from pathlib import Path
BASE='6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f'
def sha(b):return hashlib.sha256(b).hexdigest()
def run(root,backup):
    for sub in ('phase2','phase10','research/tools'):sys.path.insert(0,str(root/sub))
    from audit import load
    import vm_w1
    assert sha(backup.read_bytes())=='81c287b77dfb050ee8c3ea184bc5c863466ef1245a30c0f3fc4c08531e87c311'
    raw=load(backup);assert len(raw)==524288 and sha(raw)==BASE
    w=raw[0x10000:0x1df65];assert w==raw[0x30000:0x3df65]
    src=Path(vm_w1.__file__).read_bytes();assert sha(src)=='814ff9bf97790a4d59a6b0d961480fb1e86f9b7c89acb8a20df93ce772f94c3e'
    a='            elif op==0x54:self.a &= b()';s=src.decode();assert s.count(a)==1
    s=s.replace(a,a+'\n            elif op==0xc5:a=b();v=self.get(a);self.put(a,self.a);self.a=v\n            elif op==0x73:p=(self.a+self.dp)&65535')
    ns={};exec(compile(s,'<local-vm>','exec'),ns);VM=ns['VM']
    counts=dict(states=0,first_selector=0,second_selector=0,stage6_selector=0,fixed_pair=0,context_byte=0,context_producer=0,control_setup=0,queue_consume=0)
    targets=(0x0c9f,0x0cc8,0x0d96,0x0e04,0x0e18,0x0e8d,0x0ece,0x0f7f)
    for k in range(256):
        v=VM(w,x={0x3508:k});assert v.run(0x0c69,stop=targets[k] if k<8 else 0x0f86)==('stop',targets[k] if k<8 else 0x0f86)
        assert v.writes==[(0x3508,(k+1)&255)];counts['states']+=1
    for k in range(256):
        target=0x0caa if k in (0xfb,0xfa) else 0x0cbe
        v=VM(w,x={0x35ea:k});assert v.run(0x0c9f,stop=target)==('stop',target);assert not v.writes;counts['first_selector']+=1
        target={0xfd:0x0ce9,0xfe:0x0d4b,0xff:0x0d79,0xfc:0x0ce0}.get(k,0x0f8e)
        v=VM(w,x={0x35ea:k});assert v.run(0x0cc8,stop=target)==('stop',target);assert not v.writes;counts['second_selector']+=1
        target={0xfb:0x0f40,0xfa:0x0edc}.get(k,0x0f77)
        v=VM(w,x={0x35ea:k});assert v.run(0x0ece,stop=target)==('stop',target);assert not v.writes;counts['stage6_selector']+=1
    for hi,lo in itertools.product(range(256),repeat=2):
        v=VM(w,x={0x7058:hi,0x7059:lo},d={0x99:0x5a,0xa8:128});assert v.run(0x0d79)[0]=='ret'
        assert v.writes==[(0x3a00,hi),(0x3a01,lo),(0x341c,0),(0x341d,2)] and v.reads==[0x7058,0x7059] and v.get(0x41)==4 and v.get(0x99)==0x5a and v.get(0xa8)==128;counts['fixed_pair']+=1
    for n in range(256):
        v=VM(w,x={0x34f8:n},d={0x99:0x5a});assert v.run(0x0e04)[0]=='ret'
        assert v.writes==[(0x3a00,n),(0x341c,0),(0x341d,1)] and v.reads==[0x34f8] and v.get(0x41)==4 and v.get(0x99)==0x5a;counts['context_byte']+=1
    fields=(0x342c,0x342d,0x3430,0x3431,0x3432,0x3434,0x3435,0x3436)
    for cmd,seed in itertools.product((0x83,0x84,0x02,0,255),range(256)):
        data=[(seed+17*i)&255 for i in range(8)];v=VM(w,x={0x349d:0,0x349e:cmd,0x3417:seed,**dict(zip(fields,data))});assert v.run(0x9689)[0]=='ret'
        expected=list(zip(range(0x34f8,0x3500),data)) if cmd in (0x83,0x84) else [(0x34a0,seed)] if cmd==2 else [(0x3417,seed|32)]
        assert v.writes==expected,(cmd,seed,v.writes,expected);assert (v.get(0x6c),v.get(0x6d))==(0xd8,0x83);counts['context_producer']+=1
    for entry,control,seed in itertools.product((0x0d96,0x0e18),range(256),range(4)):
        data={0x35e5:0x11+seed,0x35e6:0x22+seed,0x35e8:0x33+seed,0x35e9:0x44+seed,0x35e7:control}
        v=VM(w,x=data);assert v.run(entry)[0]=='ret'
        if control not in (1,2):assert v.writes==[(0x349f,15),(0x3488,4)] and v.get(0x41)==3 and v.get(0x42)==1
        else:
            expected=[(0x349f,15),(0x349d,0),(0x349e,0x82+control)]+[(a,0) for a in range(0x342c,0x343e)]
            if entry==0xe18:expected += [(0x342c,data[0x35e9])]
            expected += [(0x342d,data[0x35e6]),(0x3434,data[0x35e5])]
            if control==1:expected += [(0x3435,data[0x35e8]),(0x3436,0)]
            if entry==0xd96:expected += [(0x342a,0),(0x342b,0),(0x342a,0x48),(0x342b,0xea)]
            assert v.writes==expected,(entry,control,v.writes,expected);assert v.bit(0x10)==1 and (v.get(0x6c),v.get(0x6d),v.get(0x46))==(0xd3,0x07 if entry==0xd96 else 0x1d,0x0a)
        counts['control_setup']+=1
    for ready,slot in itertools.product(range(256),range(32)):
        v=VM(w,x={0x78e2:ready,0x3fad:slot});assert v.run(0xc65e)[0]=='ret'
        assert v.writes==([] if not ready else [(0x78e2,128),(0x3faf+slot,255),(0x3fad,slot+1),(0x3fad,(slot+1)&31)]);counts['queue_consume']+=1
    return {'baseline_sha256':BASE,'cases':counts,'total':sum(counts.values()),'scope':'offline DF routing and bounded read/metadata/setup fragments, no real device access or safety whitelist','state_targets':[f'{p:04X}' for p in targets]}
if __name__=='__main__':
    p=argparse.ArgumentParser();[p.add_argument(n,type=Path) for n in ('root','backup','output')];a=p.parse_args();r=run(a.root,a.backup);a.output.write_text(json.dumps(r,sort_keys=True,indent=2)+'\n');print(r)
