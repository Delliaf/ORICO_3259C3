#!/usr/bin/env python3
"""Offline EP0 descriptor staging and rejection, explicit callback/ready fixtures."""
import argparse,hashlib,itertools,json,sys
from pathlib import Path
BASE='6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f'
def sha(b):return hashlib.sha256(b).hexdigest()
def run(root,backup):
    for sub in ('phase2','phase10'):sys.path.insert(0,str(root/sub))
    from audit import load
    import vm_w1
    assert sha(backup.read_bytes())=='81c287b77dfb050ee8c3ea184bc5c863466ef1245a30c0f3fc4c08531e87c311'
    raw=load(backup);assert len(raw)==524288 and sha(raw)==BASE
    w=raw[0x10000:0x1df65];assert w==raw[0x30000:0x3df65]
    src=Path(vm_w1.__file__).read_bytes();assert sha(src)=='814ff9bf97790a4d59a6b0d961480fb1e86f9b7c89acb8a20df93ce772f94c3e'
    a='            elif op==0x54:self.a &= b()';s=src.decode();assert s.count(a)==1
    s=s.replace(a,a+'\n            elif op==0x95:v=self.a-self.get(b())-self.c;self.a=v;self.c=int(v<0)');ns={};exec(compile(s,'<local-vm>','exec'),ns);VM=ns['VM']
    def cb(v):return v.get(0x60)*256+v.get(0x61)
    def length(v):return v.x[0x341a]*256+v.x[0x341b]
    def pointer(v):return v.get(0x3a)*256+v.get(0x3b)
    def fixture(mode,typ,idx,n,x=None,d=None):
        start=0x5300 if mode else 0x1000
        data=[0x80,6,idx,typ,0,0,n&255,n>>8];v=VM(w,x={**(x or {}),**dict(enumerate(data,start))},d=d,bits={0:mode})
        assert v.run(0xdd90)==('ret',0xdd99) and cb(v)==0xa72d
        assert [v.x[i] for i in (0x35c0,0x35c1,0x35c3,0x35c2,0x35c5,0x35c4,0x35c7,0x35c6)]==data
        return v
    counts=dict(index_dispatch=0,rejected_ee=0,descriptor_sessions=0,staging_turns=0,explicit_ready_callbacks=0,extra_staged_bytes=0)
    routes={1:0x170,2:0x223,4:0x2d6,5:0x2e2,6:0x3cb,10:0x3d6,238:0x3e1,0:0x164}
    for idx in range(256):
        v=VM(w,x={0x35c3:idx});target=routes.get(idx,0x3e9);assert v.run(0x012d,stop=target)==('stop',target) and not v.writes;counts['index_dispatch']+=1
    # Invalid EE path reads previous pointer to set local length, but schedules reject cleanup.
    for mode,n,p in itertools.product((0,1),range(256),(0x59f7,0xab1c,0x5712,0xdf64)):
        v=fixture(mode,3,238,n,d={0x39:255,0x3a:p>>8,0x3b:p&255});v.writes.clear()
        assert v.run(cb(v))==('ret',0xa77e) and v.x[0x35b4]==255 and v.x[0x35b6]==1 and length(v)==w[p] and pointer(v)==p and cb(v)==0xdc19
        assert v.writes==[(0x35b6,0),(0x341a,0),(0x341b,n),(0x35b4,128),(0x35b4,255),(0x341a,0),(0x341b,w[p]),(0x35b6,1),(0x5027 if mode else 0x0042,2 if mode else 128),(0x35b4,255),(0x7008,255)]
        v.writes.clear();assert v.run(cb(v))==('ret',0xdc24) and cb(v)==0xdf5a and v.writes==[(0x5002 if mode else 0x0009,1 if mode else 2)]
        counts['rejected_ee']+=1
    configs=((1,0,0,0x5712,121),(1,0,16,0x7d8f,44),(0,2,0,0x578b,85),(0,2,16,0x7dbb,32),(0,0,0,0x7ddb,32))
    observed=[]
    for mode,speed,flag,src,n in configs:
        max_read=0
        for req in list(range(256))+[256,257,65535]:
            v=fixture(mode,2,0,req,x={0:speed,0x4c77:flag});v.writes.clear();assert v.run(cb(v))==('ret',0xa76b)
            remaining=min(req,n);assert v.x[0x35b4]==128 and v.get(0x39)==255 and pointer(v)==src and length(v)==remaining and cb(v)==0x40b2
            total=0;dest=0x5300 if mode else 0x1040
            # Follow actual installed callbacks with explicitly supplied ready observations, not autonomous scheduling.
            for _ in range(8):
                assert cb(v)==0x40b2;before=remaining;v.writes.clear();assert v.run(cb(v))[0]=='ret';counts['staging_turns']+=1
                valid=min(64,before);staged=valid if mode else (valid+3)&~3
                assert [(a,b) for a,b in v.writes if dest<=a<dest+64]==[(dest+i,w[src+total+i]) for i in range(staged)]
                assert pointer(v)==src+total+staged and length(v)==before-valid
                if not mode and valid:assert v.x[0x004c]==valid
                total+=staged;remaining-=valid;counts['extra_staged_bytes']+=staged-valid
                if mode:
                    if before>=64:assert cb(v)==0x40b2;continue
                    assert cb(v)==0xbd1f;v.x[0x50e4]=1;assert v.run(cb(v))[0]=='ret';counts['explicit_ready_callbacks']+=1;assert cb(v)==0xdc19;break
                if before:
                    assert cb(v)==0x9f9e;v.x[0x004f]=128;assert v.run(cb(v))[0]=='ret';counts['explicit_ready_callbacks']+=1;assert cb(v)==0x40b2;continue
                assert cb(v)==0xc2d3;v.x[0x004b]=128;assert v.run(cb(v))[0]=='ret';counts['explicit_ready_callbacks']+=1;assert cb(v)==0xdc19;break
            else:raise AssertionError('callback turn budget')
            assert not remaining and total==(min(req,n) if mode else (min(req,n)+3)&~3)
            max_read=max(max_read,total);assert v.run(cb(v))==('ret',0xdc24) and cb(v)==0xdf5a;counts['descriptor_sessions']+=1
        observed.append({'source':f'{src:04X}','advertised':n,'max_staged':max_read,'mode_bit00':mode})
    return {'baseline_sha256':BASE,'cases':counts,'session_total':counts['index_dispatch']+counts['rejected_ee']+counts['descriptor_sessions'],'source_intervals':observed,'scope':'explicit original EP0 callbacks, synthetic setup/readiness; no physical USB wire or all-path CODE provenance'}
if __name__=='__main__':
    p=argparse.ArgumentParser();[p.add_argument(n,type=Path) for n in ('root','backup','output')];a=p.parse_args();r=run(a.root,a.backup);a.output.write_text(json.dumps(r,sort_keys=True,indent=2)+'\n');print(r)
