#!/usr/bin/env python3
"""Offline flash-backup path correlation; synthetic state, no device access."""
import argparse,hashlib,itertools,json,re,subprocess,sys,tempfile,zipfile
from pathlib import Path
BASE='6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f'
def sha(b):return hashlib.sha256(b).hexdigest()
def run(root,backup,mp):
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
    class Ready(dict):
        def __init__(self,x,delay):super().__init__(x);self.delay=delay;self.left=0;self.starts=0;self.polls=0
        def __setitem__(self,k,v):
            super().__setitem__(k,v)
            if k==0x714c and v==1:self.left=self.delay+1;self.starts+=1
        def get(self,k,d=0):
            if k==0x714c and self.left:
                self.left-=1;self.polls+=1
                if not self.left:super().__setitem__(k,0);return 0
                return 1
            return super().get(k,d)
    counts=dict(stage0=0,staged_backup=0,zero_length=0,nonprogress=0,configuration=0)
    # Actual state dispatch, not a bypassed stage0 or stage6 handler.
    for k in (0xfa,0xfb):
        v=VM(w,x={0x3508:0,0x35ea:k});assert v.run(0x0c69)[0]=='ret'
        assert v.writes==[(0x3508,1),(0x342a,0),(0x342b,0),(0x342a,0x48),(0x342b,0xea),(0x3508,6)] and v.get(0x46)==3
        counts['stage0']+=1
    # Synthetic decoded fields: no wire request constructor, no host IO.
    for seed,n,mode,delay in itertools.product(range(256),(1,255,256,1024,32768,65535,65536),(0,1),(0,2)):
        address=(seed<<16)|((seed^0xaa)<<8)|(seed^0x55);a,b,c=address.to_bytes(3,'big');h,m,l=n.to_bytes(3,'big')
        x={0x3508:6,0x35ea:0xfa,0x35e7:a,0x35e8:b,0x35e9:c,0x35e1:h,0x35e2:m,0x35e3:l}
        v=VM(w,x=x,d={0xa8:128,0x99:0x5a},bits={0:mode});assert v.run(0x0c69)[0]=='ret'
        assert v.writes==[(0x3508,7),(0x3480,a),(0x347f,b),(0x347e,c),(0x3483,h),(0x3482,m),(0x3481,l),(0x341c,m),(0x341d,l),(0x342a,0),(0x342b,0),(0x342a,0x48),(0x342b,0xea)] and v.get(0x41)==5 and v.get(0x46)==5
        v.x=Ready(v.x,delay);v.writes.clear();v.reads.clear();assert v.run(0x0c69)[0]=='ret'
        port=0x5040 if mode else 0x0100
        expected=[(0x3508,8),(0x716d,255),(0x7140,4),(0x714c,1),(0x7162,0),(0x7161,0x58 if mode else 0x11),(0x7160,0),(port,l),(port+1,m),(port+2,h),(port+3,0),(0x5051 if mode else 0x007a,0x15 if mode else 0x80),(0x7163,h),(0x7167,m),(0x7166,l),(0x714a,h),(0x7149,m),(0x7148,l),(0x7140,3),(0x7140,a),(0x7140,b),(0x7140,c),(0x7142,0x11),(0x714c,1)]
        assert v.writes==expected,(v.writes,expected)
        assert v.x.starts==2 and v.x.polls==2*(delay+1) and v.get(0x46)==4 and v.get(0xa8)==128 and v.get(0x99)==0x5a and not v.stack
        counts['staged_backup']+=1
    for seed,mode in itertools.product(range(256),(0,1)):
        x={0x3508:6,0x35ea:0xfa,0x35e7:seed,0x35e8:seed^255,0x35e9:seed^0xaa}
        v=VM(w,x=x,bits={0:mode});assert v.run(0x0c69)[0]=='ret'
        assert v.get(0x41)==5 and v.get(0x46)==4 and v.x[0x3508]==7 and all(v.x[a]==0 for a in (0x3483,0x3482,0x3481,0x341c,0x341d))
        v.writes.clear();assert v.run(0x0c69)[0]=='ret' and v.writes==[(0x3508,8)];counts['zero_length']+=1
    for mode in (0,1):
        v=VM(w,x={0x3508:7,0x3481:1},bits={0:mode})
        try:v.run(0x0c69,limit=500)
        except ValueError as e:assert str(e) in ('limit dede','limit dee1','limit dee2')
        else:raise AssertionError('unexpected progress')
        assert v.x[0x714c]==1 and v.x[0x7140]==4;counts['nonprogress']+=1
    # Another DF branch changes a configuration variable; read-name is not a guarantee.
    for k in range(256):
        v=VM(w,x={0x3508:1,0x35ea:0xfc,0x35e0:k,0x4ff9:k^255});assert v.run(0x0c69)[0]=='ret' and v.writes==[(0x3508,2),(0x4ff9,k)];counts['configuration']+=1
    assert sha(mp.read_bytes())=='50428e2cee33d85631c396e195954e18915a13be0028ad37327eaa78907a9bea'
    with zipfile.ZipFile(mp) as z,tempfile.TemporaryDirectory() as td:
        assert z.testzip() is None;b=z.read('JMFWUpdateDll.dll');assert sha(b)=='1d63cc6b5495799f19e579b69f690df4864258fda38e6bc1c73ddbe5fe6daccc'
        dll=Path(td)/'vendor.dll';dll.write_bytes(b);pe=subprocess.check_output(['objdump','-p',str(dll)],text=True)
        assert re.search(r'\+base\[\s*8\]\s+0000a490 Export RVA',pe) and re.search(r'\+base\[\s*8\].*JM_AllFlashBackup',pe)
        def ins(a,t):
            d=subprocess.check_output(['objdump','-d','-Mintel',f'--start-address={a:#x}',f'--stop-address={a+15:#x}',str(dll)],text=True)
            assert re.search(f'{a:x}:'+r'[^\n]*'+re.escape(t),d),(hex(a),t)
        for a,t in [(0x1000a50e,'0x1000a3e0'),(0x1000a441,'0x1001e3c0'),(0x1000a436,'0x8000'),(0x1000a44d,'0x8000'),(0x1001e44d,'0xdf'),(0x1001e452,'0x10'),(0x1001e457,'0xfa'),(0x1001e45c,'0x1001e050'),(0x1000a41a,'0x10005640'),(0x1000565c,'0xd'),(0x10005661,'0x12')]:ins(a,t)
    return {'baseline_sha256':BASE,'cases':counts,'total':sum(counts.values()),'scope':'offline original DF flash backup setup, explicit scheduler, synthetic ready bits, host static disassembly; no physical SPI or USB','host_backup_chunk_bytes':32768,'physical_spi':'NOT RUN','live_allowed':False}
if __name__=='__main__':
    p=argparse.ArgumentParser();[p.add_argument(n,type=Path) for n in ('root','backup','mp','output')];a=p.parse_args();r=run(a.root,a.backup,a.mp);a.output.write_text(json.dumps(r,sort_keys=True,indent=2)+'\n');print(r)
