#!/usr/bin/env python3
"""Offline original W2 CDB staging witness. No hardware I/O."""
import argparse, hashlib, json, sys
from pathlib import Path
BASE='6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f'
def run(root,backup,trial):
    for sub in ('phase2','phase10','research/tools'):sys.path.insert(0,str(root/sub))
    sys.path.insert(0,str(trial))
    from audit import load
    from vm_w1 import VM
    import extended_fields as e
    raw=load(backup);assert hashlib.sha256(raw).hexdigest()==BASE
    w=raw[0x10000:0x1df65];assert w==raw[0x30000:0x3df65]
    result={'correct_fa':0,'old_fa':0,'old_nonzero_address_lost':0,'fd_read_cases':0}
    for name,(addr,n) in e.FLASH_FIELDS.items():
        cdb,_=e.command(name)
        old=b'\xdf\x10'+n.to_bytes(3,'big')+addr.to_bytes(3,'big')+bytes(3)+b'\xfa'
        for kind,c in [('correct_fa',cdb),('old_fa',old)]:
            v=VM(w,x={0x35df+i:b for i,b in enumerate(c)},d={0x86:0,0xa8:0x80})
            assert v.run(0x0edc,stop=0x0f0c)==('stop',0x0f0c)
            assert v.run(0xcb31)==('ret',0xcb49)
            expected=addr if kind=='correct_fa' else 0
            assert bytes(b for a,b in v.writes if a==0x7140)==expected.to_bytes(3,'big')
            assert v.run(0xc252)==('ret',0xc27c)
            assert bytes(v.x[a] for a in (0x714a,0x7149,0x7148))==n.to_bytes(3,'big')
            result[kind]+=1
            if kind=='old_fa' and addr:result['old_nonzero_address_lost']+=1
    for name,(addr,n) in e.MMIO_FIELDS.items():
        cdb,_=e.command(name)
        for seed in range(256):
            values=bytes((seed+i)&255 for i in range(n))
            x={0x35df+i:b for i,b in enumerate(cdb)};x.update({addr+i:b for i,b in enumerate(values)})
            v=VM(w,x=x,d={0x86:0,0xa8:0x95,0x99:0x5a})
            assert v.run(0x0ce9)==('ret',0x0d4a)
            assert bytes(v.x[0x3a00+i] for i in range(n))==values
            assert bytes(v.x[a] for a in (0x341c,0x341d))==n.to_bytes(2,'big')
            assert v.get(0x99)==0x5a and v.get(0xa8)==0x95
            assert [a for a in v.reads if addr<=a<addr+n]==list(range(addr,addr+n))
            result['fd_read_cases']+=1
    return {'baseline_sha256':BASE,'cases':result,'scope':'original local FA field staging/CB31/C252 and FD read body; synthetic XDATA, no physical peripheral model'}
if __name__=='__main__':
    p=argparse.ArgumentParser();[p.add_argument(k,type=Path) for k in ('root','backup','trial')];a=p.parse_args();print(json.dumps(run(a.root,a.backup,a.trial),sort_keys=True,indent=2))
