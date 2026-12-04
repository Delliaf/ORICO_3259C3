#!/usr/bin/env python3
"""Actual portable-cache regression on a verified source-only dependency cache."""
import argparse
import hashlib
import json
from pathlib import Path
import tempfile
import warnings
import zipfile
import cache_transport as c

def require(ok,msg):
    if not ok: raise ValueError(msg)

def check(cache,scratch):
    with tempfile.TemporaryDirectory(prefix='w08-transport-test-',dir=scratch) as name:
        td=Path(name)
        a=td/'one.zip';b=td/'two.zip'
        first=c.pack(cache,a);second=c.pack(cache,b)
        require(first==second and a.read_bytes()==b.read_bytes(),'nondeterministic export')
        imported=td/'imported'
        require(c.unpack(a,imported)==first,'import report mismatch')
        lock,rows=c.spec()
        require(c.guard.verify_cache(imported,lock)['verified_sources']==250,'import cache mismatch')
        require(c.inspect(a)==first,'standalone verification mismatch')
        negatives=[]
        with zipfile.ZipFile(a) as z:
            members={i.filename:z.read(i) for i in z.infolist()}
        target=next(iter(sorted(rows)))
        package=next(n for n,r in sorted(rows.items()) if 'sha256' in r)
        for label in ('altered-source','altered-package','missing','extra','duplicate','manifest','symlink','traversal'):
            path=td/(label+'.zip')
            with zipfile.ZipFile(path,'x',compression=zipfile.ZIP_DEFLATED) as z:
                for n,data in members.items():
                    if label=='missing' and n==target:continue
                    if label=='altered-source' and n==target:data=bytes([data[0]^1])+data[1:]
                    if label=='altered-package' and n==package:data=bytes([data[0]^1])+data[1:]
                    if label=='manifest' and n==c.MANIFEST:data=b'{}'
                    if label=='traversal' and n==target:n='../outside'
                    info=c.zip_entry(n)
                    if label=='symlink' and n==target:info.external_attr=0o120777<<16
                    z.writestr(info,data)
                if label=='extra':z.writestr(c.zip_entry('unexpected.txt'),b'synthetic')
                if label=='duplicate':
                    with warnings.catch_warnings():
                        warnings.simplefilter('ignore',UserWarning);z.writestr(c.zip_entry(target),members[target])
            dest=td/('import-'+label)
            try:c.unpack(path,dest)
            except ValueError as exc:
                require(not dest.exists() and not list(td.glob('w08-cache-import-*')),'partial import survived')
                negatives.append({'case':label,'rejected':True,'reason':str(exc)})
            else:raise ValueError('mutation escaped: '+label)
        for label,call in (('existing-export',lambda:c.pack(cache,a)),('existing-import',lambda:c.unpack(a,imported))):
            try:call()
            except ValueError as exc:negatives.append({'case':label,'rejected':True,'reason':str(exc)})
            else:raise ValueError('existing destination overwritten')
        require(c.inspect(a)==first,'reference archive modified')
        return {'schema':1,'deterministic_same_host':True,'verified_roundtrip':first,
                'negative_controls':negatives,'original_input_used':False,'release_approved':False,'hardware_validated':False}

if __name__=='__main__':
    ap=argparse.ArgumentParser(description=__doc__);ap.add_argument('cache',type=Path);ap.add_argument('scratch',type=Path);a=ap.parse_args()
    print(json.dumps(check(a.cache,a.scratch),sort_keys=True,indent=2))
