#!/usr/bin/env python3
"""Deterministic batch-only source kit; never contains an owner image or tools."""
import argparse
import hashlib
import io
import json
from pathlib import Path
import sys
import tarfile
import tempfile
import batch_inputs as inputs
import registered_build as reg
import qualification_guard as guard

LIMIT=4*1024*1024
PINS='SOURCE_PINS.json'
RUNTIME={
    'patches/nas_build.py','patches/batch_build.py','patches/batch_inputs.py',
    'patches/registered_build.py','patches/baseline_input.py','patches/profile_evidence.py',
    'patches/qualification_guard.py','patches/native/owner_pack.py',
    'patches/test_registered_batch.py','patches/test_registered_build.py',
    reg.evidence.REL,
}

def require(ok,msg):
    if not ok: raise ValueError(msg)

def read_source(path):
    require(path.is_file() and path.resolve()==path and path.stat().st_size<=LIMIT,'missing/redirected/oversized source: '+path.name)
    with path.open('rb') as f:data=f.read(LIMIT+1)
    require(len(data)<=LIMIT,'source size limit')
    return data

def inventory(manifests):
    inputs.preflight(manifests)
    files=RUNTIME|set(reg.p.PINS)|set(reg.p.transfer.SOURCES)
    require(all(Path(n).suffix in ('.py','.c','.h','.json','.md') for n in files),'invalid source inventory')
    rows={n:read_source(reg.ROOT/n) for n in sorted(files)}
    for _,row in reg.W05.items():
        path=manifests.resolve()/row[0]
        data=read_source(path)
        require(guard.blob(data)==row[1],'manifest pin mismatch')
        rows['manifests/'+row[0]]=data
    pins={n:guard.blob(data) for n,data in rows.items()}
    rows[PINS]=(json.dumps(pins,sort_keys=True,indent=2)+'\n').encode()
    return rows

def verify(archive,rows):
    require(archive.is_file() and archive.stat().st_size<=LIMIT,'missing/oversized source kit')
    data=archive.read_bytes()
    require(len(data)<=LIMIT,'kit size limit')
    with tarfile.open(fileobj=io.BytesIO(data),mode='r:xz') as tar:
        seen=set()
        # Explicit expected names and exact bytes; no archive extraction.
        for i in tar:
            require(i.isfile() and i.name in rows and i.name not in seen and i.size==len(rows[i.name]),
                    'unexpected/duplicate/invalid kit member')
            seen.add(i.name)
            require(tar.extractfile(i).read()==rows[i.name],'kit member mismatch: '+i.name)
        require(seen==set(rows),'missing kit members')
    return {'kit_sha256':hashlib.sha256(data).hexdigest(),'size':len(data),
            'verified_source_files':len(rows)-1,'scope':'batch-only source kit, no original, no toolchain',
            'execution_attested':False,'original_input_used':False,'release_approved':False}

def export(path,rows):
    path=path.resolve()
    require(not path.is_relative_to(reg.ROOT) and path.parent.is_dir() and not path.exists(),'kit destination must be new and outside source tree')
    with tempfile.TemporaryDirectory(prefix='w08-batch-kit-',dir=path.parent) as name:
        stage=Path(name)/'kit.tar.xz'
        with stage.open('xb') as f,tarfile.open(fileobj=f,mode='w:xz',preset=9) as tar:
            for n,d in sorted(rows.items()):
                i=tarfile.TarInfo(n);i.size=len(d);i.mode=0o600;tar.addfile(i,io.BytesIO(d))
        report=verify(stage,rows)
        reg.write_file(path,stage.read_bytes())
        require(verify(path,rows)==report,'kit readback mismatch')
    return report

def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('command',choices=('export','verify'))
    p.add_argument('archive',type=Path);p.add_argument('--manifest-dir',type=Path,required=True)
    a=p.parse_args(argv)
    try:
        rows=inventory(a.manifest_dir)
        result=export(a.archive,rows) if a.command=='export' else verify(a.archive,rows)
        print(json.dumps(result,sort_keys=True,indent=2))
    except (OSError,ValueError,TypeError,KeyError,RuntimeError,tarfile.TarError) as e:
        print('FAIL: '+str(e),file=sys.stderr);return 1
    return 0
if __name__=='__main__':sys.exit(main())
