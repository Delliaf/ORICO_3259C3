"""Exact historical source inventory for offline report-only qualification.

Trusted checkout/host required. This is reproducibility and accidental-drift
protection, not an adversarial execution sandbox or release attestation.
"""
import hashlib
import json
from pathlib import Path, PurePosixPath

ROOT=Path(__file__).resolve().parents[1]
REL='patches/historical-source-lock.json'
LOCK_BLOB='bf1a6b5cee6c43856fc49110c4ef99b218686847'
LOCK_SHA='ddb37e7b47f29d3c0d45b825c422e37eeba5756bd0741384297f3713be76f310'
SOURCE_COMMIT='981c6cbc454f03fcb9bb526ab9ed8182e044f0b5'
COUNT=86
TOTAL=489712
MAX_FILE=2*1024*1024
ENTRY_POINTS=('patches/experiments/restore_env.py','patches/experiments/qualify.py',
              'patches/experiments/cross_complete.py')

def require(ok,msg):
    if not ok: raise ValueError(msg)

def blob(data):
    return hashlib.sha1(b'blob '+str(len(data)).encode()+b'\0'+data).hexdigest()

def sha(data):
    return hashlib.sha256(data).hexdigest()

def bounded(root,name,limit):
    path=root/name
    require(path.is_file() and path.resolve()==path and path.stat().st_size<=limit,
            'historical source missing/redirected/oversized: '+name)
    with path.open('rb') as f:data=f.read(limit+1)
    require(len(data)<=limit,'historical source size limit: '+name)
    return data

def lock(root=ROOT):
    data=bounded(root.resolve(),REL,MAX_FILE)
    require(blob(data)==LOCK_BLOB and sha(data)==LOCK_SHA,'historical source lock mismatch')
    doc=json.loads(data)
    require(doc['schema']==1 and doc['kind']=='historical-qualifier-source-snapshot'
            and doc['source_commit']==SOURCE_COMMIT and len(doc['files'])==COUNT,'historical inventory identity')
    seen=set()
    for row in doc['files']:
        name=row['path'];p=PurePosixPath(name)
        require(not p.is_absolute() and '..' not in p.parts and '\\' not in name
                and p.as_posix()==name and p.parts[0]=='patches' and name not in seen,
                'historical inventory path')
        require(type(row['size']) is int and 0<row['size']<=MAX_FILE,'historical inventory size')
        seen.add(name)
    require(set(ENTRY_POINTS)<=seen and sum(x['size'] for x in doc['files'])==TOTAL,'historical inventory completeness')
    return doc['files']

def capture(root=ROOT):
    root=root.resolve();rows=lock(root);files={}
    for row in rows:
        name=row['path'];data=bounded(root,name,row['size'])
        require(len(data)==row['size'] and sha(data)==row['sha256'] and blob(data)==row['git_blob'],
                'historical source pin mismatch: '+name)
        files[name]=data
    return files

def summary():
    return {'source_commit':SOURCE_COMMIT,'source_lock_blob':LOCK_BLOB,'source_lock_sha256':LOCK_SHA,
            'verified_source_files':COUNT,'verified_source_bytes':TOTAL,'scope':'historical source identity only',
            'execution_attested':False,'release_approved':False}

def stage(destination,files):
    destination=destination.resolve()
    require(not destination.exists() and destination.parent.is_dir(),'historical snapshot destination must be new')
    require(len(files)==COUNT and sum(map(len,files.values()))==TOTAL,'historical snapshot file count')
    destination.mkdir(mode=0o700)
    for name,data in sorted(files.items()):
        p=destination/name;p.parent.mkdir(parents=True,exist_ok=True)
        with p.open('xb') as f:f.write(data)
        p.chmod(0o600)
    verify(destination,files)
    return destination

def verify(destination,files):
    destination=destination.resolve()
    actual=set()
    for p in destination.rglob('*'):
        require(not p.is_symlink(),'redirected historical snapshot member')
        if p.is_file():actual.add(p.relative_to(destination).as_posix())
        else:require(p.is_dir(),'nonregular historical snapshot member')
    require(actual==set(files),'historical snapshot inventory changed')
    for name,data in files.items():
        require(bounded(destination,name,len(data))==data,'historical snapshot readback mismatch: '+name)
    return summary()

def command_path(argv,destination,source_root=ROOT):
    # Only the two historical report-only CLI entry points are selectable.
    require(len(argv)>=4 and argv[2] in tuple(str(source_root/p) for p in ENTRY_POINTS[1:]),
            'historical qualifier entry point mismatch')
    out=list(argv);out[2]=str(destination/Path(argv[2]).relative_to(source_root))
    return out
