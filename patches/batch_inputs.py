#!/usr/bin/env python3
"""Offline pinned Classic manifest preparation and source-only batch preflight."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import registered_build as reg
import qualification_guard as guard

LIMIT=65536

def require(ok,msg):
    if not ok: raise ValueError(msg)

def canonical(obj):
    return (json.dumps(obj,sort_keys=True,indent=2,allow_nan=False)+'\n').encode()

def locks(origin):
    require(origin in ('historical-digest-recovery','external-verified-bytes'),'module origin')
    bundle=reg.p.recovered_bundle()
    reg.p.transfer.verify_bundle(bundle)
    return {'classic_manifest_commit':reg.W05_COMMIT,
            'classic_manifests':{name:{'filename':row[0],'git_blob':row[1]} for name,row in sorted(reg.W05.items())},
            'module_bundle_origin':origin,
            'module_bundle_canonical_sha256':hashlib.sha256(canonical(bundle)).hexdigest(),
            'module_source_commit':reg.p.transfer.PIN,
            'modules':{row['name']:{'sha256':row['sha256'],'reserved_size':row['reserved_size'],
                                   'linked_size':row['linked_size']} for row in bundle['modules']},
            'code_evidence_blob':reg.evidence.BLOB,
            'fresh_compilation_proven':False,'packed_image_qualification':'not-run'}

def preflight(directory,bundle_path=None):
    reg.p.verify_tools()
    reg.p.transfer.verify_sources()
    reg.catalog()
    require(directory.is_dir(),'pinned W05 manifest directory missing')
    for name in reg.W05:
        reg.load_manifest(name,directory)
    origin='external-verified-bytes' if bundle_path is not None else 'historical-digest-recovery'
    result=locks(origin)
    if bundle_path is not None:
        bundle=reg.p.transfer.read_bundle(bundle_path)
        reg.p.transfer.verify_bundle(bundle)
        require(hashlib.sha256(canonical(bundle)).hexdigest()==result['module_bundle_canonical_sha256'],
                'module bundle identity mismatch')
    return result

def git_blob(digest):
    cmd=['git','-C',str(reg.ROOT),'cat-file']
    size=subprocess.run([*cmd,'-s',digest],check=True,capture_output=True,timeout=15,text=True).stdout.strip()
    require(size.isdecimal() and 0<int(size)<=LIMIT,'missing or oversized Git manifest')
    data=subprocess.run([*cmd,'blob',digest],check=True,capture_output=True,timeout=15).stdout
    require(len(data)==int(size) and guard.blob(data)==digest,'Git manifest pin mismatch')
    return data

def prepare(directory):
    dest=reg.destination(directory)
    content={row[0]:git_blob(row[1]) for row in reg.W05.values()}
    dest.mkdir(mode=0o700,exist_ok=False)
    created=[]
    try:
        for name,data in sorted(content.items()):
            path=dest/name
            reg.write_file(path,data)
            created.append(path)
        result=preflight(dest)
    except BaseException:
        for path in reversed(created):path.unlink(missing_ok=True)
        dest.rmdir()
        raise
    return result

def main(argv=None):
    ap=argparse.ArgumentParser(description=__doc__)
    sub=ap.add_subparsers(dest='command',required=True)
    p=sub.add_parser('prepare-manifests',help='copy only five exact pinned local Git blobs; no network')
    p.add_argument('destination',type=Path)
    p=sub.add_parser('batch-preflight',help='validate exact source-only dependencies; no original input')
    p.add_argument('--manifest-dir',required=True,type=Path)
    p.add_argument('--bundle',type=Path)
    a=ap.parse_args(argv)
    try:
        lock=prepare(a.destination) if a.command=='prepare-manifests' else preflight(a.manifest_dir,a.bundle)
        print(json.dumps({'dependency_preflight_passed':True,'inputs_lock':lock,'original_input_used':False,
                          'release_approved':False,'hardware_validated':False,'execution_attested':False},
                         sort_keys=True,indent=2))
    except (OSError,ValueError,TypeError,KeyError,RuntimeError,subprocess.SubprocessError) as e:
        print('FAIL: '+str(e),file=sys.stderr);return 1
    return 0
if __name__=='__main__':sys.exit(main())
