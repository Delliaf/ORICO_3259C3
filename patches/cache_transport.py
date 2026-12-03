#!/usr/bin/env python3
"""Deterministic source-only dependency-cache transport. Never accept SPI inputs."""
import argparse
import hashlib
import json
from pathlib import Path
import shutil
import stat
import sys
import tempfile
import zipfile
import qualification_guard as guard

HERE=Path(__file__).resolve().parent
ROOT=HERE.parent
MAX_SOURCE=4*1024*1024
MAX_PACKAGE=32*1024*1024
MAX_TOTAL=64*1024*1024
MANIFEST='cache-manifest.json'


def require(ok,msg):
    if not ok: raise ValueError(msg)


def spec():
    lock=guard.lock_data()
    rows={}
    for row in lock['sources']+lock['packages']:
        name=row['path'];path=Path(name)
        require(not path.is_absolute() and '..' not in path.parts and '\\' not in name
                and path.as_posix()==name and name not in rows and name!=MANIFEST,'invalid lock path')
        rows[name]=row
    return lock,rows


def verify_bytes(name,row,data):
    if 'sha' in row:
        require(len(data)<=MAX_SOURCE and guard.blob(data)==row['sha'],'source pin mismatch: '+name)
    else:
        require(len(data)<=MAX_PACKAGE and hashlib.sha256(data).hexdigest()==row['sha256'],'package pin mismatch: '+name)


def manifest(rows):
    return {'schema':1,'kind':'w08-source-only-dependency-cache',
            'lock_blob':guard.LOCK_BLOB,'restore_blob':guard.RESTORE_BLOB,
            'entries':[{'path':name,**({'git_blob':row['sha']} if 'sha' in row else {'sha256':row['sha256']})}
                       for name,row in sorted(rows.items())],
            'original_input_used':False,'release_approved':False,'hardware_validated':False}


def manifest_bytes(rows):
    return (json.dumps(manifest(rows),sort_keys=True,indent=2)+'\n').encode()


def destination(path):
    dest=path.resolve()
    require(not dest.is_relative_to(ROOT) and dest.parent.is_dir() and not dest.exists(),'destination must be new and outside source tree')
    return dest


def zip_entry(name):
    z=zipfile.ZipInfo(name,date_time=(1980,1,1,0,0,0))
    z.create_system=3
    z.external_attr=(stat.S_IFREG|0o600)<<16
    z.compress_type=zipfile.ZIP_DEFLATED
    return z


def pack(cache,dest):
    lock,rows=spec()
    cache=cache.resolve()
    dest=destination(dest)
    guard.verify_cache(cache,lock)
    total=0
    with tempfile.TemporaryDirectory(prefix='w08-cache-export-',dir=dest.parent) as temp:
        stage=Path(temp)/'cache.zip'
        with zipfile.ZipFile(stage,'x',compression=zipfile.ZIP_DEFLATED,compresslevel=9,allowZip64=False) as z:
            z.writestr(zip_entry(MANIFEST),manifest_bytes(rows),compresslevel=9)
            for name,row in sorted(rows.items()):
                path=cache/name
                require(path.resolve()==path and path.is_file(),'redirected cache file: '+name)
                limit=MAX_SOURCE if 'sha' in row else MAX_PACKAGE
                with path.open('rb') as f: data=f.read(limit+1)
                verify_bytes(name,row,data)
                total+=len(data);require(total<=MAX_TOTAL,'cache payload limit')
                z.writestr(zip_entry(name),data,compresslevel=9)
        report=inspect(stage)
        # Exclusive final file creation, no replacement of existing output.
        f=dest.open('xb')
        try:
            with f,stage.open('rb') as src: shutil.copyfileobj(src,f)
            require(hashlib.sha256(dest.read_bytes()).hexdigest()==report['archive_sha256'],'archive readback mismatch')
        except BaseException:
            dest.unlink(missing_ok=True)
            raise
    return report


def checked_members(z,rows):
    infos=z.infolist()
    require(len(infos)==len(rows)+1 and len({i.filename for i in infos})==len(infos),'archive member count/duplicates')
    require({i.filename for i in infos}==set(rows)|{MANIFEST},'archive unexpected or missing member')
    total=0
    for i in infos:
        limit=MAX_SOURCE if i.filename==MANIFEST or 'sha' in rows[i.filename] else MAX_PACKAGE
        mode=i.external_attr>>16
        require(not i.is_dir() and stat.S_ISREG(mode) and not (i.flag_bits&1)
                and i.compress_type in (zipfile.ZIP_STORED,zipfile.ZIP_DEFLATED)
                and i.file_size<=limit,'invalid member: '+i.filename)
        total+=i.file_size
        require(total<=MAX_TOTAL,'archive payload limit')
    require(z.read(MANIFEST)==manifest_bytes(rows),'archive manifest mismatch')


def inspect(archive,stage=None):
    lock,rows=spec()
    require(archive.is_file() and archive.stat().st_size<=MAX_TOTAL,'archive missing/oversized')
    # Read once so the content checked is the content extracted and hashed.
    raw=archive.read_bytes()
    require(len(raw)<=MAX_TOTAL,'archive size limit')
    import io
    with zipfile.ZipFile(io.BytesIO(raw)) as z:
        checked_members(z,rows)
        for name,row in sorted(rows.items()):
            data=z.read(name)
            verify_bytes(name,row,data)
            if stage is not None:
                target=stage/name
                target.parent.mkdir(parents=True,exist_ok=True)
                with target.open('xb') as f:f.write(data)
    if stage is not None:guard.verify_cache(stage,lock)
    return {'schema':1,'archive_sha256':hashlib.sha256(raw).hexdigest(),'archive_size':len(raw),
            'verified_sources':len(lock['sources']),'verified_packages':len(lock['packages']),
            'lock_blob':guard.LOCK_BLOB,'original_input_used':False,'compiler_executed':False,
            'hardware_validated':False,'release_approved':False}


def unpack(archive,dest):
    dest=destination(dest)
    stage=Path(tempfile.mkdtemp(prefix='w08-cache-import-',dir=dest.parent))
    try:
        report=inspect(archive,stage)
        dest.mkdir(mode=0o700,exist_ok=False)
        try:
            for child in stage.iterdir():child.rename(dest/child.name)
        except BaseException:
            shutil.rmtree(dest)
            raise
        return report
    finally:
        shutil.rmtree(stage)


def main(argv=None):
    ap=argparse.ArgumentParser(description=__doc__)
    sub=ap.add_subparsers(dest='command',required=True)
    for name in ('export','import','verify'):
        c=sub.add_parser(name);c.add_argument('input',type=Path)
        if name!='verify':c.add_argument('destination',type=Path)
    a=ap.parse_args(argv)
    try:
        report=pack(a.input,a.destination) if a.command=='export' else unpack(a.input,a.destination) if a.command=='import' else inspect(a.input)
        print(json.dumps(report,sort_keys=True,indent=2))
    except (OSError,ValueError,TypeError,KeyError,RuntimeError,zipfile.BadZipFile) as e:
        print('FAIL: '+str(e),file=sys.stderr);return 1
    return 0

if __name__=='__main__':sys.exit(main())
