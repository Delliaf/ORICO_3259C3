#!/usr/bin/env python3
"""Build a source-only W08 dependency cache from exact Git blobs/public packages.

No original input, image output or shared installation. Fetch is explicit.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import urllib.request
import qualification_guard as guard

HERE=Path(__file__).resolve().parent
ROOT=HERE.parent
MAX_SOURCE=4*1024*1024
MAX_PACKAGE=32*1024*1024


def require(ok,message):
    if not ok: raise ValueError(message)


def read_limited(path,limit):
    with path.open('rb') as f: data=f.read(limit+1)
    require(len(data)<=limit,'oversized input: '+path.name)
    return data


def download(url,limit):
    with urllib.request.urlopen(url,timeout=60) as f: data=f.read(limit+1)
    require(len(data)<=limit,'oversized download')
    return data


def prepare(dest,source_cache=None,package_cache=None,fetch=False):
    lock=guard.lock_data()
    dest=dest.resolve()
    require(not dest.is_relative_to(ROOT) and dest.parent.is_dir() and not dest.exists(),
            'destination must be new, outside source tree')
    # The lock itself is exact Git bytes; additionally enforce safe relative paths.
    names=set()
    for row in lock['sources']+lock['packages']:
        rel=Path(row['path'])
        require(not rel.is_absolute() and '..' not in rel.parts and rel not in names,
                'invalid or duplicate lock path')
        names.add(rel)
    stage=Path(tempfile.mkdtemp(prefix='w08-cache-',dir=dest.parent))
    try:
        by_digest={}
        counts={'git':0,'source_cache':0,'source_download':0,'package_cache':0,'package_download':0}
        for row in lock['sources']:
            sha=row['sha'];rel=Path(row['path'])
            if sha not in by_digest:
                got=subprocess.run(['git','-C',str(ROOT),'cat-file','blob',sha],capture_output=True,timeout=20)
                if got.returncode==0:
                    data=got.stdout;counts['git']+=1
                elif source_cache is not None and (source_cache/rel).is_file():
                    data=read_limited(source_cache/rel,MAX_SOURCE);counts['source_cache']+=1
                else:
                    require(fetch,'missing source '+row['path']+'; supply --source-cache or --fetch-missing')
                    data=download(row['url'],MAX_SOURCE);counts['source_download']+=1
                require(len(data)<=MAX_SOURCE and guard.blob(data)==sha,'source pin mismatch: '+row['path'])
                by_digest[sha]=data
            path=stage/rel;path.parent.mkdir(parents=True,exist_ok=True);path.write_bytes(by_digest[sha])
        for row in lock['packages']:
            rel=Path(row['path'])
            candidates=[]
            if package_cache is not None: candidates.append(package_cache/rel.name)
            if source_cache is not None: candidates.append(source_cache/rel)
            found=next((x for x in candidates if x.is_file()),None)
            if found is None:
                require(fetch,'missing package '+rel.name+'; supply --package-cache or --fetch-missing')
                data=download(row['url'],MAX_PACKAGE);counts['package_download']+=1
            else:
                data=read_limited(found,MAX_PACKAGE);counts['package_cache']+=1
            require(hashlib.sha256(data).hexdigest()==row['sha256'],'package pin mismatch: '+rel.name)
            path=stage/rel;path.parent.mkdir(parents=True,exist_ok=True);path.write_bytes(data)
        verified=guard.verify_cache(stage,lock)
        # Exclusive destination allocation; only rename our new empty placeholder.
        dest.mkdir(mode=0o700,exist_ok=False)
        try:
            # Move only our generated children; no existing destination data touched.
            for child in stage.iterdir(): child.rename(dest/child.name)
        except BaseException:
            shutil.rmtree(dest)
            raise
        return {**verified,'source_objects':len(by_digest),'origins':counts,'original_input_used':False,
                'lock_blob':guard.LOCK_BLOB,'release_approved':False,'hardware_validated':False}
    finally:
        shutil.rmtree(stage)


def main(argv=None):
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument('destination',type=Path)
    ap.add_argument('--source-cache',type=Path,help='existing cache/environment root')
    ap.add_argument('--package-cache',type=Path,help='directory containing pinned .deb files')
    ap.add_argument('--fetch-missing',action='store_true',help='allow only pinned source/package URLs')
    a=ap.parse_args(argv)
    try:
        print(json.dumps(prepare(a.destination,a.source_cache,a.package_cache,a.fetch_missing),sort_keys=True,indent=2))
    except (OSError,ValueError,TypeError,KeyError,subprocess.SubprocessError) as e:
        print('FAIL: '+str(e),file=sys.stderr);return 1
    return 0


if __name__=='__main__':sys.exit(main())
