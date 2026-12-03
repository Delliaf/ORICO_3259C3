"""Owner-local qualification preflight and fresh pinned dependency snapshot."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
LOCK_BLOB = 'a1d34ecbe61f25ecf9b398ad45ab9145906281d3'
RESTORE_BLOB = 'af43611ddfb94d0e8535de94993e0c2db729f8de'
BASELINE = '6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f'


def require(ok, message):
    if not ok:
        raise ValueError(message)


def owner_local(env=None):
    env = os.environ if env is None else env
    require(not (env.get('GITHUB_ACTIONS', '').lower() == 'true' or env.get('GITHUB_RUN_ID')),
            'owner-local inputs forbidden in GitHub Actions; use source-only commands')


def blob(data):
    return hashlib.sha1(b'blob '+str(len(data)).encode()+b'\0'+data).hexdigest()


def read_pinned(path, expected):
    data = path.read_bytes()
    require(blob(data) == expected, 'source pin mismatch: '+path.name)
    return data


def lock_data(here=HERE):
    read_pinned(here/'experiments/restore_env.py', RESTORE_BLOB)
    data = read_pinned(here/'experiments/dependency-lock.json', LOCK_BLOB)
    lock = json.loads(data)
    require(len(lock['sources']) == 250 and len(lock['packages']) == 3, 'dependency count')
    return lock


def verify_cache(cache, lock):
    """Verify expected regular files only; never execute the existing extracted tree."""
    cache = cache.resolve()
    require(cache.is_dir(), 'dependency cache missing')
    seen = set()
    for row in lock['sources']+lock['packages']:
        rel = Path(row['path'])
        require(not rel.is_absolute() and '..' not in rel.parts and rel not in seen,
                'invalid or duplicate cache path')
        seen.add(rel)
        path = cache/rel
        require(path.resolve() == path and path.is_file(), 'missing or redirected dependency: '+row['path'])
        data = path.read_bytes()
        actual = blob(data) if 'sha' in row else hashlib.sha256(data).hexdigest()
        require(actual == row.get('sha', row.get('sha256')), 'dependency hash mismatch: '+row['path'])
    return {'verified_sources':len(lock['sources']), 'verified_packages':len(lock['packages']),
            'existing_extracted_toolchain_trusted':False, 'compiler_executed':False}


def preflight(cache):
    return {**verify_cache(cache, lock_data()), 'lock_blob':LOCK_BLOB, 'restore_blob':RESTORE_BLOB,
            'release_approved':False, 'hardware_validated':False}


def child_env():
    env = {k:v for k,v in os.environ.items() if not k.startswith(('PYTHON','ORICO_')) and k != 'SDCC_HOME'}
    env.update(PYTHONNOUSERSITE='1', PYTHONDONTWRITEBYTECODE='1')
    return env


def run_full(command_factory, name, baseline, cache):
    """Restore from pinned cache into a fresh temp root, then use a fixed raw input.
    Not a hostile-code sandbox; trusted host and checkout remain prerequisites.
    """
    owner_local()
    require(hashlib.sha256(baseline).hexdigest()==BASELINE and len(baseline)==0x80000, 'qualification baseline mismatch')
    preflight(cache)
    env = child_env()
    with tempfile.TemporaryDirectory(prefix='w08-qualify-') as td:
        root = Path(td).resolve()
        require(not root.is_relative_to(ROOT), 'qualification temp directory must be outside source tree')
        restored = root/'environment'
        # Existing restore helper rechecks every source/package hash before extraction.
        restore = subprocess.run([sys.executable,'-B',str(HERE/'experiments/restore_env.py'),str(restored),
                                  '--cache',str(cache.resolve())],env=env,capture_output=True,text=True)
        require(restore.returncode==0, 'pinned environment restore failed: '+restore.stderr.strip()[-1000:])
        result = json.loads(restore.stdout)
        require(result['verified_sources']==250 and result['verified_packages']==3 and result['original_downloaded'] is False,
                'restore result incomplete')
        raw = root/'baseline.bin'
        with raw.open('xb') as f:
            f.write(baseline)
        raw.chmod(0o600)
        require(raw.read_bytes()==baseline, 'qualification input readback mismatch')
        return subprocess.run(command_factory(name,raw,restored),env=env,capture_output=True,text=True)
