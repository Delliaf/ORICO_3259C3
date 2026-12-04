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
AUDIT_REVIEW_COMMIT = 'd86e4365ce8b4a7714d7d32d870fe25380fc8e3c'
AUDIT_REVIEW_PINS = {
    'docs/audit/reviews/AUD-TASK-17-001-03.json':'386597a71f3e66b7d45fc45d8312b480b6e31ea1',
    'docs/audit/reviews/AUD-TASK-17-002-02-rev2.json':'6a9f991e3357cc4c8e136b946d06357e2ed9a4da',
}
F03_BLOCKER = 'BLK-AUD-TASK-17-001-03-01'
F05_PACKED = ('BLK-AUD-TASK-17-002-02-01','BLK-AUD-TASK-17-002-02-03')
F05_PROTOTYPE = 'BLK-AUD-TASK-17-002-02-02'


def formal_blockers(profile):
    # Explicit known affected/dependent variants, not a finding of failure for
    # every untested historical profile. Detached v2 is not a registered profile.
    ids = list(F05_PACKED) if profile in ('classic-exp05','hybrid-exp05','joint-exp05','classic-e2') else []
    if profile in ('classic-exp05','hybrid-exp05','joint-exp05'): ids.append(F03_BLOCKER)
    return ids


def require_export(profile):
    # Conservative common CLI hold while formal blockers remain open.
    # No cached historical test result or arbitrary report can lift this hold.
    require(profile == 'original-reference',
            'modified image export blocked pending formal F03/F05 review; report-only research remains available')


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
    import historical_snapshot as historical
    preflight(cache)
    source_files = historical.capture()
    env = child_env()
    with tempfile.TemporaryDirectory(prefix='w08-qualify-') as td:
        root = Path(td).resolve()
        require(not root.is_relative_to(ROOT), 'qualification temp directory must be outside source tree')
        sources = historical.stage(root/'sources',source_files)
        restored = root/'environment'
        # Existing restore helper rechecks every source/package hash before extraction.
        restore = subprocess.run([sys.executable,'-B',str(sources/'patches/experiments/restore_env.py'),str(restored),
                                  '--cache',str(cache.resolve())],env=env,cwd=sources,capture_output=True,text=True)
        require(restore.returncode==0, 'pinned environment restore failed: '+restore.stderr.strip()[-1000:])
        result = json.loads(restore.stdout)
        require(result['verified_sources']==250 and result['verified_packages']==3 and result['original_downloaded'] is False,
                'restore result incomplete')
        raw = root/'baseline.bin'
        with raw.open('xb') as f:
            f.write(baseline)
        raw.chmod(0o600)
        require(raw.read_bytes()==baseline, 'qualification input readback mismatch')
        command = historical.command_path(command_factory(name,raw,restored),sources)
        run = subprocess.run(command,env=env,cwd=sources,capture_output=True,text=True)
        run.historical_source_snapshot = historical.verify(sources,source_files)
        return run
