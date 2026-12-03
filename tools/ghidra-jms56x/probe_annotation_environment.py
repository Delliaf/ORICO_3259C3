#!/usr/bin/env python3
"""Opt-in source-only Ghidra API probe. Never accepts an original image."""
import argparse
import hashlib
import os
from pathlib import Path
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parent
PLAN = '75474b29eadc969e1524060d53506a8272c7e6a263a3367a134974c5bf839437'
IMPORTER = '7fddd6d6c8a147047add2727cb29af64b273e9ebf4b8507b4900ea6ee560289c'
PROFILE = '8051:BE:16:JMS56x-W2-alu-experimental'
IMPORT = 'REPORT: Import succeeded'
API = 'W2_SYNTHETIC_ANNOTATION_API_PASS commit=true rollback=true code_unchanged=true functions_unchanged=true'
GATE = 'W2_EVIDENCE_ANNOTATE_PASS'
REJECT = 'java.lang.Exception: original W2 identity'


def need(ok, reason):
    if not ok:
        raise ValueError(reason)


def validate_log(kind, status, log):
    need(IMPORT in log, 'missing import success: ' + kind)
    if kind == 'api':
        need(status == 0 and log.count(API) == 1 and 'ERROR ' not in log, 'API probe failed')
    elif kind == 'gate':
        # Ghidra can report script exceptions while headless exits zero.
        need(status in (0, 1) and REJECT in log and GATE not in log,
             'production identity rejection not established')
    else:
        raise ValueError('unknown probe kind')


def selftest():
    validate_log('api', 0, IMPORT + '\n' + API)
    for status in (0, 1):
        validate_log('gate', status, IMPORT + '\n' + REJECT)
    bad = [('api', 1, IMPORT + API), ('api', 0, API),
           ('api', 0, IMPORT + API + API), ('api', 0, IMPORT),
           ('api', 0, IMPORT + API + 'ERROR script failed'),
           ('gate', 0, IMPORT + 'original W2 identity'),
           ('gate', 0, IMPORT + GATE + REJECT), ('gate', 0, IMPORT),
           ('gate', 2, IMPORT + REJECT), ('gate', 0, REJECT),
           ('unknown', 0, IMPORT + API)]
    for args in bad:
        try:
            validate_log(*args)
        except ValueError:
            pass
        else:
            raise AssertionError('negative log fixture accepted')
    print('W2_PROBE_LOG_SELFTEST_PASS checks=14 negative=11; actual Ghidra NOT RUN')


def run(ghidra, timeout):
    headless = ghidra.resolve(strict=True) / 'support/analyzeHeadless'
    need(headless.is_file(), 'Ghidra headless unavailable')
    plan = ROOT / 'w2-evidence-comments.tsv'
    need(hashlib.sha256(plan.read_bytes()).hexdigest() == PLAN, 'qualified plan identity')
    need(hashlib.sha256((ROOT / 'W2EvidenceAnnotate.java').read_bytes()).hexdigest() == IMPORTER, 'qualified importer identity')
    need(1 <= timeout <= 180, 'timeout outside 1..180 seconds')
    need(os.environ.get('JAVA_HOME'), 'set JAVA_HOME to provisioned JDK25')
    env = dict(os.environ, GHIDRA_HEADLESS_MAXMEM='768M')
    env['PATH'] = str(Path(env['JAVA_HOME']) / 'bin') + os.pathsep + env.get('PATH', '')
    with tempfile.TemporaryDirectory(prefix='w07-synthetic-probe-') as td:
        root = Path(td)
        home = root / 'home'
        home.mkdir()
        env['HOME'] = str(home)
        for name in ('_JAVA_OPTIONS', 'JDK_JAVA_OPTIONS'):
            env.pop(name, None)
        env['JAVA_TOOL_OPTIONS'] = '-Duser.home=' + str(home)
        fixture = root / 'synthetic.bin'
        fixture.write_bytes(bytes(0xdf65))
        projects = root / 'projects'
        projects.mkdir()
        for kind, script, args in [('api', 'W2AnnotationEnvironmentProbe.java', []),
                                   ('gate', 'W2EvidenceAnnotate.java', [str(plan)])]:
            command = [str(headless), str(projects), kind, '-import', str(fixture),
                       '-loader', 'BinaryLoader', '-processor', PROFILE, '-cspec', 'default',
                       '-noanalysis', '-max-cpu', '1', '-scriptPath', str(ROOT),
                       '-postScript', script, *args, '-deleteProject']
            logpath = root / (kind + '.log')
            with logpath.open('wb') as log:
                p = subprocess.run(command, env=env, cwd=root, stdout=log,
                                   stderr=subprocess.STDOUT, timeout=timeout, check=False)
            data = logpath.read_bytes()
            validate_log(kind, p.returncode, data.decode('utf-8', errors='replace'))
            print(f'W2_SYNTHETIC_PROBE_PASS kind={kind} exit={p.returncode} log_sha256={hashlib.sha256(data).hexdigest()}', flush=True)
    print('Synthetic API and negative identity check only; owner-local original annotation NOT RUN')


if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    g = p.add_mutually_exclusive_group(required=True)
    g.add_argument('--selftest', action='store_true')
    g.add_argument('--ghidra', type=Path)
    p.add_argument('--timeout', type=int, default=90)
    a = p.parse_args()
    if a.selftest:
        selftest()
    else:
        run(a.ghidra, a.timeout)
