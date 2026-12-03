#!/usr/bin/env python3
"""Registered owner-local profiles. Packing is not release qualification."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import zipfile
import qualification_guard as guard
import baseline_input as inputs
import profile_evidence as evidence

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
OWNER_PACK_BLOB = '027528719dc8731ec72596a10ad380c326548c21'
_owner_source = (HERE / 'native/owner_pack.py').read_bytes()
if hashlib.sha1(b'blob '+str(len(_owner_source)).encode()+b'\0'+_owner_source).hexdigest() != OWNER_PACK_BLOB:
    raise ValueError('owner_pack source pin mismatch')
sys.path.insert(0, str(HERE / 'native'))
import owner_pack as p

W05_COMMIT = 'e937439f5b33d8fbe7658ae85c41cb863efb4419'
# Filename, exact W05 manifest Git blob, exact packed SHA256, total SPI diff.
W05 = {
    'classic-exp02': ('classic-exp02.json', '3485e6e8cd6dd452ecef3f8fc7f9d449d0dff896', '59ce311be3970c4bd88a217ad13b94cb25a6c3b8f2828f7e4d8ec0c0095b8d47', 42),
    'classic-r1': ('classic-exp02-power-page-r1.json', 'df0fcfcc26f2d0548179480d0917d3a9d80b928f', '015f006652e1de8135850acb1113c5889b7ae01477aabd80386ffa0decab7491', 44),
    'classic-r2': ('classic-exp02-power-policy-r2.json', '84bdb8a0974e9d8a0250f850d5f64192ede07306', 'b7848fadc4d1620a6ff61d0ad816d602d3cd7c078b6b996825b4a5b0c9b59dcf', 50),
    'classic-e1': ('classic-exp02-r1-error-fallback.json', 'dfaa4f90ed57fd997df28b8d6cf7364650cf668f', 'ad888728b9c9a82fc9f1be73b992107f18f84c2c0fbf96b48ce41d1dd65e7801', 84),
    'classic-e2': ('classic-exp02-r1-error-latch.json', '48c8aece28d0d0adc36215d9d68e8240009ce70c', '50ea61e565d2e8254dd19248fcd10e4d38a24051a568a2ca826529add0211ee3', 90),
}
PROFILES = tuple(p.PROFILES) + tuple(W05)
COMMANDS = ('profiles', 'doctor', 'check-input', 'pack', 'verify-image', 'qualify-registered', 'compile-modules', 'restore-environment', 'verify-environment', 'selftest')
BLOCKERS = ('physical RPM/context mapping', 'capacity freshness and immutable checked descriptor',
            'FLUSH status/owner lifetime and recovery', 'CODE-as-data, entry reachability and IRQ/stack ABI',
            'physical recovery, hardware, soak and independent release review')
NATIVE_BLOCKERS = ('complete independent W1/W2 target implementations', 'Mask ROM symbols and ABI',
                   'link placement, bank transitions, vector/startup and stack/memory map',
                   'global CODE/IRQ and end-to-end execution qualification')


def require(ok, message):
    if not ok:
        raise ValueError(message)


def catalog():
    rows = {}
    for name, (indices, classic, digest, count) in p.PROFILES.items():
        rows[name] = {'sha256': digest, 'changed_bytes': count,
                      'modules': [p.transfer.MODULES[i][0] for i in indices],
                      'functional_exp05': classic, 'manifest_required': False,
                      'output_policy': 'reference' if name == 'original-reference' else 'report-only'}
    for name, (filename, blob, digest, count) in W05.items():
        rows[name] = {'sha256': digest, 'changed_bytes': count, 'modules': [],
                      'functional_exp05': False, 'manifest_required': True,
                      'manifest': filename, 'manifest_blob': blob, 'source_commit': W05_COMMIT,
                      'output_policy': 'report-only'}
    code_evidence = evidence.load(rows)
    for name, row in rows.items():
        row['code_data_evidence'] = code_evidence[name]
        row.update(release_approved=False, hardware_validated=False,
                   build_status='registered-experimental' if name != 'original-reference' else 'registered-reference',
                   blockers=list(BLOCKERS) if name != 'original-reference' else ['physical backup and restore not qualified'])
        row['formal_blockers'] = guard.formal_blockers(name)
        row['qualification_disposition'] = 'blocked-open-audit' if row['formal_blockers'] else 'not-qualified'
        if name in ('classic-e1', 'classic-e2'):
            row['blockers'].append('synthetic CODE read intersection ABFF; actual reachability unproven')
    modules = [{'name': name, 'window': window, 'banks': list(banks), 'start': f'0x{addr:04X}',
                'reserved_size': size, 'linked_size': linked, 'sha256': digest,
                'original_span_sha256': p.ORIGINAL[i][0], 'source_commit': p.transfer.PIN,
                'compiled_identity': 'historical-digest-pinned', 'fresh_compile': 'verified-at-INFRA-TASK-17-003-pin',
                'this_invocation_fresh_compile': False,
                'allowed_profiles': [k for k, v in rows.items() if name in v['modules']],
                'code_data_and_irq_proven': False} for i, (name, window, banks, addr, size, linked, digest) in enumerate(p.transfer.MODULES)]
    return {'schema': 1, 'baseline_sha256': p.legacy.SHA, 'profiles': rows, 'modules': modules,
            'compiler_evidence': {'commit':'6f28a1244f525da1062fafe5ecd4341f71e0deb6',
               'path':'docs/infra/TASK-17-003-EXECUTION.md','blob':'bf4451846dddafdc0f99408e1e1831e03b4497b3',
               'source_commit':'981c6cbc454f03fcb9bb526ab9ed8182e044f0b5',
               'scope':'seven exact historical source-only modules compiled twice; not packed qualification'},
            'audit_export_hold': {'review_commit':guard.AUDIT_REVIEW_COMMIT,'review_pins':guard.AUDIT_REVIEW_PINS,
               'open_blockers':[guard.F03_BLOCKER,*guard.F05_PACKED,guard.F05_PROTOTYPE],
               'scope':'affected objects remain blocked; all modified unified CLI exports withheld pending applicable review, not a finding against every untested profile'},
            'nas-native': {'state': 'blocked', 'blockers': list(NATIVE_BLOCKERS), 'output_created': False}}


def load_input(path):
    guard.owner_local()
    raw, record = inputs.load(path, p.legacy.SHA)
    outer, _ = p.packer.verify(raw)
    p.recovery.verify(raw)
    return raw, {**record, 'outer_checksums': len(outer['outer']), 'inner_checksums': len(outer['inner'])}


def load_manifest(name, directory):
    require(directory is not None, 'W05 profile requires --manifest-dir pointing to pinned W05 classic directory')
    filename, digest, _, _ = W05[name]
    path = directory / filename
    require(path.is_file() and path.stat().st_size <= 65536, 'missing or oversized pinned W05 manifest: ' + filename)
    # Windows checkout must preserve the exact Git bytes; no normalization of evidence.
    data = path.read_bytes()
    require(len(data) <= 65536 and p.blob(data) == digest, 'W05 manifest blob mismatch: ' + filename)
    manifest = json.loads(data)
    require(manifest['mode'] == 'nas-classic', 'W05 manifest mode')
    return manifest


def build(raw, name, directory=None, bundle_path=None):
    require(name in PROFILES, 'unregistered profile; Native is blocked')
    if name in W05:
        require(bundle_path is None, 'W05 profile cannot combine with Hybrid modules')
        manifest = load_manifest(name, directory)
        image, structural = p.packer.build(raw, manifest)
        _, digest, expected, count = W05[name]
        require(p.legacy.sha(image) == expected and structural['changed_bytes'] == count, 'W05 packed identity')
        require(p.packer.build(raw, {**manifest, 'edits': list(reversed(manifest['edits']))})[0] == image, 'W05 order dependence')
        p.recovery.verify(image)
        report = {'profile': name, 'sha256': expected, 'baseline_sha256': p.legacy.SHA, 'size': len(image),
                  'changed_bytes': count, 'changed_offsets': structural['changed_offsets'], 'module_map': [],
                  'manifest_blob': digest, 'manifest_sha256': structural['manifest_sha256'],
                  'source_commit': W05_COMMIT, 'bundle_origin': 'none', 'configuration_preserved': structural['configuration_preserved'],
                  'reproducible_repack': True, 'outer_checksums': 10, 'inner_checksums': 2,
                  'fresh_compilation_proven': False, 'ci_attestation_verified': False,
                  'packed_image_full_qualification': 'not-run', 'hardware_validated': False, 'release_approved': False,
                  'image_exported': False, 'standalone_native': False,
                  'gates': {'G0': 'offline-only', 'G1': 'pass-offline', 'G2': 'not-run', 'G3': 'not-run', 'G4': 'not-run', 'G5': 'not-run', 'G6': 'blocked'}}
    else:
        require(directory is None, '--manifest-dir is only for pinned W05 profiles')
        indices = p.PROFILES[name][0]
        require(bundle_path is None or bool(indices), 'bundle requires a registered Hybrid/W1 profile')
        bundle = p.transfer.read_bundle(bundle_path) if bundle_path else p.recovered_bundle() if indices else None
        origin = 'external-verified-bytes' if bundle_path else 'historical-digest-recovery' if indices else 'none'
        image, report = p.build(raw, name, bundle, origin=origin)
    row = catalog()['profiles'][name]
    evidence.attach(report, row['code_data_evidence'])
    report['blockers'] = row['blockers']
    report['output_policy'] = row['output_policy']
    report['formal_blockers'] = guard.formal_blockers(name)
    report['qualification_disposition'] = 'blocked-open-audit' if report['formal_blockers'] else 'not-qualified'
    report['export_gate_passed'] = name == 'original-reference'
    if report['formal_blockers']:
        report['gates']['G2'] = 'blocked'
    report['rollback'] = {'sha256': p.legacy.SHA, 'file_level_only': True, 'physical_restore_proven': False}
    return image, report


def verify_image(path, image):
    require(path.is_file() and path.stat().st_size == len(image), 'candidate must be a regular 524288-byte image file')
    candidate = path.read_bytes()
    require(candidate == image, 'candidate differs from registered reconstruction')
    p.recovery.verify(candidate)
    return {'exact_profile_match': True, 'sha256': p.legacy.sha(candidate), 'size': len(candidate)}


def destination(path):
    dest = path.resolve()
    require(not dest.is_relative_to(ROOT) and dest.parent.is_dir() and not dest.exists(), 'output must be a new directory outside the source tree, in an existing parent')
    return dest


def write_file(path, data):
    f = path.open('xb')
    try:
        with f:
            f.write(data)
        path.chmod(0o600)
        require(path.read_bytes() == data, 'output readback mismatch')
    except BaseException:
        path.unlink(missing_ok=True)
        raise


def output(path, image, report, *, binary=False, qualification=None):
    """New directory, exclusive files, verified readback; clean own files on failure."""
    dest = destination(path)
    if binary:
        guard.require_export(report['profile'])
        require(report['output_policy'] == 'reference' and len(image)==0x80000 and p.legacy.sha(image)==p.legacy.SHA,
                'reference export must match the exact original baseline')
    out = {**report, 'image_exported': binary}
    content = {}
    if binary:
        name = 'ORIGINAL_REFERENCE.bin'
        content[name] = image
        content['SHA256SUMS.txt'] = (p.legacy.sha(image) + '  ' + name + '\n').encode('ascii')
    if qualification is not None:
        require(p.legacy.sha(qualification) == report['full_qualifier_report_sha256'], 'qualification report digest')
        content['PRIVATE_qualification.json'] = qualification
        out['private_qualification_saved'] = True
    content['report.json'] = (json.dumps(out, sort_keys=True, indent=2) + '\n').encode('utf-8')
    dest.mkdir(mode=0o700, exist_ok=False)
    created = []
    try:
        for name, data in content.items():
            target = dest / name
            write_file(target, data)
            created.append(target)
    except BaseException:
        for target in reversed(created):
            target.unlink(missing_ok=True)
        dest.rmdir()
        raise
    return out


def full_command(name, baseline, env):
    require(name in ('classic-exp05', 'hybrid-exp05', 'joint-exp05'), 'full registered qualifier available for EXP05 Classic/Hybrid/joint; use existing W05 profile-specific qualifiers otherwise')
    if name == 'joint-exp05':
        args = [str(HERE/'experiments/cross_complete.py'), str(baseline)]
    else:
        args = [str(HERE/'experiments/qualify.py'), 'nas-classic' if name == 'classic-exp05' else 'nas-hybrid', str(baseline), '--profile', 'exp05']
    return [sys.executable, '-B', *args, '--environment-root', str(env)]


def validate_full(name, result, digest):
    require(result['release_approved'] is False and result['hardware_validated'] is False, 'invalid qualifier approval')
    if name == 'joint-exp05':
        require(result['experiment'] == 'W08_cross_complete' and result['image_sha256'] == digest and
                result['historical_gates_completed'] is True and result['image_exported'] is False and
                set(result['stages']) == {'cross_window', 'historical', 'current'}, 'incomplete joint qualification')
        reports = list(result['stages'].values())
    else:
        mode = 'nas-classic' if name == 'classic-exp05' else 'nas-hybrid'
        require(set(result['profiles']) == {mode}, 'wrong qualification profile')
        row = result['profiles'][mode]
        require(row['profile'] == 'exp05' and row['reproducible_repack'] is True and all(type(row[k]) is dict and bool(row[k]) for k in ('qualification','historical_abi14','current_emulator','placement_regression')), 'incomplete EXP05 qualification')
        reports = [row]
    for row in reports:
        s = row['structural']
        require(s['output_sha256'] == digest and s['configuration_preserved'] is True and
                len(s['crc_after']['outer']) == 10 and len(s['crc_after']['inner']) == 2 and
                row['release_approved'] is False and row['hardware_validated'] is False, 'qualifier identity/checksums')


def qualify(name, raw, env, image, report):
    # The existing full wrapper owns all mandatory tests. Never accept a saved JSON as evidence.
    run = guard.run_full(full_command, name, raw, env)
    require(run.returncode == 0, 'full qualifier failed: ' + run.stderr.strip()[-1500:])
    result = json.loads(run.stdout)
    validate_full(name, result, p.legacy.sha(image))
    # Do not echo original expected bytes from the legacy full report in this summary.
    report.update(packed_image_full_qualification='blocked-open-audit', historical_suite_completed=True, qualification_fresh_compile=False, qualification_compile_attestation='not-attested-by-wrapper',
                  full_qualifier_report_sha256=p.legacy.sha(run.stdout.encode('utf-8')),
                  export_gate_passed=False, dependency_snapshot_rebuilt=True, qualification_scope='historical pinned EXP05 suite only; formal F03/F05 blockers remain open')
    report['gates']['G2'] = 'blocked'
    report['qualification_source_snapshot'] = getattr(run,'historical_source_snapshot',None)
    return report, run.stdout.encode('utf-8')


def selftest(a):
    if a.baseline or a.manifest_dir or a.phase16: guard.owner_local()
    require(a.baseline is not None or not (a.manifest_dir or a.phase16), 'owner-local test dependencies require --baseline')
    env = {k:v for k,v in os.environ.items() if not k.startswith('ORICO_')}
    for key, path in (('ORICO_BASELINE',a.baseline),('ORICO_W05_MANIFEST_DIR',a.manifest_dir),('ORICO_PHASE16',a.phase16)):
        if path is not None:
            require(path.exists(), 'missing selftest input: '+key)
            env[key] = str(path.resolve())
    return subprocess.run([sys.executable,'-B','-m','unittest','discover','-s',str(HERE),'-p','test_registered*.py','-v'],env=env).returncode


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    sub = ap.add_subparsers(dest='command', required=True)
    sub.add_parser('profiles', help='machine-readable profile and module catalog')
    sub.add_parser('doctor', help='local tool availability (not qualification)')
    sub.add_parser('verify-historical-sources',help='verify exact historical source files without executing them')
    test = sub.add_parser('selftest', help='source-only tests unless explicit owner-local inputs are supplied')
    test.add_argument('--baseline', type=Path); test.add_argument('--manifest-dir', type=Path); test.add_argument('--phase16', type=Path)
    preflight = sub.add_parser('verify-environment', help='verify all pinned source/package cache files without executing them')
    preflight.add_argument('environment', type=Path)
    check = sub.add_parser('check-input'); check.add_argument('baseline', type=Path)
    for command in ('pack', 'verify-image', 'qualify-registered'):
        b = sub.add_parser(command)
        b.add_argument('profile', choices=(*PROFILES, 'nas-native'))
        b.add_argument('baseline', type=Path)
        if command != 'qualify-registered':
            b.add_argument('--manifest-dir', type=Path)
            b.add_argument('--bundle', type=Path)
        if command == 'verify-image':
            b.add_argument('image', type=Path)
        else:
            group = b.add_mutually_exclusive_group()
            group.add_argument('--report-dir', type=Path)
            group.add_argument('--experimental-output-dir', type=Path)
        if command == 'qualify-registered':
            b.add_argument('--environment-root', type=Path, required=True, help='historical suite, report-only while audit blockers remain open')
        elif command == 'pack':
            b.add_argument('--phase16', type=Path, help='optional bounded Joint EXP05 DIAG replay')
    a = ap.parse_args(argv)
    try:
        if a.command == 'selftest': return selftest(a)
        if a.command == 'profiles': result = catalog()
        elif a.command == 'verify-historical-sources':
            import historical_snapshot as historical
            historical.capture(); result = historical.summary()
        elif a.command == 'verify-environment': result = guard.preflight(a.environment)
        elif a.command == 'doctor':
            result = {'python': sys.version.split()[0], 'tools': {x: shutil.which(x) is not None for x in ('gcc','sdcc','ucsim_51','dpkg-deb','gh')},
                      'offline_pack_requires_only_python': True, 'compiler_qualified': False, 'release_approved': False}
        else:
            if getattr(a,'profile',None) == 'nas-native':
                raise ValueError('standalone Native blocked: ' + '; '.join(NATIVE_BLOCKERS))
            guard.owner_local()
            if getattr(a,'experimental_output_dir',None):
                guard.require_export(a.profile)
            if a.command == 'qualify-registered':
                full_command(a.profile, a.baseline, a.environment_root)
                require(a.environment_root.is_dir(), 'restored environment directory missing')
            raw, inp = load_input(a.baseline)
            if a.command == 'check-input': result = inp
            else:
                binary = getattr(a, 'experimental_output_dir', None)
                report_dir = getattr(a, 'report_dir', None)
                if binary or report_dir: destination(binary or report_dir)
                image, result = build(raw, a.profile, getattr(a,'manifest_dir',None), getattr(a,'bundle',None))
                result['input'] = inp
                if a.command == 'verify-image': result['verification'] = verify_image(a.image, image)
                if getattr(a,'phase16',None):
                    require(a.profile == 'joint-exp05', 'Phase16 replay requires joint-exp05')
                    result['joint_diag'] = p.joint_diag(raw, image, a.phase16)
                    result['gates']['G2'] = 'blocked' if result['formal_blockers'] else 'partial'
                private = None
                if a.command == 'qualify-registered':
                    result, private = qualify(a.profile, raw, a.environment_root, image, result)
                if binary or report_dir: result = output(binary or report_dir, image, result, binary=bool(binary), qualification=private)
        print(json.dumps(result, sort_keys=True, indent=2)); return 0
    except (OSError, ValueError, TypeError, KeyError, RuntimeError, zipfile.BadZipFile, subprocess.SubprocessError) as exc:
        print('FAIL: ' + str(exc), file=sys.stderr); return 1


if __name__ == '__main__':
    sys.exit(main())
