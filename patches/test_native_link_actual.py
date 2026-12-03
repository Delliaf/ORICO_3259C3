#!/usr/bin/env python3
"""W08.48 actual pinned target linker diagnostic and fail-closed input tests."""
import argparse
import hashlib
import json
from pathlib import Path
import shutil
import tempfile

import native_inputs


def check(ok, text):
    if not ok:
        raise AssertionError(text)


def run(a):
    base = Path(a.base_dir).resolve()
    ext = Path(a.extension_dir).resolve()
    cache = Path(a.package_cache).resolve()
    args = (base, a.base_sha256, ext, a.extension_sha256, cache)
    inspected = native_inputs.prepare(*args)
    first = native_inputs.prepare(*args, probe_link=True)
    second = native_inputs.prepare(*args, probe_link=True)
    check(inspected['source_module_count'] == 11, 'legacy object count')
    check(inspected['target_link_attempted'] is False, 'inspection changed scope')
    check('provisional_link_diagnostic' not in inspected, 'inspection attempted link')
    check(first == second, 'real link report non-deterministic')
    check(first['target_link_attempted'] is True, 'real linker not marked attempted')
    check({k:v for k,v in first.items() if k not in (
        'target_link_attempted','provisional_link_diagnostic')} ==
        {k:v for k,v in inspected.items() if k!='target_link_attempted'},
        'baseline native inventory changed')
    diag = first['provisional_link_diagnostic']
    check(diag['actual_sdcc_link_executed'] and diag['link_exit_code']==1
          and not diag['link_completed'], 'real failed linker contract')
    check(diag['unresolved_hardware_symbols'] == sorted(native_inputs.native.EXPECTED_HAL),
          'unexpected unresolved hardware API')
    check(len(diag['runtime_definitions_resolved_by_linker'])==4,
          'compiler runtime provider count')
    check(diag['unresolved_hardware_reference_count']==30
          and diag['listing_files_absent']==14, 'link diagnostics drift')
    check(all(first[k] is False for k in (
        'full_target_firmware_built','full_G2_qualification','hardware_validated',
        'image_exported','release_approved')), 'false promotion')
    rejected = []
    def refuse(label, fn):
        try:
            fn()
        except (ValueError, KeyError, OSError):
            rejected.append(label)
        else:
            raise AssertionError(label+' was accepted')
    refuse('bad-baseline-manifest-digest',lambda:
           native_inputs.prepare(base,'0'*64,ext,a.extension_sha256,cache,probe_link=True))
    refuse('bad-extension-manifest-digest',lambda:
           native_inputs.prepare(base,a.base_sha256,ext,'0'*64,cache,probe_link=True))
    with tempfile.TemporaryDirectory(prefix='w08-48-refusal-') as name:
        altered=Path(name)/'altered'
        shutil.copytree(base,altered)
        rel=altered/'jm_w2_ingress24.rel'
        rel.write_bytes(rel.read_bytes()+b'X')
        refuse('changed-rel-object',lambda:
               native_inputs.prepare(altered,a.base_sha256,ext,a.extension_sha256,
                                     cache,probe_link=True))
        altered2=Path(name)/'altered-archive'
        shutil.copytree(base,altered2)
        archive=altered2/'w01_semantic_w2.lib'
        archive.write_bytes(archive.read_bytes()+b'X')
        refuse('changed-archive',lambda:
               native_inputs.prepare(altered2,a.base_sha256,ext,a.extension_sha256,
                                     cache,probe_link=True))
        altered3=Path(name)/'extra-file'
        shutil.copytree(base,altered3)
        (altered3/'stray.rel').write_text('unexpected input')
        refuse('unexpected-source-input',lambda:
               native_inputs.prepare(altered3,a.base_sha256,ext,a.extension_sha256,
                                     cache,probe_link=True))
    return {'kind':'w08.48-actual-link-probe-tests','result':'pass',
            'real_sdcc_link_runs':2,
            'exact_native_modules':11,'pinned_runtime_members':3,
            'provisional_map_sha256':diag['provisional_map_sha256'],
            'real_link_report_sha256':hashlib.sha256(
                (json.dumps(first,sort_keys=True,indent=2)+'\n').encode()).hexdigest(),
            'native_inventory_unmodified':True,'refusals':rejected,
            'physical':False,'qualified_firmware':False,'export':False}


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--base-dir',required=True)
    p.add_argument('--base-sha256',required=True)
    p.add_argument('--extension-dir',required=True)
    p.add_argument('--extension-sha256',required=True)
    p.add_argument('--package-cache',required=True)
    a=p.parse_args()
    print(json.dumps(run(a),sort_keys=True,indent=2))
