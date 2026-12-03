#!/usr/bin/env python3
"""Verify saved build-source outputs against externally supplied report pins.

No original, compiler invocation, link, packing or deployment. Identity of a
previous result is not fresh execution evidence or target qualification.
"""
import argparse
import hashlib
import json
from pathlib import Path
import re
import sys

import batch_build as batch
import registered_build as reg
import qualification_guard as guard

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE / 'native'))
import w01_object_build as native
import standby_scope_review as standby


def require(ok, message):
    if not ok:
        raise ValueError(message)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def relocatable_area_requirements(raw, *, overlay=False):
    """Read actual ASxxxx area declarations, not inferred target addresses."""
    lines=raw.decode('ascii').splitlines()
    require(lines[0]=='XH3', 'unexpected SDCC relocatable format')
    header=re.fullmatch(r'H ([0-9A-Fa-f]+) areas ([0-9A-Fa-f]+) global symbols',lines[1])
    require(header is not None, 'invalid SDCC area header')
    areas={}
    for line in lines:
        if not line.startswith('A '):
            continue
        row=re.fullmatch(r'A (\S+) size ([0-9A-Fa-f]+) flags ([0-9A-Fa-f]+) addr ([0-9A-Fa-f]+)',line)
        require(row is not None, 'invalid SDCC area declaration')
        name=row[1]
        require(name not in areas,'duplicate SDCC area: '+name)
        size,flags,address=(int(v,16) for v in row.groups()[1:])
        areas[name]=(size,flags,address)
    require(len(areas)==int(header[1],16),'SDCC area count mismatch')
    known={'CSEG':0x20,'DSEG':0,'BSEG':0x80,'REG_BANK_0':4}
    optional={'OSEG':4} if overlay else {}
    for name,(size,flags,address) in areas.items():
        if size:
            require(name in (known|optional) and flags==(known|optional)[name] and address==0,
                    'new nonempty SDCC allocation area requires review: '+name)
    require(all(name in areas and areas[name][1:]==(flags,0) for name,flags in known.items()),
            'SDCC allocation contract drift')
    result={'code_area_bytes':areas['CSEG'][0],
            'direct_data_area_bytes':areas['DSEG'][0],
            'bit_area_bits':areas['BSEG'][0],
            'register_bank_0_area_bytes':areas['REG_BANK_0'][0],
            'nonempty_areas':sorted(name for name,v in areas.items() if v[0])}
    if overlay:
        require('OSEG' not in areas or areas['OSEG'][1:]==(4,0),
                'SDCC overlay area contract drift')
        result['overlay_area_declared_bytes']=areas.get('OSEG',(0,4,0))[0]
    return result


def inspect(root, pipeline_pin, native_pin=None, standalone_pin=None):
    """Check all saved outputs against trusted out-of-band report digests."""
    guard.owner_local()
    root = Path(root).absolute()
    require(root.is_dir() and root.resolve() == root, 'invalid/redirected artifact directory')
    files = {}

    def read(name, limit, pin):
        path = root / name
        raw = native.read_regular(path, limit)
        digest = sha(raw)
        require(type(pin) is str and re.fullmatch('[a-f0-9]{64}', pin)
                and digest == pin, 'artifact digest mismatch: ' + name)
        files[name] = digest
        return raw

    def unique(pairs):
        obj = {}
        for k,v in pairs:
            require(k not in obj, 'duplicate JSON key: ' + k)
            obj[k] = v
        return obj

    def report(name, pin, limit=65536):
        require(pin is not None, 'trusted report digest required: ' + name)
        raw = read(name, limit, pin)
        obj = json.loads(raw, object_pairs_hook=unique)
        require(type(obj) is dict and batch.canonical(obj) == raw,
                'noncanonical report: ' + name)
        return obj

    p = report('pipeline.json', pipeline_pin)
    require(p['schema'] == 1 and p['kind'] == 'compiled-registered-batch'
            and p['baseline_sha256'] == guard.BASELINE
            and p['source_commit'] == reg.p.transfer.PIN
            and p['compiler_package_sha256'] == reg.p.transfer.PACKAGES
            and p['compiled_module_count'] == 7
            and all(p[k] is False for k in ('full_target_firmware_built',
                'full_G2_qualification','image_exported','hardware_validated','release_approved')),
            'pipeline scope or source identity mismatch')
    codes = reg.p.transfer.verify_bundle(json.loads(read(
        'modules.json', 65536, p['compiled_module_bundle_sha256']), object_pairs_hook=unique))
    c = report('compiler.json', p['compiler_summary_sha256'])
    require(c['module_sha256'] == {n: sha(v) for n,v in codes.items()}
            and c['mode'] == 'build' and c['packed_image_qualification'] == 'not-run'
            and c['source_commit'] == p['source_commit']
            and c['module_count'] == len(codes) == 7
            and c['original_input_used'] is False
            and c['release_approved'] is False and c['hardware_validated'] is False,
            'compiler report/module mismatch')
    b = report('batch.json', p['registered_batch_sha256'], batch.MAX_REPORT)
    batch.validate_report(b)
    require(b['input']['input_file_sha256'] == p['input_sha256']
            and sorted(b['profiles']) == p['registered_profiles']
            and b['audit_export_hold']['open_blockers'] == p['formal_open_blockers']
            and all(r['bundle_origin'] in ('external-verified-bytes','none')
                    for r in b['profiles'].values()), 'batch/pipeline mismatch')

    if 'standalone_no_auto_standby' in p:
        s = report('standalone.json', standalone_pin)
        ref = p['standalone_no_auto_standby']
        require(s['candidate_sha256'] == ref['candidate_sha256'] == standby.EXPECTED
                and s['manifest_blob'] == ref['manifest_blob'] == standby.MANIFEST_BLOB
                and s['spi_changed_bytes'] == ref['spi_changed_bytes'] == 38
                and s['baseline_sha256'] == guard.BASELINE
                and all(s[k] is False for k in ('full_G2_qualified','image_exported',
                    'release_approved','actual_hardware_validated','physical_restore_proven',
                    'registered_profile_added'))
                and s['modified_export_hold_retained'] is True
                and ref['included_in_registered_profiles'] is False
                and ref['image_exported'] is False and ref['release_approved'] is False,
                'standalone evidence scope mismatch')
    else:
        require(standalone_pin is None, 'standalone report not declared')

    if 'w01_w2_relocatable_components' in p:
        n = report('w01_objects.json', native_pin)
        ref = p['w01_w2_relocatable_components']
        require(n['w01_source_commit'] == ref['source_commit'] == native.W01_COMMIT
                and n['source_git_blobs'] == {native.SOURCE_PREFIX+k:v for k,v in native.SOURCES.items()}
                and n['toolchain_package_sha256'] == p['compiler_package_sha256']
                and n['compiler_source_commit'] == p['source_commit']
                and n['target'] == 'mcs51' and n['model'] == 'small' and n['stack_auto'] is False
                and n['required_unbound_hardware_api'] == list(native.EXPECTED_HAL)
                and n['required_sdcc_runtime_symbols'] == list(native.EXPECTED_SDCC_RUNTIME)
                and n['archive_name'] == native.LIB_NAME
                and n['module_count'] == ref['module_count'] == len(native.SOURCES)
                and set(n['objects']) == set(native.SOURCES)
                and all(n[k] is False for k in ('hal_and_rom_abi_binding_verified',
                    'target_placement_verified','standalone_firmware_built','runtime_complete',
                    'hardware_validated','release_approved','image_exported'))
                and all(ref[k] is False for k in ('linked_into_original_firmware',
                    'real_hal_binding_proven','target_placement_proven')),
                'native component scope or provenance mismatch')
        arc = read(native.LIB_NAME, native.MAX_LIB, ref['archive_sha256'])
        require(sha(arc) == n['archive_sha256'] and len(arc) == n['archive_bytes'],
                'native library identity mismatch')
        rows = {}
        allocations = {}
        for source, row in sorted(n['objects'].items()):
            name = Path(source).with_suffix('.rel').name
            raw = read('w01_' + name, native.MAX_OBJECT, row['rel_sha256'])
            defs, refs = native.symbols(raw, name)
            require(row['source_blob'] == native.SOURCES[source]
                    and len(raw) == row['rel_bytes']
                    and sorted(defs) == row['defined_symbols']
                    and sorted(refs) == row['referenced_symbols'],
                    'native object metadata mismatch: ' + name)
            rows[source] = {'defines':defs,'references':refs}
            allocations[source] = relocatable_area_requirements(raw)
        require(native.validate_symbol_contract(rows) == n['unresolved_symbols']
                == ref['unresolved_symbols'], 'native unresolved import mismatch')
        require(n['archive_members'] == [Path(k).with_suffix('.rel').name for k in sorted(rows)],
                'native member inventory mismatch')
        link_requirements={
            'per_object':allocations,
            'sum_unlinked_code_area_bytes':sum(r['code_area_bytes'] for r in allocations.values()),
            'sum_unlinked_direct_data_area_bytes':sum(r['direct_data_area_bytes'] for r in allocations.values()),
            'sum_unlinked_bit_area_bits':sum(r['bit_area_bits'] for r in allocations.values()),
            'register_bank_area_per_object_bytes':sorted(set(r['register_bank_0_area_bytes'] for r in allocations.values())),
            'unresolved_hal_symbols':list(native.EXPECTED_HAL),
            'unresolved_runtime_symbols':list(native.EXPECTED_SDCC_RUNTIME),
            'actual_target_placement_known':False,
            'stack_and_irq_reentrancy_proven':False,
            'final_linked_footprint_known':False,
            'scope':'eight unlinked object area declarations; excludes HAL/runtime/startup/stack and target ownership'
        }
    else:
        require(native_pin is None, 'native report not declared')
        link_requirements=None

    require({x.name for x in root.iterdir()} == set(files), 'unexpected artifact directory entries')
    return {'kind':'saved-source-build-identity-review','files_sha256':files,
            'registered_profile_count':len(b['profiles']),
            'native_component_count':len(n['objects']) if native_pin else 0,
            'standalone_present':standalone_pin is not None,
            'native_link_input_requirements':link_requirements,
            'fresh_compiler_executed':False,'original_input_used':False,
            'target_link_verified':False,'full_G2_qualification':False,
            'hardware_validated':False,'image_exported':False,'release_approved':False}


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('directory',type=Path)
    p.add_argument('--pipeline-sha256',required=True)
    p.add_argument('--native-manifest-sha256')
    p.add_argument('--standalone-sha256')
    a = p.parse_args(argv)
    try:
        result = inspect(a.directory,a.pipeline_sha256,a.native_manifest_sha256,a.standalone_sha256)
        print(json.dumps(result,sort_keys=True,indent=2))
    except (OSError,ValueError,TypeError,KeyError,AttributeError,RuntimeError) as e:
        print('FAIL: '+str(e),file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    sys.exit(main())
