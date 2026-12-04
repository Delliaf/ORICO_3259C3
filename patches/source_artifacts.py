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
import native_binding
import native_abi
import native_placement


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

    native_component_count=len(n['objects']) if native_pin else 0
    if 'w01_w2_relocatable_extension' in p:
        require(native_pin is not None, 'W01 extension requires 24LM baseline')
        ext_ref=p['w01_w2_relocatable_extension']
        require(ext_ref['replaces_24lm'] is False
                and all(ext_ref[k] is False for k in (
                    'linked_into_original_firmware','real_hal_binding_proven',
                    'target_placement_proven')), 'extension falsely promoted')
        m=report('w01_24nop_objects.json',ext_ref['manifest_sha256'])
        require(m['schema']==1 and m['kind']=='w01-w2-target-relocatable-extension'
                and m['source_set']=='24nop'
                and m['w01_source_commit']==ext_ref['source_commit']==native.EXTENSION_COMMIT
                and m['source_git_blobs']=={
                    native.SOURCE_PREFIX+k:v for k,v in native.EXTENSION_SOURCES.items()}
                and m['compiler_source_commit']==reg.p.transfer.PIN
                and m['toolchain_package_sha256']==p['compiler_package_sha256']
                and m['target']=='mcs51' and m['model']=='small'
                and m['stack_auto'] is False
                and m['real_sdcc_compilation_per_source']==2
                and m['module_count']==ext_ref['module_count']==3
                and set(m['objects'])==set(native.EXTENSION_SOURCES)
                and m['independent_w01_rel_sha256']==native.EXTENSION_REL_SHA256
                and m['baseline_eight_modules_replaced'] is False
                and m['archive_name']==native.SOURCE_SETS['24nop'][2]
                and m['required_unbound_hardware_api']==list(native.SOURCE_SETS['24nop'][3])
                and m['required_sdcc_runtime_symbols']==list(native.SOURCE_SETS['24nop'][4])
                and all(m[k] is False for k in (
                    'hal_and_rom_abi_binding_verified','target_placement_verified',
                    'standalone_firmware_built','runtime_complete',
                    'original_input_used','hardware_validated',
                    'release_approved','image_exported')), 'W01 extension identity or scope mismatch')
        arc=read(m['archive_name'],native.MAX_LIB,ext_ref['archive_sha256'])
        require(len(arc)==m['archive_bytes'] and sha(arc)==m['archive_sha256'],
                'extension archive identity mismatch')
        rows_ext={}
        alloc_ext={}
        for source,row in sorted(m['objects'].items()):
            member=Path(source).with_suffix('.rel').name
            raw=read('w01_24nop_'+member,native.MAX_OBJECT,row['rel_sha256'])
            defs,refs=native.symbols(raw,member)
            require(row['source_blob']==native.EXTENSION_SOURCES[source]
                    and len(raw)==row['rel_bytes']
                    and row['rel_sha256']==native.EXTENSION_REL_SHA256[source]
                    and row['defined_symbols']==sorted(defs)
                    and row['referenced_symbols']==sorted(refs),
                    'extension object identity/symbol mismatch: '+member)
            rows_ext[source]={'defines':defs,'references':refs}
            alloc_ext[source]=relocatable_area_requirements(raw,overlay=True)
        require(m['archive_members']==[
                    Path(k).with_suffix('.rel').name for k in sorted(rows_ext)]
                and native.validate_symbol_contract(
                    rows_ext,native.SOURCE_SETS['24nop'][3],
                    native.SOURCE_SETS['24nop'][4])==m['unresolved_symbols']
                ==ext_ref['unresolved_symbols'], 'extension symbol or member contract drift')
        require(not(set(rows_ext)&set(rows))
                and native.validate_symbol_contract({**rows,**rows_ext})
                ==p['w01_w2_relocatable_components']['unresolved_symbols'],
                'combined Native linker imports changed')
        native_component_count+=len(rows_ext)
        link_requirements['per_object'].update(alloc_ext)
        link_requirements['sum_unlinked_code_area_bytes']+=sum(
            a['code_area_bytes'] for a in alloc_ext.values())
        link_requirements['sum_unlinked_direct_data_area_bytes']+=sum(
            a['direct_data_area_bytes'] for a in alloc_ext.values())
        link_requirements['sum_unlinked_bit_area_bits']+=sum(
            a['bit_area_bits'] for a in alloc_ext.values())
        link_requirements['sum_unlinked_overlay_declared_bytes']=sum(
            a['overlay_area_declared_bytes'] for a in alloc_ext.values())
        link_requirements['scope']='11 unlinked object area declarations including 24NOP overlay; no qualified target map or frame sharing'
        qr_manifest=None
        rows_qr={}
        if 'w01_w2_relocatable_qr' in p:
            qr_ref=p['w01_w2_relocatable_qr']
            require(qr_ref['replaces_24lm'] is False
                    and qr_ref['replaces_24nop'] is False
                    and all(qr_ref[k] is False for k in (
                        'linked_into_original_firmware','real_hal_binding_proven',
                        'target_placement_proven')), '24QR incorrectly promotes/replaces Native')
            qr_manifest=report('w01_24qr_objects.json',qr_ref['manifest_sha256'])
            mq=qr_manifest
            require(mq['schema']==1 and mq['kind']=='w01-w2-target-relocatable-extension'
                    and mq['source_set']=='24qr'
                    and mq['w01_source_commit']==qr_ref['source_commit']==native.QR_COMMIT
                    and mq['source_git_blobs']=={
                        native.SOURCE_PREFIX+k:v for k,v in native.QR_SOURCES.items()}
                    and mq['compiler_source_commit']==reg.p.transfer.PIN
                    and mq['toolchain_package_sha256']==p['compiler_package_sha256']
                    and mq['target']=='mcs51' and mq['model']=='small'
                    and mq['stack_auto'] is False
                    and mq['real_sdcc_compilation_per_source']==2
                    and mq['module_count']==qr_ref['module_count']==2
                    and set(mq['objects'])==set(native.QR_SOURCES)
                    and mq['independent_w01_rel_sha256']==native.QR_REL_SHA256
                    and mq['baseline_eight_modules_replaced'] is False
                    and mq['archive_name']==native.SOURCE_SETS['24qr'][2]
                    and mq['required_unbound_hardware_api']==list(native.SOURCE_SETS['24qr'][3])
                    and mq['required_sdcc_runtime_symbols']==list(native.SOURCE_SETS['24qr'][4])
                    and all(mq[k] is False for k in (
                        'hal_and_rom_abi_binding_verified','target_placement_verified',
                        'standalone_firmware_built','runtime_complete',
                        'original_input_used','hardware_validated',
                        'release_approved','image_exported')), '24QR source provenance/scope mismatch')
            qr_archive=read(mq['archive_name'],native.MAX_LIB,qr_ref['archive_sha256'])
            require(len(qr_archive)==mq['archive_bytes']
                    and sha(qr_archive)==mq['archive_sha256'],
                    '24QR archive identity mismatch')
            alloc_qr={}
            for source,row in sorted(mq['objects'].items()):
                member=Path(source).with_suffix('.rel').name
                raw=read('w01_24qr_'+member,native.MAX_OBJECT,row['rel_sha256'])
                defs,refs=native.symbols(raw,member)
                require(row['source_blob']==native.QR_SOURCES[source]
                        and len(raw)==row['rel_bytes']
                        and row['rel_sha256']==native.QR_REL_SHA256[source]
                        and row['defined_symbols']==sorted(defs)
                        and row['referenced_symbols']==sorted(refs),
                        '24QR target REL identity/symbol drift: '+member)
                rows_qr[source]={'defines':defs,'references':refs}
                alloc_qr[source]=relocatable_area_requirements(raw,overlay=True)
            require(mq['archive_members']==[
                        Path(k).with_suffix('.rel').name for k in sorted(rows_qr)]
                    and native.validate_symbol_contract(
                        rows_qr,native.SOURCE_SETS['24qr'][3],
                        native.SOURCE_SETS['24qr'][4])==mq['unresolved_symbols']
                       ==qr_ref['unresolved_symbols'],
                    '24QR source/linker import contract changed')
            require(not (set(rows_qr) & (set(rows)|set(rows_ext)))
                    and native.validate_symbol_contract({
                        **rows,**rows_ext,**rows_qr})
                    ==p['w01_w2_relocatable_components']['unresolved_symbols'],
                    '13-module Native linker unresolved imports changed')
            native_component_count+=len(rows_qr)
            link_requirements['per_object'].update(alloc_qr)
            link_requirements['sum_unlinked_code_area_bytes']+=sum(
                a['code_area_bytes'] for a in alloc_qr.values())
            link_requirements['sum_unlinked_direct_data_area_bytes']+=sum(
                a['direct_data_area_bytes'] for a in alloc_qr.values())
            link_requirements['sum_unlinked_bit_area_bits']+=sum(
                a['bit_area_bits'] for a in alloc_qr.values())
            link_requirements['sum_unlinked_overlay_declared_bytes']+=sum(
                a['overlay_area_declared_bytes'] for a in alloc_qr.values())
            link_requirements['scope']='13 unlinked object area declarations including 24NOP and 24QR overlay; no qualified target map or frame sharing'
        short_manifest=None
        rows_short={}
        if 'w01_w2_relocatable_short' in p:
            require(qr_manifest is not None, '24T source requires 24QR source scope')
            short_ref=p['w01_w2_relocatable_short']
            require(all(short_ref[k] is False for k in (
                        'replaces_24lm','replaces_24nop','replaces_24qr',
                        'linked_into_original_firmware','real_hal_binding_proven',
                        'target_placement_proven')),
                    '24T incorrectly promotes/replaces Native')
            short_manifest=report('w01_24t_objects.json',short_ref['manifest_sha256'])
            mq=short_manifest
            require(mq['schema']==1 and mq['kind']=='w01-w2-target-relocatable-extension'
                    and mq['source_set']=='24t'
                    and mq['w01_source_commit']==short_ref['source_commit']==native.SHORT_COMMIT
                    and mq['source_git_blobs']=={
                        native.SOURCE_PREFIX+k:v for k,v in native.SHORT_SOURCES.items()}
                    and mq['compiler_source_commit']==reg.p.transfer.PIN
                    and mq['toolchain_package_sha256']==p['compiler_package_sha256']
                    and mq['target']=='mcs51' and mq['model']=='small'
                    and mq['stack_auto'] is False
                    and mq['real_sdcc_compilation_per_source']==2
                    and mq['module_count']==short_ref['module_count']==1
                    and set(mq['objects'])==set(native.SHORT_SOURCES)
                    and mq['independent_w01_rel_sha256']==native.SHORT_REL_SHA256
                    and mq['baseline_eight_modules_replaced'] is False
                    and mq['archive_name']==native.SOURCE_SETS['24t'][2]
                    and mq['required_unbound_hardware_api']==list(native.SOURCE_SETS['24t'][3])
                    and mq['required_sdcc_runtime_symbols']==list(native.SOURCE_SETS['24t'][4])
                    and all(mq[k] is False for k in (
                        'hal_and_rom_abi_binding_verified','target_placement_verified',
                        'standalone_firmware_built','runtime_complete',
                        'original_input_used','hardware_validated',
                        'release_approved','image_exported')),
                    '24T source provenance/scope mismatch')
            short_archive=read(mq['archive_name'],native.MAX_LIB,short_ref['archive_sha256'])
            require(len(short_archive)==mq['archive_bytes']
                    and sha(short_archive)==mq['archive_sha256'],
                    '24T archive identity mismatch')
            alloc_short={}
            for source,row in sorted(mq['objects'].items()):
                member=Path(source).with_suffix('.rel').name
                raw=read('w01_24t_'+member,native.MAX_OBJECT,row['rel_sha256'])
                defs,refs=native.symbols(raw,member)
                require(row['source_blob']==native.SHORT_SOURCES[source]
                        and len(raw)==row['rel_bytes']
                        and row['rel_sha256']==native.SHORT_REL_SHA256[source]
                        and row['defined_symbols']==sorted(defs)
                        and row['referenced_symbols']==sorted(refs),
                        '24T target REL identity/symbol drift: '+member)
                rows_short[source]={'defines':defs,'references':refs}
                alloc_short[source]=relocatable_area_requirements(raw,overlay=True)
            require(mq['archive_members']==[
                        Path(k).with_suffix('.rel').name for k in sorted(rows_short)]
                    and native.validate_symbol_contract(
                        rows_short,native.SOURCE_SETS['24t'][3],
                        native.SOURCE_SETS['24t'][4])==mq['unresolved_symbols']
                       ==short_ref['unresolved_symbols'],
                    '24T source/linker import contract changed')
            require(not (set(rows_short) & (set(rows)|set(rows_ext)|set(rows_qr)))
                    and native.validate_symbol_contract({
                        **rows,**rows_ext,**rows_qr,**rows_short})
                    ==p['w01_w2_relocatable_components']['unresolved_symbols'],
                    '14-module Native linker unresolved imports changed')
            native_component_count+=len(rows_short)
            link_requirements['per_object'].update(alloc_short)
            link_requirements['sum_unlinked_code_area_bytes']+=sum(
                a['code_area_bytes'] for a in alloc_short.values())
            link_requirements['sum_unlinked_direct_data_area_bytes']+=sum(
                a['direct_data_area_bytes'] for a in alloc_short.values())
            link_requirements['sum_unlinked_bit_area_bits']+=sum(
                a['bit_area_bits'] for a in alloc_short.values())
            link_requirements['sum_unlinked_overlay_declared_bytes']+=sum(
                a['overlay_area_declared_bytes'] for a in alloc_short.values())
            link_requirements['scope']='14 unlinked object area declarations including 24NOP, 24QR and 24T; no qualified target map or frame sharing'
        v_manifest=None
        rows_v={}
        if 'w01_w2_relocatable_b2ea' in p:
            require(short_manifest is not None, '24V source requires 24T source scope')
            v_ref=p['w01_w2_relocatable_b2ea']
            require(all(v_ref[k] is False for k in (
                        'replaces_24lm','replaces_24nop','replaces_24qr',
                        'replaces_24t','linked_into_original_firmware',
                        'real_hal_binding_proven','target_placement_proven')),
                    '24V incorrectly promotes/replaces Native')
            v_manifest=report('w01_24v_objects.json',v_ref['manifest_sha256'])
            mq=v_manifest
            require(mq['schema']==1 and mq['kind']=='w01-w2-target-relocatable-extension'
                    and mq['source_set']=='24v'
                    and mq['w01_source_commit']==v_ref['source_commit']==native.V_COMMIT
                    and mq['source_git_blobs']=={
                        native.SOURCE_PREFIX+k:v for k,v in native.V_SOURCES.items()}
                    and mq['compiler_source_commit']==reg.p.transfer.PIN
                    and mq['toolchain_package_sha256']==p['compiler_package_sha256']
                    and mq['target']=='mcs51' and mq['model']=='small'
                    and mq['stack_auto'] is False
                    and mq['real_sdcc_compilation_per_source']==2
                    and mq['module_count']==v_ref['module_count']==1
                    and set(mq['objects'])==set(native.V_SOURCES)
                    and mq['independent_w01_rel_sha256']==native.V_REL_SHA256
                    and mq['baseline_eight_modules_replaced'] is False
                    and mq['archive_name']==native.SOURCE_SETS['24v'][2]
                    and mq['required_unbound_hardware_api']==list(native.SOURCE_SETS['24v'][3])
                    and mq['required_sdcc_runtime_symbols']==list(native.SOURCE_SETS['24v'][4])
                    and all(mq[k] is False for k in (
                        'hal_and_rom_abi_binding_verified','target_placement_verified',
                        'standalone_firmware_built','runtime_complete',
                        'original_input_used','hardware_validated',
                        'release_approved','image_exported')),
                    '24V source provenance/scope mismatch')
            v_archive=read(mq['archive_name'],native.MAX_LIB,v_ref['archive_sha256'])
            require(len(v_archive)==mq['archive_bytes']
                    and sha(v_archive)==mq['archive_sha256'],
                    '24V archive identity mismatch')
            alloc_v={}
            for source,row in sorted(mq['objects'].items()):
                member=Path(source).with_suffix('.rel').name
                raw=read('w01_24v_'+member,native.MAX_OBJECT,row['rel_sha256'])
                defs,refs=native.symbols(raw,member)
                require(row['source_blob']==native.V_SOURCES[source]
                        and len(raw)==row['rel_bytes']
                        and row['rel_sha256']==native.V_REL_SHA256[source]
                        and row['defined_symbols']==sorted(defs)
                        and row['referenced_symbols']==sorted(refs),
                        '24V target REL identity/symbol drift: '+member)
                rows_v[source]={'defines':defs,'references':refs}
                alloc_v[source]=relocatable_area_requirements(raw,overlay=True)
            require(mq['archive_members']==[
                        Path(k).with_suffix('.rel').name for k in sorted(rows_v)]
                    and native.validate_symbol_contract(
                        rows_v,native.SOURCE_SETS['24v'][3],
                        native.SOURCE_SETS['24v'][4])==mq['unresolved_symbols']
                       ==v_ref['unresolved_symbols'],
                    '24V source/linker import contract changed')
            require(not (set(rows_v) &
                    (set(rows)|set(rows_ext)|set(rows_qr)|set(rows_short)))
                    and native.validate_symbol_contract({
                        **rows,**rows_ext,**rows_qr,**rows_short,**rows_v})
                    ==p['w01_w2_relocatable_components']['unresolved_symbols'],
                    '15-module Native linker unresolved imports changed')
            native_component_count+=len(rows_v)
            link_requirements['per_object'].update(alloc_v)
            link_requirements['sum_unlinked_code_area_bytes']+=sum(
                a['code_area_bytes'] for a in alloc_v.values())
            link_requirements['sum_unlinked_direct_data_area_bytes']+=sum(
                a['direct_data_area_bytes'] for a in alloc_v.values())
            link_requirements['sum_unlinked_bit_area_bits']+=sum(
                a['bit_area_bits'] for a in alloc_v.values())
            link_requirements['sum_unlinked_overlay_declared_bytes']+=sum(
                a['overlay_area_declared_bytes'] for a in alloc_v.values())
            link_requirements['scope']='15 unlinked object area declarations including 24NOP, 24QR, 24T and 24V; no qualified target map or frame sharing'
        pre_ref=p['native_prelink']
        pre=report('native_prelink.json',pre_ref['report_sha256'],256*1024)
        require(pre['schema']==1 and pre['kind']=='native-prelink-input-inventory'
                and pre['source_module_count']==native_component_count==(
                    15 if v_manifest is not None else
                    14 if short_manifest is not None else
                    13 if qr_manifest is not None else 11)
                and pre_ref['source_module_count']==native_component_count
                and pre['all_archive_member_bytes_verified'] is True
                and pre['unresolved_before_link']==native.validate_symbol_contract(
                    {**rows,**rows_ext,**rows_qr,**rows_short,**rows_v})
                and pre['unbound_hal_symbols']==list(native.EXPECTED_HAL)
                and pre['target_link_attempted'] is pre_ref['actual_link_attempted']
                and pre_ref['qualified_target_link'] is False
                and pre_ref['native_image_exported'] is False
                and all(pre[k] is False for k in (
                    'original_input_used','full_target_firmware_built',
                    'full_G2_qualification','hardware_validated',
                    'image_exported','release_approved','target_placement_verified',
                    'hal_binding_verified'))
                and sorted(pre['runtime_provider_evidence']['direct_provider_symbols'])
                   ==pre_ref['runtime_provider_symbols']==sorted(native.EXPECTED_SDCC_RUNTIME),
                'Native combined prelink scope mismatch')
        groups=pre['groups']
        require(len(groups)==(
                    5 if v_manifest is not None else
                    4 if short_manifest is not None else
                    3 if qr_manifest is not None else 2),
                'Native prelink source group count drift')
        for idx,(manifest,ref) in enumerate(((n,p['w01_w2_relocatable_components']),
                                             (m,ext_ref))):
            g=groups[idx]
            expected={
                k:manifest['objects'][k]['rel_sha256'] for k in manifest['objects']}
            require(g['manifest_sha256']==(
                native_pin if idx==0 else ext_ref['manifest_sha256'])
                and g['archive_sha256']==ref['archive_sha256']
                and g['source_set']==('24lm' if idx==0 else '24nop')
                and g['source_commit']==manifest['w01_source_commit']
                and {k:v['rel_sha256'] for k,v in g['objects'].items()}==expected,
                'Native prelink object/group digest disagreement')
        if qr_manifest is not None:
            g=groups[2]
            qr_ref=p['w01_w2_relocatable_qr']
            require(g['manifest_sha256']==qr_ref['manifest_sha256']
                    and g['archive_sha256']==qr_ref['archive_sha256']
                    and g['source_set']=='24qr'
                    and g['source_commit']==qr_manifest['w01_source_commit']
                    and {k:v['rel_sha256'] for k,v in g['objects'].items()}=={
                        k:qr_manifest['objects'][k]['rel_sha256']
                        for k in qr_manifest['objects']},
                    'Native 24QR prelink group/object identity changed')
        if short_manifest is not None:
            g=groups[3]
            short_ref=p['w01_w2_relocatable_short']
            require(g['manifest_sha256']==short_ref['manifest_sha256']
                    and g['archive_sha256']==short_ref['archive_sha256']
                    and g['source_set']=='24t'
                    and g['source_commit']==short_manifest['w01_source_commit']
                    and {k:v['rel_sha256'] for k,v in g['objects'].items()}=={
                        k:short_manifest['objects'][k]['rel_sha256']
                        for k in short_manifest['objects']},
                    'Native 24T prelink group/object identity changed')
        if v_manifest is not None:
            g=groups[4]
            v_ref=p['w01_w2_relocatable_b2ea']
            require(g['manifest_sha256']==v_ref['manifest_sha256']
                    and g['archive_sha256']==v_ref['archive_sha256']
                    and g['source_set']=='24v'
                    and g['source_commit']==v_manifest['w01_source_commit']
                    and {k:v['rel_sha256'] for k,v in g['objects'].items()}=={
                        k:v_manifest['objects'][k]['rel_sha256']
                        for k in v_manifest['objects']},
                    'Native 24V prelink group/object identity changed')
        if v_manifest is not None:
            require('binding_graph' in pre
                    and 'binding_graph_sha256' in pre_ref,
                    'missing Native actual-symbol binding graph')
        if 'binding_graph' in pre:
            runtime_providers=pre['runtime_provider_evidence']['direct_provider_symbols']
            graph=native_binding.make(
                {**rows,**rows_ext,**rows_qr,**rows_short,**rows_v},
                runtime_providers)
            require(pre['binding_graph']==graph
                    and pre_ref['binding_graph_sha256']==sha(batch.canonical(graph)),
                    'Native binding graph does not match independently parsed REL objects')
        else:
            require('binding_graph_sha256' not in pre_ref,
                    'native binding graph referenced without actual report')
        if 'native_compiler_abi' in p:
            ref=p['native_compiler_abi']
            require(v_manifest is not None
                    and pre_ref['actual_link_attempted'] is True
                    and ref['pinned_asm_files']==15
                    and ref['emitted_hal_callsite_count']==312
                    and ref['actual_compiler_assembly_witness'] is True
                    and all(ref[k] is False for k in (
                        'qualified_external_hal_abi','qualified_rom_abi',
                        'physical_memory_mapping_verified','image_exported')),
                    'unqualified or inconsistent Native compiler ABI attestation')
            emitted={}
            source_rel={}
            for manifest in (n,m,qr_manifest,short_manifest,v_manifest):
                require(manifest['real_sdcc_asm_emission_per_source']==2,
                        'Native assembly not compiled twice per source')
                for source,row in manifest['objects'].items():
                    raw=read('w01_abi_'+Path(source).with_suffix('.asm').name,
                             native.MAX_OBJECT,row['asm_sha256'])
                    require(len(raw)==row['asm_bytes'],
                            'emitted Native assembly size mismatch')
                    require(source not in emitted,'duplicate assembly source')
                    emitted[source]=raw
                    source_rel[source]=row['rel_sha256']
            actual_rel={k:{**v,'rel_sha256':source_rel[k]}
                        for group in pre['groups']
                        for k,v in group['objects'].items()}
            require(set(actual_rel)==set(emitted),
                    'compiler ABI source object inventory mismatch')
            computed=native_abi.make(emitted,actual_rel,pre['binding_graph'])
            recorded=report('native_compiler_abi.json',ref['report_sha256'],256*1024)
            require(recorded==computed
                    and recorded['object_count']==15
                    and recorded['emitted_hal_callsite_count']==312
                    and recorded['xwrite_second_param_mov_count']==181
                    and recorded['dptr_prelude_observed_count']==312
                    and sum(v for k,v in recorded['hal_call_and_tail_branch_counts'].items()
                            if k.startswith('ljmp '))==10,
                    'compiler emitted HAL caller ABI differs from saved exact ASM')
        else:
            require(not any(
                'asm_sha256' in row or 'asm_bytes' in row
                for manifest in (n,m,qr_manifest,short_manifest,v_manifest)
                if manifest is not None for row in manifest['objects'].values()),
                'uncatalogued SDCC ASM artifact without ABI attestation')
        if 'native_w2_append_audit' in p:
            a=p['native_w2_append_audit']
            require('native_compiler_abi' in p and v_manifest is not None
                    and pre_ref['actual_link_attempted'] is True
                    and a['append_only_excess_bytes']==743
                    and a['native_unlinked_cseg_declared_bytes']==9090
                    and a['original_ghidra_w2_code_sha256']==
                         native_placement.ORIGINAL_W2_CODE_SHA256
                    and a['reference_git_blob']==native_placement.REFERENCE_BLOB
                    and all(a[k] is False for k in (
                        'append_only_fits','real_physical_placement_proven',
                        'original_tail_known_unused','target_image_exported')),
                    'unqualified W2 append-only placement claim')
            computed=native_placement.audit(
                link_requirements['per_object'],
                link_requirements['sum_unlinked_code_area_bytes'])
            recorded=report('native_w2_tail_capacity.json',a['report_sha256'])
            require(recorded==computed
                    and recorded['optimistic_post_original_tail_upper_bound_bytes']==8347
                    and recorded['native_cseg_excess_over_maximum_tail_bytes']==743
                    and recorded['append_only_preserving_entire_original_window_fits'] is False
                    and recorded['physical_w2_code_map_verified'] is False,
                    'append-only W2 tail audit does not match actual pinned Native REL declarations')
        decl=pre['unlinked_area_declarations']
        require(decl['code_bytes_sum']==link_requirements['sum_unlinked_code_area_bytes']
                and decl['direct_data_bytes_sum']==link_requirements['sum_unlinked_direct_data_area_bytes']
                and decl['bit_area_bits_sum']==link_requirements['sum_unlinked_bit_area_bits']
                and decl['overlay_bytes_sum']==link_requirements['sum_unlinked_overlay_declared_bytes'],
                'prelink allocation requirements mismatch')
        if pre_ref['actual_link_attempted'] is True:
            d=pre['provisional_link_diagnostic']
            require(d['actual_sdcc_link_executed'] is True
                    and d['link_exit_code']==1 and d['link_completed'] is False
                    and d['qualified_target_layout'] is False
                    and d['qualified_hal_binding'] is False
                    and d['intermediate_images_retained'] is False
                    and d['firmware_image_exported'] is False
                    and d['unresolved_hardware_symbols']==sorted(native.EXPECTED_HAL)
                    and sorted(d['runtime_definitions_resolved_by_linker'])==sorted(
                        native.EXPECTED_SDCC_RUNTIME)
                    and all(v['map_definition_seen'] is True for v in
                            d['runtime_definitions_resolved_by_linker'].values()),
                    'provisional linker diagnostic incorrectly promoted')
        else:
            require('provisional_link_diagnostic' not in pre,
                    'unregistered linker diagnostic')
    else:
        require('native_prelink' not in p
                and 'w01_w2_relocatable_qr' not in p
                and 'w01_w2_relocatable_short' not in p
                and 'w01_w2_relocatable_b2ea' not in p
                and 'native_compiler_abi' not in p
                and 'native_w2_append_audit' not in p,
                'unregistered native prelink or 24QR/24T/24V or ABI/placement pointer')
    require({x.name for x in root.iterdir()} == set(files), 'unexpected artifact directory entries')
    return {'kind':'saved-source-build-identity-review','files_sha256':files,
            'registered_profile_count':len(b['profiles']),
            'native_component_count':native_component_count,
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
