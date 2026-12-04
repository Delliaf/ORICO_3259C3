#!/usr/bin/env python3
"""W08.50 actual full Native-13 source pipeline, backward oracle and tamper tests.

Must receive two already-completed owner-private full source-driven builds.
No compiler, original firmware, physical link, programming or export.
"""
import argparse
import hashlib
import json
from pathlib import Path
import shutil
import tempfile

import source_artifacts as verify


def check(ok, label):
    if not ok:
        raise AssertionError(label)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def canonical(v):
    return (json.dumps(v,sort_keys=True,indent=2)+'\n').encode()


def inspect(root):
    return verify.inspect(
        root,digest((root/'pipeline.json').read_bytes()),
        digest((root/'w01_objects.json').read_bytes()))


def run(first, second, prior):
    first=first.resolve(strict=True)
    second=second.resolve(strict=True)
    prior=prior.resolve(strict=True)
    a=inspect(first)
    b=inspect(second)
    check(a==b and a['registered_profile_count']==10
          and a['native_component_count']==13, 'two real builds verifier mismatch')
    inventory=a['files_sha256']
    check(len(inventory)==24, 'real full builder output count')
    check(inventory=={f.name:digest(f.read_bytes()) for f in second.iterdir()},
          'second real source compilation produced different bytes')
    req=a['native_link_input_requirements']
    check(len(req['per_object'])==13
          and req['sum_unlinked_code_area_bytes']==8862
          and req['sum_unlinked_direct_data_area_bytes']==50
          and req['sum_unlinked_bit_area_bits']==3
          and req['sum_unlinked_overlay_declared_bytes']==13,
          '13-rel target declared areas changed')
    p=json.loads((first/'pipeline.json').read_bytes())
    pre=json.loads((first/'native_prelink.json').read_bytes())
    diag=pre['provisional_link_diagnostic']
    check(p['w01_w2_relocatable_qr']['module_count']==2
          and p['native_prelink']['source_module_count']==13
          and pre['source_module_count']==13
          and len(pre['groups'])==3
          and [g['source_set'] for g in pre['groups']]==['24lm','24nop','24qr'],
          'source manifest grouping/provenance')
    check(pre['named_definitions']==23
          and diag['actual_sdcc_link_executed'] is True
          and diag['link_exit_code']==1 and diag['link_completed'] is False
          and diag['listing_files_absent']==16
          and diag['unresolved_hardware_reference_count']==35
          and diag['unresolved_hardware_symbols']==sorted(
              verify.native.EXPECTED_HAL)
          and sorted(diag['runtime_definitions_resolved_by_linker'])==sorted(
              verify.native.EXPECTED_SDCC_RUNTIME),
          '13-rel real linker/ABI boundary changed')
    check(all(pre[k] is False for k in (
        'target_placement_verified','hal_binding_verified','full_target_firmware_built',
        'full_G2_qualification','hardware_validated','image_exported',
        'release_approved')), 'false target promotion')
    priorfiles={x.name:digest(x.read_bytes()) for x in prior.iterdir()}
    same={n for n in priorfiles if n in inventory and priorfiles[n]==inventory[n]}
    check(len(same)==18
          and set(priorfiles)-same=={'pipeline.json','native_prelink.json'},
          'W08.49 build payload changed unexpectedly')
    for root in (first,second):
        check(not any(p.suffix in ('.hex','.ihx','.bin','.map')
                      for p in root.iterdir()), 'unqualified image leaked')
    denied=[]
    trusted=digest((first/'pipeline.json').read_bytes())
    native=digest((first/'w01_objects.json').read_bytes())
    with tempfile.TemporaryDirectory(prefix='w08-50-refusal-') as name:
        target=Path(name)/'copy'
        shutil.copytree(first,target)
        def refuse(label,expected,pin=trusted,npin=native):
            try:
                verify.inspect(target,pin,npin)
            except ValueError as exc:
                check(expected in str(exc),label+': '+str(exc))
                denied.append(label)
            else:
                raise AssertionError('unsafe condition accepted: '+label)
        for label,path in (
            ('mutated-24qr-rel','w01_24qr_jm_w2_irq_completion24.rel'),
            ('mutated-d4c7-rel','w01_24qr_jm_w2_d4c7_effect24.rel'),
            ('mutated-24qr-archive','w01_semantic_w2_24qr.lib'),
            ('mutated-24qr-manifest','w01_24qr_objects.json'),
            ('mutated-three-way-link-inventory','native_prelink.json')):
            file=target/path
            previous=file.read_bytes()
            file.write_bytes(previous[:-1]+bytes([previous[-1]^1]))
            refuse(label,'artifact digest mismatch: '+path)
            file.write_bytes(previous)
        refuse('false-pipeline-pin','artifact digest mismatch: pipeline.json',
               pin='0'*64)
        refuse('false-base-manifest-pin','artifact digest mismatch: w01_objects.json',
               npin='0'*64)
        extra=target/'new-unregistered.ihx'
        extra.write_text('nonqualified image')
        refuse('unregistered-target-image','unexpected artifact directory entries')
        extra.unlink()
        for label,field,value,expected in (
            ('forged-24qr-replaces-24lm','replaces_24lm',True,
             '24QR incorrectly promotes/replaces Native'),
            ('forged-24qr-replaces-24nop','replaces_24nop',True,
             '24QR incorrectly promotes/replaces Native'),
            ('forged-24qr-hal','real_hal_binding_proven',True,
             '24QR incorrectly promotes/replaces Native')):
            report=target/'pipeline.json'
            old=report.read_bytes()
            q=json.loads(old)
            q['w01_w2_relocatable_qr'][field]=value
            report.write_bytes(canonical(q))
            refuse(label,expected,pin=digest(report.read_bytes()))
            report.write_bytes(old)
        report=target/'pipeline.json'
        old=report.read_bytes()
        q=json.loads(old)
        q['native_prelink']['qualified_target_link']=True
        report.write_bytes(canonical(q))
        refuse('forged-linked-native','Native combined prelink scope mismatch',
               pin=digest(report.read_bytes()))
        report.write_bytes(old)
        report=target/'native_prelink.json'
        old=report.read_bytes()
        q=json.loads(old)
        q['groups'][2]['archive_sha256']='0'*64
        report.write_bytes(canonical(q))
        pfile=target/'pipeline.json'
        pold=pfile.read_bytes()
        p=json.loads(pold)
        p['native_prelink']['report_sha256']=digest(report.read_bytes())
        pfile.write_bytes(canonical(p))
        refuse('forged-24qr-group-crossreport',
               'Native 24QR prelink group/object identity changed',
               pin=digest(pfile.read_bytes()))
        report.write_bytes(old)
        pfile.write_bytes(pold)
        check(inspect(target)==a,'restored W08.50 report mismatch')
    return {
        'kind':'W08.50-full-source-driven-13-original-W01-target-components',
        'result':'pass',
        'real_complete_source_build_runs':2,
        'registered_historical_profiles':10,
        'w01_24lm_modules':8,'w01_24nop_modules':3,'w01_24qr_modules':2,
        'native_compiler_objects':13,
        'actual_sdcc_linker_executed':True,
        'native_link_qualified':False,
        'saved_file_count':len(inventory),
        'prior_W08_49_saved_files_preserved':len(same),
        'saved_file_sha256':inventory,
        'negative_controls':denied,
        'linker_unresolved_hal':diag['unresolved_hardware_symbols'],
        'pipeline_sha256':inventory['pipeline.json'],
        'native_prelink_sha256':inventory['native_prelink.json'],
        'full_target_firmware_built':False,
        'hardware_validated':False,'image_exported':False,
        'release_approved':False
    }


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--first-dir',required=True,type=Path)
    p.add_argument('--second-dir',required=True,type=Path)
    p.add_argument('--prior-dir',required=True,type=Path)
    a=p.parse_args()
    print(json.dumps(run(a.first_dir,a.second_dir,a.prior_dir),
                     sort_keys=True,indent=2))
