#!/usr/bin/env python3
"""W08.54 two real owner-original full builds + source-pinned W2 tail audit tests.

Never proves a *physical* free CODE tail, does not flash, patch, link a
complete ROM or deliver target images. GHIDRA source provenance pinned.
"""
import argparse
import hashlib
import json
from pathlib import Path
import shutil
import tempfile

import source_artifacts as verify
import native_placement


def check(ok, reason):
    if not ok:
        raise AssertionError(reason)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def canonical(obj):
    return (json.dumps(obj,sort_keys=True,indent=2)+'\n').encode()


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
    files=a['files_sha256']
    check(a==b and len(files)==47
          and files=={p.name:digest(p.read_bytes()) for p in second.iterdir()},
          'two actual complete original-driven CODE placement audits must be identical')
    check(a['registered_profile_count']==10 and a['native_component_count']==15,
          'W08.54 source/profile scope drift')
    old={x.name:digest(x.read_bytes()) for x in prior.iterdir()}
    same={k for k in old if files.get(k)==old[k]}
    changed=set(old)-same
    check(len(same)==45 and changed=={'pipeline.json'},
          'previous W08.53 original-driven build payload changed')
    check(set(files)-set(old)=={'native_w2_tail_capacity.json'},
          'audit added an unregistered saved payload')
    p=json.loads((first/'pipeline.json').read_bytes())
    pre=json.loads((first/'native_prelink.json').read_bytes())
    result=json.loads((first/'native_w2_tail_capacity.json').read_bytes())
    check(p['native_w2_append_audit']['report_sha256']==files['native_w2_tail_capacity.json']
          and p['native_w2_append_audit']['append_only_fits'] is False
          and p['native_w2_append_audit']['real_physical_placement_proven'] is False
          and result['reference_provenance']['source_git_blob']==native_placement.REFERENCE_BLOB
          and result['reference_provenance']['original_w2_code_sha256']==
          native_placement.ORIGINAL_W2_CODE_SHA256
          and result['original_preserved_logical_window_bytes']==57189
          and result['optimistic_post_original_tail_upper_bound_bytes']==8347
          and result['native_unlinked_cseg_declared_bytes']==9090
          and result['native_source_object_count']==15
          and result['native_cseg_excess_over_maximum_tail_bytes']==743
          and result['append_only_preserving_entire_original_window_fits'] is False
          and result['original_bytes_beyond_df64_proven_unused'] is False
          and result['target_code_bank_routing_known'] is False
          and pre['unlinked_area_declarations']['code_bytes_sum']==9090,
          'actual original/Native single-logical-CODE nonfit proof drift')
    check(all(result[k] is False for k in (
            'original_image_complete_outside_window',
            'additional_runtime_hal_startup_code_budget_qualified',
            'replacement_original_sections_qualified',
            'some_other_physical_placement_proven',
            'physical_w2_code_map_verified',
            'standalone_target_link_qualified',
            'flashable_firmware_generated',
            'hardware_validated','image_exported','release_approved')),
          'hypothetical append-only proof promoted to physical ROM/bank/image')
    for root in (first,second):
        check(sum(x.suffix=='.asm' for x in root.iterdir())==15
              and not any(x.suffix in ('.hex','.ihx','.bin','.map')
                          for x in root.iterdir()),
              'ABI source missing or fabricated release image exported')

    denied=[]
    trusted=digest((first/'pipeline.json').read_bytes())
    native=digest((first/'w01_objects.json').read_bytes())
    with tempfile.TemporaryDirectory(prefix='w08-54-tail-refusal-') as name:
        target=Path(name)/'saved'
        shutil.copytree(first,target)

        def refuse(label,expected,pin=trusted,npin=native):
            try:
                verify.inspect(target,pin,npin)
            except ValueError as exc:
                check(expected in str(exc),label+': '+str(exc))
                denied.append(label)
            else:
                raise AssertionError('unsafe condition accepted: '+label)

        def flip(path,label):
            file=target/path
            previous=file.read_bytes()
            file.write_bytes(previous[:-1]+bytes([previous[-1]^1]))
            refuse(label,'artifact digest mismatch: '+path)
            file.write_bytes(previous)

        for file in (
            'native_w2_tail_capacity.json','native_prelink.json',
            'w01_24v_jm_w2_b2ea_tail24.rel',
            'w01_abi_jm_w2_status24.asm'):
            flip(file,'mutate-'+file)
        refuse('false-trusted-root-sha',
               'artifact digest mismatch: pipeline.json',pin='0'*64)
        refuse('false-trusted-native-base-sha',
               'artifact digest mismatch: w01_objects.json',npin='0'*64)
        extra=target/'new-firmware.ihx'
        extra.write_text('this is not qualified firmware')
        refuse('unregistered-target-image','unexpected artifact directory entries')
        extra.unlink()

        def rewrite_pipeline(mutate):
            file=target/'pipeline.json'
            old=file.read_bytes()
            obj=json.loads(old)
            mutate(obj)
            file.write_bytes(canonical(obj))
            return file,old

        for label,key,value in (
            ('forged-feasible-code-fit','append_only_fits',True),
            ('forged-physical-placement','real_physical_placement_proven',True),
            ('forged-original-tail-unused','original_tail_known_unused',True),
            ('forged-target-image','target_image_exported',True),
            ('forged-nonfit-overflow','append_only_excess_bytes',0),
            ('forged-native-area-byte-sum','native_unlinked_cseg_declared_bytes',8347),
            ('forged-original-ghidra-code-hash','original_ghidra_w2_code_sha256','0'*64),
            ('forged-original-evidence-blob','reference_git_blob','0'*40)):
            file,old=rewrite_pipeline(
                lambda x:x['native_w2_append_audit'].__setitem__(key,value))
            refuse(label,'unqualified W2 append-only placement claim',
                   pin=digest(file.read_bytes()))
            file.write_bytes(old)

        def forge_nested(label,mutate):
            report=target/'native_w2_tail_capacity.json'
            old_report=report.read_bytes()
            obj=json.loads(old_report)
            mutate(obj)
            report.write_bytes(canonical(obj))
            outer=target/'pipeline.json'
            old_outer=outer.read_bytes()
            q=json.loads(old_outer)
            q['native_w2_append_audit']['report_sha256']=digest(report.read_bytes())
            outer.write_bytes(canonical(q))
            refuse(label,
                   'append-only W2 tail audit does not match actual pinned Native REL declarations',
                   pin=digest(outer.read_bytes()))
            report.write_bytes(old_report)
            outer.write_bytes(old_outer)

        for label,mutate in (
            ('forged-tail-available-more',
             lambda x:x.__setitem__('optimistic_post_original_tail_upper_bound_bytes',9000)),
            ('forged-native-code-shorter',
             lambda x:x.__setitem__('native_unlinked_cseg_declared_bytes',8000)),
            ('forged-external-bank-proven',
             lambda x:x.__setitem__('some_other_physical_placement_proven',True)),
            ('forged-physical-code-map',
             lambda x:x.__setitem__('physical_w2_code_map_verified',True)),
            ('forged-target-image-complete',
             lambda x:x.__setitem__('flashable_firmware_generated',True)),
            ('forged-ghidra-evidence-claim',
             lambda x:x['reference_provenance'].__setitem__(
                'bytes_above_window_proven_unused',True)),
            ('forged-cseg-source-length',
             lambda x:x['native_unlinked_cseg_by_source'].__setitem__(
                'jm_w2_status24.c',1000)),
        ):
            forge_nested(label,mutate)

        # Even if the source result is locally replaced, reject changed
        # original GHIDRA provenance before trusting its JSON or length.
        source=native_placement.REFERENCE
        orig=source.read_bytes()
        patched=Path(name)/'ghidra-forged.json'
        obj=json.loads(orig)
        obj['scope']=obj['scope'].replace('57189-byte CODE','56000-byte CODE')
        patched.write_bytes(canonical(obj))
        native_placement.REFERENCE=patched
        try:
            refuse('forged-original-ghidra-source-file',
                   'independent GHIDRA source provenance Git blob mismatch')
        finally:
            native_placement.REFERENCE=source
        check(inspect(target)==a,'original audited saved artifact restoration failed')
    return {
        'kind':'W08.54-real-native-append-only-single-logical-code-no-fit',
        'result':'pass',
        'complete_original_driven_source_builds':2,
        'saved_file_count':len(files),
        'prior_W08_53_saved_files_preserved':len(same),
        'native_w2_source_objects':15,
        'original_w2_ghidra_window_bytes':57189,
        'optimistic_tail_upper_bound_bytes':8347,
        'actual_native_unlinked_cseg_bytes':9090,
        'strict_append_only_overflow_at_least_bytes':743,
        'negative_controls':denied,
        'negative_count':len(denied),
        'saved_file_sha256':files,
        'pipeline_sha256':files['pipeline.json'],
        'w2_tail_audit_sha256':files['native_w2_tail_capacity.json'],
        'physical_placement_verified':False,
        'final_firmware_link_completed':False,
        'image_exported':False,
        'hardware_validated':False,'release_approved':False
    }


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--first-dir',type=Path,required=True)
    p.add_argument('--second-dir',type=Path,required=True)
    p.add_argument('--prior-dir',type=Path,required=True)
    a=p.parse_args()
    print(json.dumps(run(a.first_dir,a.second_dir,a.prior_dir),
                     sort_keys=True,indent=2))
