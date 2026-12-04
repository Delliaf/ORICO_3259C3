#!/usr/bin/env python3
"""W08.53 actual original-driven ABI capture: two full builds + forgery controls.

Read only except temporary copies of saved research evidence. Never handles
production disks/flash, target ROM, physical HAL or candidate firmware.
"""
import argparse
import hashlib
import json
from pathlib import Path
import shutil
import tempfile

import source_artifacts as verify
import native_abi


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
    check(a==b and len(files)==46
          and files=={p.name:digest(p.read_bytes()) for p in second.iterdir()},
          'two actual complete original-driven ABI builds must be byte-identical')
    check(a['registered_profile_count']==10 and a['native_component_count']==15,
          'source/profile Native scope drift')
    old={x.name:digest(x.read_bytes()) for x in prior.iterdir()}
    same={k for k in old if files.get(k)==old[k]}
    changed=set(old)-same
    check(len(same)==23 and changed=={
          'pipeline.json','native_prelink.json','w01_objects.json',
          'w01_24nop_objects.json','w01_24qr_objects.json',
          'w01_24t_objects.json','w01_24v_objects.json'},
          'previous real source build changed non-provenance outputs')
    p=json.loads((first/'pipeline.json').read_bytes())
    pre=json.loads((first/'native_prelink.json').read_bytes())
    abi=json.loads((first/'native_compiler_abi.json').read_bytes())
    check(p['native_compiler_abi']['pinned_asm_files']==15
          and p['native_compiler_abi']['emitted_hal_callsite_count']==312
          and p['native_compiler_abi']['qualified_external_hal_abi'] is False
          and pre['source_module_count']==15
          and abi['object_count']==15
          and abi['emitted_hal_callsite_count']==312
          and abi['xwrite_second_param_mov_count']==181
          and abi['dptr_prelude_observed_count']==312
          and abi['hal_call_and_tail_branch_counts']=={
              'lcall _jm_cread':3,'lcall _jm_xread':128,
              'lcall _jm_xwrite':171,'ljmp _jm_xwrite':10},
          'observed real SDCC caller-side ABI witness mismatch')
    check(all(abi[k] is False for k in (
          'external_hal_provider_found','hal_implementation_verified',
          'callee_side_abi_verified','return_register_contract_proven',
          'irq_and_stack_reentrancy_proven','physical_xdata_semantics_verified',
          'real_code_bank_placement_verified','rom_abi_verified',
          'complete_native_image_built','hardware_validated','image_exported')),
          'ABI caller-side witness falsely promoted')
    for root in (first,second):
        check(sum(x.suffix=='.asm' for x in root.iterdir())==15
              and not any(x.suffix in ('.hex','.ihx','.bin','.map')
                          for x in root.iterdir()),
              'missing emitted ASM or unqualified image leaked')

    denied=[]
    trusted=digest((first/'pipeline.json').read_bytes())
    native=digest((first/'w01_objects.json').read_bytes())
    with tempfile.TemporaryDirectory(prefix='w08-53-abi-refusal-') as name:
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
            'w01_abi_jm_w2_b2ea_tail24.asm',
            'w01_abi_jm_w2_status24.asm',
            'w01_abi_jm_w2_irq_completion24.asm',
            'native_compiler_abi.json',
            'w01_24v_objects.json',
            'w01_24nop_objects.json'):
            flip(file,'corrupt-'+file)

        refuse('wrong-trusted-outer-pin',
               'artifact digest mismatch: pipeline.json',pin='0'*64)
        refuse('wrong-trusted-original-base-pin',
               'artifact digest mismatch: w01_objects.json',npin='0'*64)
        extra=target/'unqualified_native.ihx'
        extra.write_text('fake target firmware')
        refuse('unexpected-firmware-output',
               'unexpected artifact directory entries')
        extra.unlink()

        def rewrite_pipeline(mutate):
            file=target/'pipeline.json'
            old=file.read_bytes()
            data=json.loads(old)
            mutate(data)
            file.write_bytes(canonical(data))
            return file,old

        for label,key in (
            ('forged-callee-abi','qualified_external_hal_abi'),
            ('forged-rom-abi','qualified_rom_abi'),
            ('forged-physical-mmio','physical_memory_mapping_verified'),
            ('forged-image-export','image_exported')):
            file,old= rewrite_pipeline(
                lambda x:x['native_compiler_abi'].__setitem__(key,True))
            refuse(label,'unqualified or inconsistent Native compiler ABI attestation',
                   pin=digest(file.read_bytes()))
            file.write_bytes(old)

        def rewrite_nested(mutate):
            report=target/'native_compiler_abi.json'
            old_report=report.read_bytes()
            data=json.loads(old_report)
            mutate(data)
            report.write_bytes(canonical(data))
            pipeline=target/'pipeline.json'
            old_pipeline=pipeline.read_bytes()
            p=json.loads(old_pipeline)
            p['native_compiler_abi']['report_sha256']=digest(report.read_bytes())
            pipeline.write_bytes(canonical(p))
            return report,old_report,pipeline,old_pipeline

        for label,modify in (
            ('forged-static-callsite-count',
             lambda x:x.__setitem__('emitted_hal_callsite_count',311)),
            ('forged-tail-branch-count',
             lambda x:x['hal_call_and_tail_branch_counts'].__setitem__(
                  'ljmp _jm_xwrite',9)),
            ('forged-source-assembly-owner',
             lambda x:x['per_source']['jm_w2_b2ea_tail24.c'].__setitem__(
                  'asm_sha256','0'*64)),
        ):
            report,old_report,pfile,old_pipeline=rewrite_nested(modify)
            refuse(label,
                   'compiler emitted HAL caller ABI differs from saved exact ASM',
                   pin=digest(pfile.read_bytes()))
            report.write_bytes(old_report)
            pfile.write_bytes(old_pipeline)

        # A stronger attack recomputes *all* four affected checksums:
        # emitted ASM, source manifest, prelink group report and outer pipeline,
        # plus ABI report. It must still be rejected against the 15 pinned
        # exact compiler/source witnesses, not only circular JSON hashes.
        asmfile=target/'w01_abi_jm_w2_b2ea_tail24.asm'
        old_asm=asmfile.read_bytes()
        asmfile.write_bytes(old_asm+b'; forged compiler line\n')
        manfile=target/'w01_24v_objects.json'
        old_man=manfile.read_bytes()
        manifest=json.loads(old_man)
        row=manifest['objects']['jm_w2_b2ea_tail24.c']
        row['asm_sha256']=digest(asmfile.read_bytes())
        row['asm_bytes']=len(asmfile.read_bytes())
        manfile.write_bytes(canonical(manifest))
        prefile=target/'native_prelink.json'
        old_pre=prefile.read_bytes()
        predata=json.loads(old_pre)
        predata['groups'][4]['manifest_sha256']=digest(manfile.read_bytes())
        prefile.write_bytes(canonical(predata))
        report=target/'native_compiler_abi.json'
        old_report=report.read_bytes()
        obj=json.loads(old_report)
        objrow=obj['per_source']['jm_w2_b2ea_tail24.c']
        objrow['asm_sha256']=digest(asmfile.read_bytes())
        objrow['asm_bytes']=len(asmfile.read_bytes())
        report.write_bytes(canonical(obj))
        pipeline=target/'pipeline.json'
        old_pipeline=pipeline.read_bytes()
        obj=json.loads(old_pipeline)
        obj['w01_w2_relocatable_b2ea']['manifest_sha256']=digest(manfile.read_bytes())
        obj['native_prelink']['report_sha256']=digest(prefile.read_bytes())
        obj['native_compiler_abi']['report_sha256']=digest(report.read_bytes())
        pipeline.write_bytes(canonical(obj))
        refuse('fully-rehashed-forged-compiler-assembly',
               'emitted SDCC assembly differs from pinned exact compiler witness',
               pin=digest(pipeline.read_bytes()))
        for file,old in (
            (asmfile,old_asm),(manfile,old_man),(prefile,old_pre),
            (report,old_report),(pipeline,old_pipeline)):
            file.write_bytes(old)
        check(inspect(target)==a,'restored W08.53 saved artifacts no longer verify')

    # Exercise exact compiler ABI semantics rather than only fixed checksums:
    # with a deliberately locally re-pinned forged .asm, deleting the
    # second argument assignment must still be rejected by the parser.
    samples={x.stem.removeprefix('w01_abi_')+'.c':x.read_bytes()
             for x in first.glob('w01_abi_*.asm')}
    source_rows={k:v for g in pre['groups'] for k,v in g['objects'].items()}
    modified=dict(samples)
    source='jm_w2_b2ea_tail24.c'
    before=modified[source]
    check(b'mov\t_jm_xwrite_PARM_2,#0x21' in before,
          'expected actual second-parameter witness not present')
    modified[source]=before.replace(b'mov\t_jm_xwrite_PARM_2,#0x21',
                                    b'mov\tr0,#0x21',1)
    original_pin=native_abi.ASM_SHA256[source]
    native_abi.ASM_SHA256[source]=digest(modified[source])
    try:
        try:
            native_abi.make(modified,source_rows,pre['binding_graph'])
        except ValueError as exc:
            check('SDCC global second-parameter write/call drift' in str(exc),
                  'param-ABI counterfactual rejected for wrong reason')
            denied.append('compiler-abi-counterfactual-param-clobber')
        else:
            raise AssertionError('modified second-parameter assembly accepted')
    finally:
        native_abi.ASM_SHA256[source]=original_pin

    return {
        'kind':'W08.53-actual-sdcc-caller-abi-full-original-builder',
        'result':'pass',
        'complete_real_original_driven_builds':2,
        'saved_file_count':46,
        'compiler_generated_asm_files':15,
        'pinned_w01_target_rel_objects':15,
        'registered_historical_profiles':10,
        'prior_W08_52_saved_files_preserved':23,
        'static_emitted_hal_callsite_count':312,
        'static_xwrite_second_param_assignments':181,
        'static_dptr_caller_preludes':312,
        'static_xwrite_tail_branches':10,
        'refusal_count':len(denied),
        'negative_controls':denied,
        'saved_file_sha256':files,
        'compiler_abi_report_sha256':files['native_compiler_abi.json'],
        'pipeline_sha256':files['pipeline.json'],
        'actual_target_link_succeeded':False,
        'physical_abi_verified':False,
        'image_exported':False,
        'hardware_validated':False,'release_approved':False,
    }


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--first-dir',type=Path,required=True)
    p.add_argument('--second-dir',type=Path,required=True)
    p.add_argument('--prior-dir',type=Path,required=True)
    a=p.parse_args()
    print(json.dumps(run(a.first_dir,a.second_dir,a.prior_dir),
                     sort_keys=True,indent=2))
