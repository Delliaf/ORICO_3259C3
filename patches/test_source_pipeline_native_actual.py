#!/usr/bin/env python3
"""Actual 11-module one-command source build reproducibility and refusal checks.

Requires two already-completed independent owner-lab build-source outputs.
Does not read or modify the original SPI/ZIP, run compiler, pack, or export.
"""
import argparse
import hashlib
import json
from pathlib import Path
import shutil
import tempfile

import source_artifacts as verify


def check(ok, text):
    if not ok:
        raise AssertionError(text)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def canonical(obj):
    return (json.dumps(obj,sort_keys=True,indent=2)+'\n').encode()


def inspect(root, pipeline_pin=None, native_pin=None):
    if pipeline_pin is None:
        pipeline_pin=digest((root/'pipeline.json').read_bytes())
    if native_pin is None:
        native_pin=digest((root/'w01_objects.json').read_bytes())
    return verify.inspect(root,pipeline_pin,native_pin)


def run(first, second, historical):
    f=first.resolve(strict=True)
    s=second.resolve(strict=True)
    h=historical.resolve(strict=True)
    first_files={x.name:digest(x.read_bytes()) for x in f.iterdir()}
    second_files={x.name:digest(x.read_bytes()) for x in s.iterdir()}
    check(first_files==second_files and len(first_files)==20,
          'two full real source-driven builds do not match')
    a=inspect(f)
    b=inspect(s)
    check(a==b and a['native_component_count']==11
          and a['registered_profile_count']==10,
          'saved 11-module verifier differs across fresh builds')
    req=a['native_link_input_requirements']
    check(len(req['per_object'])==11
          and req['sum_unlinked_code_area_bytes']==8406
          and req['sum_unlinked_direct_data_area_bytes']==50
          and req['sum_unlinked_bit_area_bits']==3
          and req['sum_unlinked_overlay_declared_bytes']==6,
          'combined relocation areas not verified')
    pre=json.loads((f/'native_prelink.json').read_text())
    check(pre['target_link_attempted'] is True
          and pre['provisional_link_diagnostic']['link_exit_code']==1
          and pre['provisional_link_diagnostic']['link_completed'] is False
          and len(pre['runtime_provider_evidence']['direct_provider_symbols'])==4,
          'real provisional linking was incorrectly promoted')
    for p in (f,s):
        check(not any(x.suffix in ('.bin','.ihx','.map','.hex')
                      for x in p.iterdir()), 'unqualified image/map leaked')
    old_names=('modules.json','compiler.json','batch.json',
               'w01_objects.json','w01_semantic_w2.lib',
               *(x.name for x in f.iterdir() if x.name.startswith('w01_jm_')))
    for name in old_names:
        check((f/name).read_bytes()==(h/name).read_bytes(),
              'historical source/profile payload drift: '+name)

    rejected=[]
    pin=digest((f/'pipeline.json').read_bytes())
    npin=digest((f/'w01_objects.json').read_bytes())
    with tempfile.TemporaryDirectory(prefix='w08-49-verify-refusal-') as name:
        target=Path(name)/'saved'
        shutil.copytree(f,target)
        def refuse(label, expected, ppin=pin, n=npin):
            try:
                verify.inspect(target,ppin,n)
            except ValueError as exc:
                check(expected in str(exc),label+': '+str(exc))
                rejected.append(label)
            else:
                raise AssertionError('unsafe condition accepted: '+label)

        refuse('wrong-pipeline-pin','artifact digest mismatch: pipeline.json',
               ppin='0'*64)
        refuse('wrong-base-pin','artifact digest mismatch: w01_objects.json',
               n='0'*64)
        for label,filename in (
            ('mutated-extension-object','w01_24nop_jm_w2_long_submit24.rel'),
            ('mutated-extension-archive','w01_semantic_w2_24nop.lib'),
            ('mutated-extension-manifest','w01_24nop_objects.json'),
            ('mutated-joint-prelink','native_prelink.json')):
            path=target/filename
            raw=path.read_bytes()
            path.write_bytes(raw[:-1]+bytes([raw[-1]^1]))
            refuse(label,'artifact digest mismatch: '+filename)
            path.write_bytes(raw)
        extra=target/'unauthorized.map'
        extra.write_text('unregistered fake image')
        refuse('unexpected-output','unexpected artifact directory entries')
        extra.unlink()
        for label,key,value,expected in (
            ('false-link-qualification','qualified_target_link',True,
             'Native combined prelink scope mismatch'),
            ('false-probe-status','actual_link_attempted',False,
             'Native combined prelink scope mismatch')):
            p=target/'pipeline.json'
            original=p.read_bytes()
            v=json.loads(original)
            v['native_prelink'][key]=value
            p.write_bytes(canonical(v))
            refuse(label,expected,ppin=digest(p.read_bytes()))
            p.write_bytes(original)
        p=target/'pipeline.json'
        original=p.read_bytes()
        v=json.loads(original)
        v['w01_w2_relocatable_extension']['replaces_24lm']=True
        p.write_bytes(canonical(v))
        refuse('false-extension-replacement','extension falsely promoted',
               ppin=digest(p.read_bytes()))
        p.write_bytes(original)
        check(inspect(target)==a,'restored source report no longer verifies')
    return {'kind':'w08.49-owner-local-source-driven-native-extension',
            'result':'pass','separate_real_pipeline_runs':2,
            'saved_file_count':len(first_files),
            'registered_profile_count':a['registered_profile_count'],
            'native_source_object_count':a['native_component_count'],
            'historical_payloads_unchanged':len(old_names),
            'saved_files_sha256':first_files,
            'negative_controls':rejected,
            'full_target_firmware_built':False,
            'native_link_qualified':False,
            'hardware_validated':False,'image_exported':False,
            'release_approved':False}


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--first-dir',type=Path,required=True)
    p.add_argument('--second-dir',type=Path,required=True)
    p.add_argument('--historical-dir',type=Path,required=True)
    a=p.parse_args()
    print(json.dumps(run(a.first_dir,a.second_dir,a.historical_dir),
                     sort_keys=True,indent=2))
