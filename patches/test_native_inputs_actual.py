#!/usr/bin/env python3
"""Regression against actual compiled/persisted W01 inputs, not firmware."""
import argparse
import json
from pathlib import Path
import shutil
import tempfile

import native_inputs as n


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--base-pipeline',type=Path,required=True)
    p.add_argument('--base-components',type=Path,required=True)
    p.add_argument('--base-sha256',required=True)
    p.add_argument('--extension-dir',type=Path,required=True)
    p.add_argument('--extension-sha256',required=True)
    p.add_argument('--package-cache',type=Path,required=True)
    a=p.parse_args()
    args=(a.base_sha256,a.extension_dir,a.extension_sha256,a.package_cache)
    first=n.prepare(a.base_pipeline,*args,'pipeline')
    second=n.prepare(a.base_components,*args,'components')
    assert first==second
    assert first['source_module_count']==11 and first['named_definitions']==19
    assert first['all_archive_member_bytes_verified']
    assert len(first['runtime_provider_evidence']['direct_provider_symbols'])==4
    assert first['runtime_provider_evidence']['final_runtime_binding_verified'] is False
    assert first['unlinked_area_declarations']['code_bytes_sum']==8406
    assert first['unlinked_area_declarations']['direct_data_bytes_sum']==50
    assert first['unlinked_area_declarations']['overlay_bytes_sum']==6
    assert first['unlinked_area_declarations']['bit_area_bits_sum']==3
    assert first['target_link_attempted'] is False
    refusals=[]
    def refuse(label,fn,expected):
        try:fn()
        except ValueError as exc:
            assert expected in str(exc),(label,str(exc))
            refusals.append(label)
        else:raise AssertionError('accepted invalid input: '+label)
    refuse('wrong manifest pin',lambda:n.read_group(a.extension_dir,'0'*64,'24nop'),'digest mismatch')
    with tempfile.TemporaryDirectory(prefix='w08-native-negative-') as name:
        work=Path(name)
        d=work/'extension';shutil.copytree(a.extension_dir,d)
        obj=d/'jm_w2_nested_descriptor24.rel';original=obj.read_bytes()
        obj.write_bytes(original+b'\n')
        refuse('changed object',lambda:n.read_group(d,a.extension_sha256,'24nop'),'digest mismatch')
        obj.write_bytes(original)
        arc=d/'w01_semantic_w2_24nop.lib';original=arc.read_bytes()
        arc.write_bytes(original[:-1]+bytes([original[-1]^1]))
        refuse('changed archive',lambda:n.read_group(d,a.extension_sha256,'24nop'),'digest mismatch')
        arc.write_bytes(original)
        extra=d/'extra';extra.write_text('unregistered')
        refuse('extra output',lambda:n.read_group(d,a.extension_sha256,'24nop'),'unexpected component-directory contents')
        extra.unlink()
        group=n.read_group(d,a.extension_sha256,'24nop')
        member='jm_w2_nested_descriptor24.rel'
        group['members'][member]+=b'\n'
        stage=work/'toolchain';stage.mkdir()
        toolroot=n.native.pinned.restore_toolchain(stage,a.package_cache.resolve(strict=True))
        refuse('archive member bytes differ from expected object',
            lambda:n.check_group_archive(group,toolroot/'bin/sdar',stage),
            'actual archive member bytes mismatch')
        raw=obj.read_bytes()
        assert b'A OSEG size 3 flags 4 addr 0' in raw
        refuse('unreviewed legacy overlay',
            lambda:n.artifacts.relocatable_area_requirements(raw),
            'requires review')
        changed=raw.replace(b'A OSEG size 3 flags 4 addr 0',b'A OSEG size 3 flags 4 addr 1')
        refuse('overlay address drift',
            lambda:n.artifacts.relocatable_area_requirements(changed,overlay=True),
            'requires review')
        rows={k:dict(v) for g in first['groups'] for k,v in g['objects'].items()}
        rows['duplicate']=rows['jm_w2_nested_descriptor24.c']
        refuse('duplicate named definition',lambda:n.native.validate_symbol_contract(rows),'duplicate')
    return {'pipeline_and_component_layouts_identical':True,
            'source_module_count':first['source_module_count'],
            'runtime_direct_providers':4,'refused':refusals,
            'target_link_attempted':False,'release_approved':False}


if __name__=='__main__':
    print(json.dumps(main(),sort_keys=True,indent=2))
