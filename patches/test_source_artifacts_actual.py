"""Owner-local regression against an existing actual build-source output."""
import argparse
import json
from pathlib import Path
import shutil
import tempfile

import source_artifacts as verify


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('directory',type=Path)
    p.add_argument('--pipeline-sha256',required=True)
    p.add_argument('--native-manifest-sha256',required=True)
    p.add_argument('--standalone-sha256',required=True)
    a = p.parse_args()
    pins=(a.pipeline_sha256,a.native_manifest_sha256,a.standalone_sha256)
    result=verify.inspect(a.directory,*pins)
    assert result['native_component_count']==8
    assert result['registered_profile_count']==10
    assert len(result['files_sha256'])==15
    rejected=[]
    with tempfile.TemporaryDirectory(prefix='w08-artifact-regression-') as tmp:
        root=Path(tmp)/'copy'
        shutil.copytree(a.directory,root)
        assert verify.inspect(root,*pins)==result
        def refuse(label,expected,ps=pins):
            try:
                verify.inspect(root,*ps)
            except ValueError as exc:
                assert expected in str(exc), (label,str(exc))
                rejected.append(label)
            else:
                raise AssertionError('accepted invalid input: '+label)
        for name in ('w01_jm_w2_ingress24.rel','w01_semantic_w2.lib',
                     'w01_objects.json','standalone.json','batch.json','modules.json'):
            f=root/name
            old=f.read_bytes()
            f.write_bytes(old[:-1]+bytes([old[-1]^1]))
            refuse(name,'artifact digest mismatch: '+name)
            f.write_bytes(old)
        refuse('wrong pipeline pin','artifact digest mismatch: pipeline.json',
               ('0'*64,*pins[1:]))
        refuse('missing native pin','trusted report digest required: w01_objects.json',
               (pins[0],None,pins[2]))
        extra=root/'unregistered.txt'
        extra.write_text('unexpected')
        refuse('extra output','unexpected artifact directory entries')
        extra.unlink()
        assert verify.inspect(root,*pins)==result
    print(json.dumps({'actual_identity_review':result,
                      'unchanged_copy_matches':True,'refused':rejected,
                      'fresh_compile_or_pack_executed':False},sort_keys=True,indent=2))


if __name__=='__main__':
    main()
