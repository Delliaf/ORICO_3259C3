"""Batch orchestration tests: synthetic images, real pinned catalog metadata."""
import copy
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
import batch_build as b

def input_record(digest):
    return {'sha256':digest,'size':0x80000,'input_kind':'raw','input_file_sha256':digest,
            'input_file_size':0x80000,'two_dump_and_header_match':False,'physical_backup_confirmed':False,
            'outer_checksums':10,'inner_checksums':2}

def declared(catalog,digest):
    # A declaration fixture, NOT actual packed output. Used to test report parser.
    rows={}
    for name,e in catalog['profiles'].items():
        rows[name]={'sha256':e['sha256'],'size':0x80000,'changed_bytes':e['changed_bytes'],
                    'configuration_preserved':True,'reproducible_repack':True,'outer_checksums':10,'inner_checksums':2,
                    'formal_blockers':e['formal_blockers'],'output_policy':e['output_policy'],
                    'gates':{'G0':'offline-only','G1':'pass-offline','G2':'blocked' if e['formal_blockers'] else 'not-run',
                             'G3':'not-run','G4':'not-run','G5':'not-run','G6':'blocked'},
                    'code_data_evidence':e['code_data_evidence'],
                    'bundle_origin':'historical-digest-recovery' if e['modules'] else 'none'}
    return {'schema':1,'kind':'registered-offline-batch','baseline_sha256':digest,'input':input_record(digest),
            'profile_count':len(rows),'profiles':rows,'audit_export_hold':catalog['audit_export_hold'],
            'inputs_lock':b.dependencies.locks('historical-digest-recovery'),
            'full_original_dependent_qualification':'not-run','all_path_code_data_proven':False,
            'image_exported':False,'release_approved':False,'hardware_validated':False}

class BatchSourceOnly(unittest.TestCase):
    def test_batch_same_snapshot_and_failure(self):
        raw=bytes(0x80000);digest=hashlib.sha256(raw).hexdigest()
        catalog=copy.deepcopy(b.reg.catalog());images={}
        for i,(name,e) in enumerate(sorted(catalog['profiles'].items()),1):
            # Synthetic data only. Expected identities intentionally replaced in fixture registry.
            image=raw if name=='original-reference' else bytes([i])*i+raw[i:]
            images[name]=image
            e['sha256']=hashlib.sha256(image).hexdigest()
            e['changed_bytes']=sum(a!=z for a,z in zip(raw,image))
            e['code_data_evidence']={**e['code_data_evidence'],'profile_sha256':e['sha256'],
                                    'spi_changed_bytes':e['changed_bytes']}
        expected=declared(catalog,digest)
        seen=[]
        def build(data,name,manifest,bundle):
            self.assertIs(data,raw)
            self.assertEqual(manifest,root if name in b.reg.W05 else None)
            self.assertIsNone(bundle)
            seen.append(name)
            return images[name],{**expected['profiles'][name],'release_approved':False,'hardware_validated':False,'image_exported':False}
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)
            with patch.object(b.guard,'BASELINE',digest),patch.object(b.reg,'catalog',return_value=catalog),\
                 patch.object(b.reg,'load_manifest',return_value={}) as manifests,patch.object(b.reg,'build',side_effect=build),\
                 patch.dict(os.environ,{'GITHUB_ACTIONS':'false','GITHUB_RUN_ID':''}):
                report=b.batch(raw,input_record(digest),root)
                self.assertEqual(report,expected)
                self.assertEqual(seen,sorted(catalog['profiles']))
                self.assertEqual(manifests.call_count,5)
                out=root/'batch.json';b.save(out,report)
                self.assertEqual(b.read_report(out),b.canonical(report))
                with self.assertRaises(ValueError):b.save(out,report)
                self.assertEqual(out.read_bytes(),b.canonical(report))
                name=seen[0];old=images[name];images[name]=raw
                with self.assertRaisesRegex(ValueError,'hash mismatch'):b.batch(raw,input_record(digest),root)
                images[name]=old
                with patch.object(b.reg,'load_manifest',side_effect=ValueError('preflight failed')),patch.object(b.reg,'build') as run:
                    with self.assertRaisesRegex(ValueError,'preflight failed'):b.batch(raw,input_record(digest),root)
                    run.assert_not_called()
                with self.assertRaises(ValueError):b.batch(raw[:-1],input_record(digest),root)
    def test_inspect_pinned_catalog_and_negative_reports(self):
        catalog=b.reg.catalog();report=declared(catalog,b.guard.BASELINE)
        # Exact metadata from actual registry, deliberately no execution assertion.
        b.validate_report(report)
        mutations=[
            lambda x:x.update(release_approved=True),
            lambda x:x.update(profile_count=9),
            lambda x:x['input'].update(physical_backup_confirmed=True),
            lambda x:x['input'].update(input_file_sha256='0'*64),
            lambda x:x['profiles'].pop('classic-e1'),
            lambda x:x['profiles']['classic-e2'].update(sha256='0'*64),
            lambda x:x['profiles']['classic-e2'].update(changed_bytes=91),
            lambda x:x['profiles']['classic-e2']['gates'].update(G2='pass'),
            lambda x:x['profiles']['classic-e2'].update(formal_blockers=[]),
            lambda x:x['profiles']['classic-e2']['code_data_evidence'].update(synthetic_changed_overlap=0),
            lambda x:x['profiles']['joint-exp05'].update(bundle_origin='external-verified-bytes'),
            lambda x:x['profiles']['original-reference'].update(unexpected='fixture'),
            lambda x:x['inputs_lock']['classic_manifests']['classic-e2'].update(git_blob='0'*40)]
        for mutate in mutations:
            bad=copy.deepcopy(report);mutate(bad)
            with self.assertRaises(ValueError):b.validate_report(bad)
        with tempfile.TemporaryDirectory() as d:
            path=Path(d)/'fixture.json';path.write_bytes(b.canonical(report))
            cli=[sys.executable,'-B',str(b.reg.HERE/'nas_build.py')]
            env={**os.environ,'GITHUB_ACTIONS':'true','GITHUB_RUN_ID':'fixture'}
            run=subprocess.run([*cli,'inspect-batch',str(path)],env=env,capture_output=True,text=True,check=True)
            result=json.loads(run.stdout);self.assertTrue(result['report_schema_and_registry_match'])
            self.assertFalse(result['actual_reconstruction_verified']);self.assertFalse(result['execution_attested'])
            for args in (['pack-all','missing','--manifest-dir','missing'],
                         ['verify-batch','missing',str(path),'--manifest-dir','missing']):
                run=subprocess.run([*cli,*args],env=env,capture_output=True,text=True)
                self.assertNotEqual(run.returncode,0);self.assertIn('owner-local inputs forbidden',run.stderr)
            for data in (b.canonical(report)+b'\n',b'{"schema":1,"schema":1}',b'{"value":NaN}',bytes(b.MAX_REPORT+1)):
                path.write_bytes(data)
                with self.assertRaises(ValueError):b.read_report(path)
    def test_verify_batch_reconstructs_before_comparison(self):
        # Exercise main command with explicit fake packer, never private bytes.
        report=declared(b.reg.catalog(),b.guard.BASELINE);raw=bytes(0x80000)
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);out=root/'result.json'
            with patch.dict(os.environ,{'GITHUB_ACTIONS':'false','GITHUB_RUN_ID':''}),\
                 patch.object(b.reg,'load_input',return_value=(raw,report['input'])) as load,\
                 patch.object(b.dependencies,'preflight',return_value=report['inputs_lock']),\
                 patch.object(b,'batch',return_value=report) as build,\
                 patch('sys.stdout',new_callable=__import__('io').StringIO),patch('sys.stderr',new_callable=__import__('io').StringIO):
                args=['--manifest-dir',str(root)]
                self.assertEqual(b.main(['pack-all','fixture',*args,'--report',str(out)]),0)
                self.assertEqual(out.read_bytes(),b.canonical(report))
                self.assertEqual(b.main(['verify-batch','fixture',str(out),*args]),0)
                self.assertEqual(load.call_count,2);self.assertEqual(build.call_count,2)
                changed=copy.deepcopy(report);changed['input'].update(input_kind='zip',input_file_size=123,
                                      input_file_sha256='1'*64,two_dump_and_header_match=True)
                # A plausible different declaration passes inspect but differs from reconstruction.
                out.write_bytes(b.canonical(changed));b.read_report(out)
                self.assertEqual(b.main(['verify-batch','fixture',str(out),*args]),1)
                self.assertEqual(build.call_count,3)
                self.assertEqual(b.main(['pack-all','fixture',*args,'--report',str(out)]),1)
                self.assertEqual(build.call_count,3)
if __name__=='__main__':unittest.main()
