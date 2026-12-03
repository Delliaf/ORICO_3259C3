"""Registered builder tests. No original access without explicit owner-local paths."""
import copy
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
import registered_build as b

BASELINE = os.environ.get('ORICO_BASELINE')
W05 = os.environ.get('ORICO_W05_MANIFEST_DIR')
PHASE16 = os.environ.get('ORICO_PHASE16')


def reference_report():
    return {'profile': 'original-reference', 'output_policy': 'reference', 'release_approved': False, 'image_exported': False}


class SourceOnly(unittest.TestCase):
    def test_catalog(self):
        c=b.catalog(); self.assertEqual(len(c['profiles']),10); self.assertEqual(len(c['modules']),7)
        self.assertEqual(len({r['sha256'] for r in c['profiles'].values()}),10)
        self.assertTrue(all(not r['release_approved'] for r in c['profiles'].values()))
        self.assertEqual(c['nas-native']['state'],'blocked')
        self.assertEqual(c['profiles']['joint-exp05']['output_policy'],'report-only')

    def test_source_bundle(self):
        codes=b.p.transfer.verify_bundle(b.p.recovered_bundle())
        self.assertEqual(sum(map(len,codes.values())),261)
        bad=b.p.recovered_bundle();bad['modules'][0]['code_hex']='00'+bad['modules'][0]['code_hex'][2:]
        with self.assertRaises(ValueError): b.p.transfer.verify_bundle(bad)

    def test_manifest_required_or_wrong(self):
        with self.assertRaises(ValueError): b.load_manifest('classic-e2',None)
        with tempfile.TemporaryDirectory() as d:
            path=Path(d)/b.W05['classic-e2'][0];path.write_text('{}')
            with self.assertRaises(ValueError): b.load_manifest('classic-e2',Path(d))

    def test_output_policy_and_exclusivity(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);dest=root/'ref';report=reference_report();data=b'example-only'
            result=b.output(dest,data,report,binary=True)
            self.assertTrue(result['image_exported']);self.assertEqual((dest/'ORIGINAL_REFERENCE.bin').read_bytes(),data)
            self.assertFalse(report['image_exported']);self.assertEqual(json.loads((dest/'report.json').read_text()),result)
            self.assertEqual((dest/'SHA256SUMS.txt').read_text(),b.p.legacy.sha(data)+'  ORIGINAL_REFERENCE.bin\n')
            with self.assertRaises(ValueError): b.output(dest,b'other',report,binary=True)
            self.assertEqual((dest/'ORIGINAL_REFERENCE.bin').read_bytes(),data)
            for profile in ('classic-exp05','joint-exp05'):
                r={**report,'profile':profile,'output_policy':'report-only' if profile=='joint-exp05' else 'full-qualifier-only'}
                with self.assertRaises(ValueError): b.output(root/profile,data,r,binary=True)
                self.assertFalse((root/profile).exists())
            r={**report,'profile':'joint-exp05','output_policy':'report-only','export_gate_passed':True}
            with self.assertRaises(ValueError): b.output(root/'joint',data,r,binary=True)
            b.output(root/'report',data,r);self.assertEqual({x.name for x in (root/'report').iterdir()},{'report.json'})
            with self.assertRaises(ValueError): b.destination(b.ROOT/'new-output')

    def test_output_failure_cleanup(self):
        with tempfile.TemporaryDirectory() as d:
            dest=Path(d)/'result'; real=b.write_file
            def fail(path,data):
                if path.name=='report.json': raise OSError('injected write failure')
                real(path,data)
            with patch.object(b,'write_file',side_effect=fail):
                with self.assertRaises(OSError): b.output(dest,b'example-only',reference_report(),binary=True)
            self.assertFalse(dest.exists())

    def test_qualifier_contract(self):
        digest=b.p.PROFILES['classic-exp05'][2]
        row={'profile':'exp05','reproducible_repack':True,'release_approved':False,'hardware_validated':False,
             'structural':{'output_sha256':digest,'configuration_preserved':True,'crc_after':{'outer':[0]*10,'inner':[0]*2}}}
        row.update({k:{'synthetic_fixture':True} for k in ('qualification','historical_abi14','current_emulator','placement_regression')})
        r={'profiles':{'nas-classic':row},'release_approved':False,'hardware_validated':False}
        b.validate_full('classic-exp05',r,digest)
        for mutate in (lambda x:x.update(release_approved=True),lambda x:x['profiles']['nas-classic'].update(qualification={}),
                       lambda x:x['profiles']['nas-classic']['structural'].update(output_sha256='0'*64),
                       lambda x:x['profiles']['nas-classic']['structural']['crc_after'].update(inner=[])):
            bad=copy.deepcopy(r);mutate(bad)
            with self.assertRaises(ValueError):b.validate_full('classic-exp05',bad,digest)
        self.assertIn('cross_complete.py',b.full_command('joint-exp05',Path('input'),Path('env'))[2])
        with self.assertRaises(ValueError):b.full_command('classic-e2',Path('input'),Path('env'))
        # Failure cannot be turned into a successful qualification by stdout.
        with patch.object(b.subprocess,'run',return_value=subprocess.CompletedProcess([],1,json.dumps(r),'injected failure')):
            with self.assertRaisesRegex(ValueError,'injected failure'):b.qualify('classic-exp05',Path('input'),Path('env'),b'not-an-image',{})

    def test_cli_dispatch(self):
        cli=[sys.executable,'-B',str(b.HERE/'nas_build.py')]
        result=subprocess.run([*cli,'profiles'],capture_output=True,text=True,check=True)
        self.assertEqual(json.loads(result.stdout),b.catalog())
        result=subprocess.run([*cli,'pack','nas-native','does-not-exist'],capture_output=True,text=True)
        self.assertNotEqual(result.returncode,0);self.assertIn('Mask ROM',result.stderr)
        result=subprocess.run([*cli,'doctor'],capture_output=True,text=True,check=True)
        self.assertTrue(json.loads(result.stdout)['offline_pack_requires_only_python'])
        # Legacy syntax remains present; this doesn't execute historical suites.
        self.assertIn('evaluate-exp02',subprocess.run([*cli,'--help'],capture_output=True,text=True,check=True).stdout)
        self.assertIn('build',subprocess.run([*cli,'compile-modules','--help'],capture_output=True,text=True,check=True).stdout)


@unittest.skipUnless(BASELINE,'owner-local original unavailable')
class RealProfiles(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.raw, cls.input = b.load_input(Path(BASELINE))

    def test_exact_five_profiles(self):
        for name,(_,_,digest,count) in b.p.PROFILES.items():
            with self.subTest(name=name):
                image,r=b.build(self.raw,name)
                self.assertEqual(b.p.legacy.sha(image),digest);self.assertEqual(r['changed_bytes'],count)
                self.assertEqual(r['gates']['G1'],'pass-offline');self.assertEqual(r['gates']['G2'],'not-run')
                self.assertFalse(r['release_approved']);self.assertFalse(r['fresh_compilation_proven'])
                if not count:self.assertEqual(image,self.raw)

    @unittest.skipUnless(W05,'pinned W05 manifests unavailable')
    def test_exact_five_w05_profiles(self):
        for name,(_,blob,digest,count) in b.W05.items():
            with self.subTest(name=name):
                image,r=b.build(self.raw,name,Path(W05))
                self.assertEqual(b.p.legacy.sha(image),digest);self.assertEqual(r['changed_bytes'],count)
                self.assertEqual(r['manifest_blob'],blob);self.assertFalse(r['image_exported'])
        with self.assertRaises(ValueError):b.build(self.raw,'classic-e2',Path(W05),Path('unused'))

    def test_actual_reference_output_verify_and_corruption(self):
        cli=[sys.executable,'-B',str(b.HERE/'nas_build.py')]
        with tempfile.TemporaryDirectory() as d:
            root=Path(d);dest=root/'owner reference with spaces'
            result=subprocess.run([*cli,'pack','original-reference',BASELINE,'--experimental-output-dir',str(dest)],capture_output=True,text=True,check=True)
            report=json.loads(result.stdout);candidate=dest/'ORIGINAL_REFERENCE.bin'
            self.assertTrue(report['image_exported']);self.assertEqual(candidate.read_bytes(),self.raw)
            result=subprocess.run([*cli,'verify-image','original-reference',BASELINE,str(candidate)],capture_output=True,text=True,check=True)
            self.assertTrue(json.loads(result.stdout)['verification']['exact_profile_match'])
            bad=root/'bad.bin';v=bytearray(self.raw);v[0x41000]^=1;bad.write_bytes(v)
            with self.assertRaises(ValueError):b.verify_image(bad,self.raw)
            with self.assertRaises(ValueError):b.load_input(bad)
            self.assertEqual(b.p.legacy.load(Path(BASELINE)),self.raw)

    def test_actual_external_bundle_and_invalid_combinations(self):
        with tempfile.TemporaryDirectory() as d:
            path=Path(d)/'module.json';path.write_text(json.dumps(b.p.recovered_bundle()))
            image,r=b.build(self.raw,'joint-exp05',bundle_path=path)
            self.assertEqual(r['bundle_origin'],'external-verified-bytes');self.assertFalse(r['ci_attestation_verified'])
            with self.assertRaises(ValueError):b.build(image,'joint-exp05',bundle_path=path)
            with self.assertRaises(ValueError):b.build(self.raw,'original-reference',bundle_path=path)
            with self.assertRaises(ValueError):b.build(self.raw,'joint-exp05',directory=Path(d))

    @unittest.skipUnless(PHASE16,'Phase16 unavailable')
    def test_actual_joint_diag(self):
        image,r=b.build(self.raw,'joint-exp05')
        result=b.p.joint_diag(self.raw,image,Path(PHASE16))
        self.assertEqual(result['candidate_cases'],2560)
        self.assertEqual(result['results']['synthetic_stale_larger']['accepted_beyond_observed'],16)
        self.assertFalse(result['capacity_freshness_proven'])


if __name__=='__main__':unittest.main()
