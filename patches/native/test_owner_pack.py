"""Transfer and owner-local profile checks; original-dependent cases opt in."""
import copy
import json
import os
from pathlib import Path
import tempfile
import unittest
import owner_pack as p


class SourceOnly(unittest.TestCase):
    def test_exact_recovered_modules(self):
        bundle=p.recovered_bundle()
        codes=p.transfer.verify_bundle(bundle)
        self.assertEqual(len(codes),7)
        self.assertEqual(sum(map(len,codes.values())),261)
        self.assertEqual(len(set(codes)),7)

    def test_actual_byte_mutations(self):
        original=p.recovered_bundle()
        for mutate in (
            lambda b:b['modules'][0].update(code_hex='00'+b['modules'][0]['code_hex'][2:]),
            lambda b:b['modules'][4].update(banks=[0,1]),
            lambda b:b['modules'][1].update(start=0xc684),
            lambda b:b['modules'].pop(),
            lambda b:b.update(original_input_used=True),
        ):
            bad=copy.deepcopy(original);mutate(bad)
            with self.assertRaises(ValueError):p.transfer.verify_bundle(bad)

    def test_real_bundle_json(self):
        with tempfile.TemporaryDirectory() as d:
            path=Path(d)/'modules.json';b=p.recovered_bundle()
            path.write_text(json.dumps(b))
            self.assertEqual(p.transfer.verify_bundle(p.transfer.read_bundle(path)),p.transfer.verify_bundle(b))

    def test_fail_closed(self):
        for profile in ('nas-native','joint-exp05','original-reference'):
            with self.assertRaises(ValueError):p.build(b'wrong',profile)
        self.assertNotIn('nas-native',p.PROFILES)
        self.assertEqual(p.PROFILES['w1-only'][0],(4,5,6))
        self.assertEqual(p.PROFILES['hybrid-exp05'][0],(0,1,2,3))


@unittest.skipUnless(os.environ.get('ORICO_BASELINE'),'owner-local original unavailable')
class RealProfiles(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.raw=p.legacy.load(Path(os.environ['ORICO_BASELINE']))
        cls.bundle=p.recovered_bundle()

    def test_five_exact_profiles(self):
        for name,(indices,_,digest,count) in p.PROFILES.items():
            with self.subTest(name=name):
                image,r=p.build(self.raw,name,self.bundle if indices else None,
                                origin='historical-digest-recovery' if indices else 'none')
                self.assertEqual(p.legacy.sha(image),digest)
                self.assertEqual(r['changed_bytes'],count)
                self.assertEqual(r['gates']['G2'],'not-run')
                self.assertFalse(r['release_approved'])
                self.assertFalse(r['image_exported'])
                if name=='original-reference':self.assertEqual(image,self.raw)

    def test_external_package_and_altered_original(self):
        with tempfile.TemporaryDirectory() as d:
            path=Path(d)/'modules.json';path.write_text(json.dumps(self.bundle))
            image,r=p.build(self.raw,'joint-exp05',p.transfer.read_bundle(path),origin='external-verified-bytes')
            self.assertEqual(r['bundle_origin'],'external-verified-bytes')
            self.assertFalse(r['ci_attestation_verified'])
            self.assertFalse(r['fresh_compilation_proven'])
            with self.assertRaises(ValueError):p.build(image,'joint-exp05',self.bundle,origin='historical-digest-recovery')
        with self.assertRaises(ValueError):p.build(self.raw,'joint-exp05')
        with self.assertRaises(ValueError):p.build(self.raw,'classic-exp05',self.bundle,origin='external-verified-bytes')

    @unittest.skipUnless(os.environ.get('ORICO_PHASE16'),'owner-local Phase16 unavailable')
    def test_joint_capacity_and_stale_counterexample(self):
        image,r=p.build(self.raw,'joint-exp05',self.bundle,origin='historical-digest-recovery')
        result=p.joint_diag(self.raw,image,Path(os.environ['ORICO_PHASE16']))
        self.assertEqual(result['candidate_cases'],2560)
        self.assertEqual(result['results']['observed']['accepted_beyond_observed'],0)
        self.assertEqual(result['results']['synthetic_stale_larger']['accepted_beyond_observed'],16)
        self.assertEqual(result['unknown_context_fixture_traps'],48)
        self.assertFalse(result['capacity_freshness_proven'])


if __name__=='__main__':
    unittest.main()
