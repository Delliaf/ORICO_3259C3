"""Run with ORICO_BASELINE pointing to the local original ZIP or raw dump."""
import copy
import json
import os
from pathlib import Path
import random
import subprocess
import sys
import tempfile
import unittest
import zipfile
import builder as b

HERE = Path(__file__).resolve().parent


class CRC(unittest.TestCase):
    def test_two_algorithms(self):
        r = random.Random(217)
        for size in (0,4,8,64,256,4096):
            for init in (0,1,0xffffffff,0x12345678):
                with self.subTest(size=size,init=init):
                    data = bytes(r.randrange(256) for _ in range(size))
                    self.assertEqual(b.crc(data,init),b.crc_independent(data,init))
    def test_unaligned(self):
        for f in (b.crc,b.crc_independent):
            with self.assertRaises(ValueError): f(b'abc')
    def test_duplicate_keys(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'m.json';p.write_text('{"a":1,"a":2}')
            with self.assertRaises(ValueError): b.strict_json(p)


@unittest.skipUnless(os.environ.get('ORICO_BASELINE'),'private baseline not provided')
class RealBaseline(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.path = Path(os.environ['ORICO_BASELINE'])
        cls.data = b.load(cls.path)
        cls.manifest = b.strict_json(HERE/'F01-candidate.json')
        cls.image,cls.report=b.build(cls.data,cls.manifest)
    def test_noop(self):
        image,r=b.build(self.data,b.strict_json(HERE/'noop.json'))
        self.assertEqual(image,self.data);self.assertEqual(r['changed_bytes'],0)
    def test_known_baseline_crc(self):
        self.assertEqual([x['value'] for x in b.verify(self.data)],'82FCA975 1D0DDDD9 833328F9 A203A0FB 28E8D2E7 F355A00E 3F822E8A B104403E A203A0FB D4CF9AB1'.split())
    def test_candidate_exact_diff(self):
        expected=set()
        for base in b.BANKS:
            expected.add(base+0x120ad)
            for start in (0x208,0x3fc,0x1fff8,0x1fffc):expected.update(range(base+start,base+start+4))
        actual={i for i,(a,c) in enumerate(zip(self.data,self.image)) if a!=c}
        self.assertEqual(actual,expected);self.assertEqual(len(actual),34)
        self.assertEqual(b.sha(self.image),'ffb592dda17e40cae216d3dcbd6a02bdb75ddc2094bb293344610860f329d164')
        self.assertEqual([x['value'] for x in b.verify(self.image)],'765AF824 1D0DDDD9 833328F9 A688B38D 2389ACB7 07F3F15F 3F822E8A B104403E A688B38D DFAEE4E1'.split())
    def test_deterministic(self):
        self.assertEqual(b.build(self.data,self.manifest),(self.image,self.report))
    def test_untouched_original(self):
        self.assertEqual(b.load(self.path),self.data)
    def test_wrong_hash(self):
        altered=bytearray(self.data);altered[0x47000]^=1
        with self.assertRaises(ValueError):b.build(altered,self.manifest)
    def test_reject_bad_edits(self):
        bad=[{'cpu':'0xFFF8'},{'cpu':'0xDF65'},{'cpu':'0x20AD','expected':'6108'},
             {'replacement':'80'},{'replacement':'6008'},{'replacement':'GG08'},
             {'cpu':8365},{'finding':'unknown'},{'cpu':'0xFFFF','expected':'0000','replacement':'0100'}]
        for change in bad:
            with self.subTest(change=change):
                m=copy.deepcopy(self.manifest);m['edits'][0].update(change)
                with self.assertRaises(ValueError):b.edits_for(m,self.data)
    def test_reject_bad_manifest(self):
        for change in ({'schema':True},{'schema':2},{'bank_policy':'bank1'}, {'status':'approved'},
                       {'baseline_sha256':'0'*64},{'extra':1},{'id':'../escape'},{'edits':{}}):
            with self.subTest(change=change):
                m=copy.deepcopy(self.manifest);m.update(change)
                with self.assertRaises(ValueError):b.edits_for(m,self.data)
    def test_overlap(self):
        m=copy.deepcopy(self.manifest);m['edits']*=2
        with self.assertRaises(ValueError):b.edits_for(m,self.data)
    def test_crc_corruption(self):
        for off in (0x208,0x3fc,0x400,0x1000,0x120ad,0x1fff8,0x1fffc,0x320ad):
            with self.subTest(offset=off):
                altered=bytearray(self.image);altered[off]^=1
                with self.assertRaises(ValueError):b.verify(altered)
    def test_footer_mirror_even_when_header_crc_valid(self):
        altered=bytearray(self.image);altered[0x208]^=1
        altered[0x3fc:0x400]=b.field(altered,0,*b.FIELDS[0]).to_bytes(4,'big')
        with self.assertRaisesRegex(ValueError,'mirror'):b.verify(altered)
    def test_unequal_zip(self):
        with tempfile.TemporaryDirectory() as d:
            path=Path(d)/'bad.zip';altered=bytearray(self.data);altered[0]^=1
            with zipfile.ZipFile(path,'w') as z:
                z.writestr('orico_spi_1.bin',self.data);z.writestr('orico_spi_2.bin',altered);z.writestr('orico_header.bin',self.data[:512])
            with self.assertRaisesRegex(ValueError,'differ'):b.load(path)
    def test_output_exclusive(self):
        with tempfile.TemporaryDirectory() as d:
            out=Path(d)/'new';cmd=[sys.executable,str(HERE/'builder.py'),str(self.path),str(HERE/'F01-candidate.json'),'--experimental-output-dir',str(out)]
            first=subprocess.run(cmd,capture_output=True,check=True);self.assertEqual(json.loads(first.stdout),self.report)
            p=out/'EXPERIMENTAL_NOT_APPROVED.bin';self.assertEqual(p.read_bytes(),self.image)
            second=subprocess.run(cmd,capture_output=True);self.assertNotEqual(second.returncode,0);self.assertEqual(p.read_bytes(),self.image)


if __name__=='__main__':unittest.main()
