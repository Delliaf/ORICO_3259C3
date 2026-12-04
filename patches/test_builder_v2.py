"""Offline v2 tests; real-image cases require ORICO_BASELINE."""
import copy
import os
from pathlib import Path
import random
import unittest

import builder as b
import builder_v2 as v
import window1_codec as c

HERE = Path(__file__).resolve().parent


class Codec(unittest.TestCase):
    def test_independent_lfsr(self):
        r = random.Random(20261202)
        for word in [0,0xffffffff,0x52325032]+[1<<i for i in range(32)]+[r.getrandbits(32) for _ in range(1024)]:
            self.assertEqual(c.advance(word),v.independent_advance(word))
    def test_roundtrip(self):
        r = random.Random(41)
        for n in (0,4,8,64,256,1024,0x2800,0xae00):
            data = r.randbytes(n)
            self.assertEqual(c.transform(c.transform(data)),data)
            self.assertEqual(c.inner_checksum(data),v.independent_inner(data))
            if n:
                changed = bytearray(data);changed[n//2]^=0x9a
                a,z = c.transform(data),c.transform(changed)
                self.assertEqual([i for i,(x,y) in enumerate(zip(a,z)) if x!=y],[n//2])
    def test_unaligned(self):
        for f in (c.transform,c.inner_checksum,v.independent_inner):
            with self.assertRaises(ValueError):f(b"abc")


@unittest.skipUnless(os.environ.get("ORICO_BASELINE"),"private baseline not provided")
class Real(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.raw = b.load(Path(os.environ["ORICO_BASELINE"]))
        cls.check,cls.decoded = v.verify(cls.raw)
        cls.manifest = b.strict_json(HERE/"original-reference.json")
        cls.noop,cls.report = v.build(cls.raw,cls.manifest)
    def manifest_with(self,*edits):
        m=copy.deepcopy(self.manifest);m["mode"]="nas-classic";m["edits"]=list(edits);return m
    def edit(self,window,bank,off):
        buf=self.decoded[bank] if window=="W1" else self.raw[v.W2[0]:]
        old=buf[off:off+2]
        return dict(finding="F01",window=window,bank=bank,offset=f"0x{off:04X}",expected=old.hex(),replacement=bytes([old[0]^0x80,old[1]]).hex())
    def test_noop_full(self):
        self.assertEqual(self.raw,self.noop)
        self.assertEqual(self.report["changed_bytes"],0)
        self.assertEqual(len(self.report["crc_after"]["outer"]),10)
        self.assertEqual([x["value"] for x in self.report["crc_after"]["inner"]],["D5669434","570044AB"])
        self.assertEqual(v.build(self.raw,self.manifest),(self.noop,self.report))
    def test_legacy_candidate_same(self):
        m=b.strict_json(HERE/"F01-candidate.json")
        legacy,old_report=b.build(self.raw,m)
        edits=[dict(finding=e["finding"],window="W2",bank="both",offset=e["cpu"],expected=e["expected"],replacement=e["replacement"]) for e in m["edits"]]
        result,report=v.build(self.raw,self.manifest_with(*edits))
        self.assertEqual(result,legacy);self.assertEqual(report["changed_bytes"],34)
    def test_independent_w1_edits(self):
        for bank in (0,1):
            with self.subTest(bank=bank):
                e=self.edit("W1",bank,0x100)
                result,report=v.build(self.raw,self.manifest_with(e))
                _,decoded=v.verify(result)
                other=1-bank;base=b.BANKS[bank];start,length=v.W1[bank]
                self.assertEqual(decoded[other],self.decoded[other])
                self.assertEqual(result[b.BANKS[other]:b.BANKS[other]+0x20000],self.raw[b.BANKS[other]:b.BANKS[other]+0x20000])
                self.assertEqual(result[0x40000:],self.raw[0x40000:])
                self.assertEqual(result[base+0x400:base+0x1000],self.raw[base+0x400:base+0x1000])
                self.assertEqual(result[start+length:base+0xfffc],self.raw[start+length:base+0xfffc])
                expected=bytearray(self.decoded[bank][:-4]);expected[0x100:0x102]=bytes.fromhex(e["replacement"])
                self.assertEqual(decoded[bank][:-4],expected)
                self.assertEqual(result[v.W2[bank]:base+0x1fffc],self.raw[v.W2[bank]:base+0x1fffc])
    def test_combined(self):
        edits=[self.edit("W1",0,0x100),self.edit("W1",1,0x100),self.edit("W2","both",0x100)]
        result,r=v.build(self.raw,self.manifest_with(*edits))
        result2,r2=v.build(self.raw,self.manifest_with(*edits))
        self.assertEqual((result,r),(result2,r2))
        self.assertEqual(result[0x40000:],self.raw[0x40000:])
        for base in b.BANKS:
            self.assertEqual(result[base+0x400:base+0x1000],self.raw[base+0x400:base+0x1000])
            self.assertEqual(result[base+0x10000:base+0x100f0],self.raw[base+0x10000:base+0x100f0])
    def test_inner_corruption_even_with_repaired_outer(self):
        for bank in (0,1):
            raw=bytearray(self.raw);base=b.BANKS[bank];raw[v.W1[bank][0]+0x10]^=1
            for index in (2,4):
                lo,hi,name=b.FIELDS[index];raw[base+hi:base+hi+4]=b.field(raw,base,lo,hi,name).to_bytes(4,"big")
            raw[base+0x208:base+0x20c]=raw[base+0x1fffc:base+0x20000]
            raw[base+0x3fc:base+0x400]=b.field(raw,base,*b.FIELDS[0]).to_bytes(4,"big")
            b.verify(raw)
            with self.assertRaisesRegex(ValueError,"inner checksum"):v.verify(raw)
    def test_invalid_edits(self):
        e=self.edit("W1",0,0x100)
        bad=[dict(e,bank="both"),dict(e,bank=True),dict(e,bank=2),
             dict(e,offset="0xADFC"),dict(e,offset="0xADFB"),
             dict(e,expected="00"),dict(e,replacement=e["expected"]),
             dict(e,window="W2",bank=0),dict(e,window="W3"),dict(e,offset="0x-001"),
             dict(e,replacement="GG00"),dict(e,extra=1)]
        for x in bad:
            with self.subTest(case=x["window"],bank=x["bank"],offset=x["offset"]):
                with self.assertRaises(ValueError):v.validate_manifest(self.manifest_with(x),self.decoded,self.raw)
        with self.assertRaisesRegex(ValueError,"overlapping"):v.validate_manifest(self.manifest_with(e,e),self.decoded,self.raw)
    def test_fail_closed_modes(self):
        for update in ({"mode":"nas-native"},{"mode":"original-reference","edits":[self.edit("W1",0,0x100)]},
                       {"schema":True},{"status":"approved"},{"baseline_sha256":"0"*64},{"extra":1}):
            with self.subTest(update=list(update)):
                m=dict(self.manifest,**update)
                with self.assertRaises(ValueError):v.validate_manifest(m,self.decoded,self.raw)
    def test_corrupt_baseline_rejected(self):
        raw=bytearray(self.raw);raw[-1]^=1
        with self.assertRaisesRegex(ValueError,"baseline"):v.build(raw,self.manifest)
    def test_original_unchanged(self):
        self.assertEqual(b.load(Path(os.environ["ORICO_BASELINE"])),self.raw)


if __name__=="__main__":
    unittest.main()
