#!/usr/bin/env python3
"""Synthetic domain tests; optional pinned evidence regression, no original bytes."""
import argparse
import copy
import hashlib
import random
import tempfile
import unittest
from pathlib import Path
import code_data_audit as a


def concrete(value, mask, width=16):
    return {i for i in range(1 << width) if i & mask == value}


def unpack(bits):
    return {i for start,end in a.ranges(bits) for i in range(start,end)}


class Domains(unittest.TestCase):
    def test_mask_exhaustive_byte_pairs(self):
        # Every canonical value/mask pair, 3^8 possible combinations.
        for mask in range(256):
            value = mask
            while True:
                self.assertEqual(a.mask_set(value, mask, 8), a.address_set(concrete(value,mask,8)))
                if value == 0:
                    break
                value = (value - 1) & mask

    def test_word_masks(self):
        rng = random.Random(561)
        for mask in (0,1,0xffff,0xff00,0x00ff,0xa55a,0xfffe,*[rng.randrange(65536) for _ in range(32)]):
            value = rng.randrange(65536) & mask
            self.assertEqual(unpack(a.mask_set(value,mask)), concrete(value,mask))

    def test_invalid_mask(self):
        for value,mask,width in ((4,3,8),(2,5,8),(-1,255,8),(0,256,8),(0,65536,16),(0,0,24)):
            with self.assertRaises(ValueError):
                a.mask_set(value,mask,width)

    def test_copy_all_lengths_wrap(self):
        for source in (0,1,0x59f7,0xff80,0xffff):
            for n in range(1,257):
                want = {(source+j)&0xffff for j in range(n)}
                self.assertEqual(unpack(a.copy_domain(source,65535,n)),want)

    def test_copy_partial_masks(self):
        for value,mask in ((0xff00,0xff00),(0x100,0xefff),(0x5950,0xfff0),(0,0),(0x1234,65535)):
            for n in (1,2,3,7,31,128,255,256):
                want = {(i+j)&65535 for i in concrete(value,mask) for j in range(n)} if mask else set(range(65536))
                self.assertEqual(unpack(a.copy_domain(value,mask,n)),want)

    def test_copy_reject_length(self):
        for n in (0,257,-1):
            with self.assertRaises(ValueError):a.copy_domain(0,0,n)

    def test_helper_kind_partition(self):
        for kind in range(256):
            b,_ = a.helper_domain(0x59f7,0,(kind,255),(0x59f7,65535))
            self.assertEqual(b,0 if kind in (0,1,0xfe) else 1<<0x59f7)
        self.assertEqual(a.helper_domain(0x59f7,0,(0,254),(0,0))[0],0)
        self.assertEqual(a.helper_domain(0x59f7,0,(0,0),(0x1234,65535))[0],1<<0x1234)
        self.assertEqual(a.helper_domain(0x59f7,1,(2,255),(0x1234,65535))[0],a.FULL)
        with self.assertRaises(ValueError):a.helper_domain(0x59f7,2,(2,255),(0,0))

    def test_helper_copy_lengths(self):
        for kind in range(256):
            b,_ = a.helper_domain(0xab1c,0,(kind,255),(0xffff,65535))
            self.assertEqual(unpack(b),{(0xffff+j)&65535 for j in range(kind or 256)})
        # If zero is compatible, even an otherwise tiny count mask means 256.
        self.assertEqual(a.helper_domain(0xab1c,1,(0,254),(0xffff,65535))[0],a.copy_domain(0xffff,65535,256))
        self.assertEqual(a.helper_domain(0xab1c,1,(1,253),(0xffff,65535))[0],a.copy_domain(0xffff,65535,3))
        self.assertEqual(a.combine_pair((0xab,255),(0x10,0xf0)),(0xab10,0xfff0))

    def test_span_boundary(self):
        spans={"a":(0,1),"b":(0xffff,65536),"c":(0x5cf2,0x5d06)}
        self.assertEqual(a.exposure(a.address_set((0,0xffff,0x5cf1,0x5cf2,0x5d05,0x5d06)),spans),{"a":1,"b":1,"c":2})
        self.assertEqual(a.ranges(a.FULL),[[0,65536]])
        self.assertEqual(a.ranges(0),[])
        for start,end in ((-1,1),(0,0),(5,4),(1,65537)):
            with self.assertRaises(ValueError):a.interval(start,end)

    def test_profiles_are_non_overlapping(self):
        for names in a.PROFILES.values():
            b=0
            for name in names:
                x=a.interval(*a.SPANS[name]); self.assertFalse(b&x);b|=x


class Evidence(unittest.TestCase):
    root = None

    def setUp(self):
        if self.root is None:
            self.skipTest("no pinned evidence supplied")
        self.tables = a.read_evidence(self.root)

    def test_catalog(self):
        d = a.catalog_domains(self.tables);r=a.catalog_report(d,self.tables)
        self.assertEqual(r["finite_origins"],39)
        self.assertEqual(r["unresolved_origins"],["5A0E","AB2E","D6F4","D8B8"])
        self.assertEqual(r["finite_union_addresses"],1515)
        self.assertEqual(r["finite_outside_logical_view"],16)
        self.assertEqual(r["origin_counts"],{"computed-sense-table":9,"dual-dptr-copy":1,"inline-runtime":12,"local-base-across-call":2,"local-literal-base":16,"register-pair":3})
        for profile in r["profiles"].values():
            self.assertEqual(profile["finite_origin_intersections"],{})
            self.assertFalse(profile["code_data_reachability_proven"])
            self.assertFalse(profile["release_approved"])
        self.assertEqual({name:p["reserved_bytes_per_logical_bank"] for name,p in r["profiles"].items()},
                         {"EXP02":7,"R1":9,"R2":15,"Classic_EXP05":229,"Hybrid_EXP05":421,"Helpers_only":116,"Combined_W08_15":537})

    def test_sense_inline_alias(self):
        r=a.catalog_report(a.catalog_domains(self.tables),self.tables)
        hits=r["sense_possible_inline_aliases"]
        self.assertEqual(len(hits),6)
        self.assertEqual({v for row in hits for i,v in row["index_address_pairs"]},set(range(0x5cf2,0x5d06)))
        self.assertEqual({i for row in hits for i,v in row["index_address_pairs"]},set(range(87,95)))
        self.assertEqual(sum(len(x["index_address_pairs"]) for x in hits),40)
        self.assertEqual(a.exposure(a.catalog_domains(self.tables)[0x5abf][1],{"mutant":(0x5cf2,0x5d06)}),{"mutant":20})

    def test_pointer_leads(self):
        p=a.pointer_leads(self.tables)
        self.assertEqual([x["call"] for x in p["read_direct_39"]],["03F8","40E0","4126","417E","41EB","654F"])
        self.assertEqual([x["call"] for x in p["read_literal_01"]],["89BC","89EA","8A0B","C246"])
        self.assertEqual(len(p["write_literal_01"]),3)

    def test_mutated_evidence_refused(self):
        with tempfile.TemporaryDirectory() as td:
            target=Path(td)
            for f in a.EVIDENCE:(target/f).write_bytes((self.root/f).read_bytes())
            for f in a.EVIDENCE:
                original=(target/f).read_bytes();(target/f).write_bytes(original+b"\n")
                with self.assertRaisesRegex(ValueError,"evidence blob mismatch"):a.read_evidence(target)
                (target/f).write_bytes(original)

    def test_malformed_inline_or_inventory(self):
        t=copy.deepcopy(self.tables);t["inline_sites.csv"][0]["continuation"]="13AA"
        with self.assertRaisesRegex(ValueError,"inline copy extent"):a.inline_ranges(t)
        t=copy.deepcopy(self.tables);t["movc_origins.csv"].pop()
        with self.assertRaisesRegex(ValueError,"MOVC inventory"):a.catalog_domains(t)


if __name__ == "__main__":
    ap=argparse.ArgumentParser();ap.add_argument("--evidence",type=Path);args=ap.parse_args()
    Evidence.root=args.evidence
    suite=unittest.defaultTestLoader.loadTestsFromModule(__import__("__main__"))
    result=unittest.TextTestRunner(verbosity=2).run(suite)
    raise SystemExit(0 if result.wasSuccessful() else 1)
