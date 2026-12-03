#!/usr/bin/env python3
"""Bounded CODE-data screen, never a release gate or an all-path proof."""
import argparse
import json
from pathlib import Path
import owner_pack as p

WITNESS_BLOB = 'feb8daadc98ca997fb351910bb2a53d8cd1c0c1c'
E2_BLOB = '48c8aece28d0d0adc36215d9d68e8240009ce70c'
E2_SHA = '50ea61e565d2e8254dd19248fcd10e4d38a24051a568a2ca826529add0211ee3'


def pinned_json(path, digest):
    data = path.read_bytes()
    p.require(p.blob(data) == digest, 'evidence blob mismatch')
    return json.loads(data)


def compare(raw, image, finite, synthetic):
    _, a = p.packer.verify(raw)
    _, b = p.packer.verify(image)
    w1 = [sum(x != y for x, y in zip(a[i], b[i])) for i in range(2)]
    w2 = []
    for base in (0x10000, 0x30000):
        changed = {i for i in range(0xdf65) if raw[base+i] != image[base+i]}
        w2.append({'changed': len(changed),
                   'local_overlap': sorted(changed & finite),
                   'synthetic_overlap': sorted(changed & synthetic)})
    return {'w1_decoded_changed_including_inner_crc': w1, 'w1_overlap_checked': False,
            'w2': w2, 'all_path_exclusion_proven': False, 'release_approved': False}


def run(raw, witness, e2):
    p.require(witness['all_43_W2_path_domains_remain_TOP'] is True, 'unknown domains required')
    finite = {a for lo, hi in witness['known_local_ranges'] for a in range(lo, hi)}
    synthetic = {int(a, 16) for _, a in witness['synthetic_witnesses']}
    p.require(len(finite) == 756 and len(synthetic) == 5, 'witness coverage')
    results = {}
    for name, (indices, _, _, _) in p.PROFILES.items():
        image, _ = p.build(raw, name, p.recovered_bundle() if indices else None,
                           origin='historical-digest-recovery' if indices else 'none')
        results[name] = compare(raw, image, finite, synthetic)
    image, _ = p.packer.build(raw, e2)
    p.require(p.legacy.sha(image) == E2_SHA, 'E2 identity')
    results['classic-e2'] = compare(raw, image, finite, synthetic)
    p.require(all(row['synthetic_overlap'] == [0xabff] for row in results['classic-e2']['w2']), 'E2 witness missing')
    return {'witness_blob': WITNESS_BLOB, 'e2_blob': E2_BLOB,
            'local_addresses_checked': len(finite), 'synthetic_addresses_checked': len(synthetic),
            'prior_union_not_checked': witness['prior_conditional_union'],
            'all_43_W2_path_domains_remain_TOP': True, 'profiles': results,
            'release_approved': False, 'scope': 'logical W2 changed bytes in both banks; finite local and synthetic witnesses only'}


if __name__ == '__main__':
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('baseline', type=Path)
    ap.add_argument('witness', type=Path)
    ap.add_argument('e2', type=Path)
    args = ap.parse_args()
    print(json.dumps(run(p.legacy.load(args.baseline), pinned_json(args.witness, WITNESS_BLOB),
                         pinned_json(args.e2, E2_BLOB)), sort_keys=True, indent=2))
