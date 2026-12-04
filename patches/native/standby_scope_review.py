#!/usr/bin/env python3
"""Read-only, report-only review of the historical standalone standby experiment.

Not a new registered profile, hardware authorization, or all-path clearance.
"""
import argparse
import hashlib
import json
from pathlib import Path
import sys
import types
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import registered_build as reg
import qualification_guard as guard

MANIFEST_BLOB='386350aab17bc977dacf5e2abd23368581cda1ca'
W05_COMMIT='ec6b4e205eb795174db6a33f14a978bf7c7ed5ac'
CHECKER_BLOB='eb8dccdfdba09c6516dbe648a590a991cbaf2882'
EXPECTED='03dc56137b38034441e782400dd397e8341d7fa7f3ac0fe050fec2119c717d39'

def require(ok,msg):
    if not ok: raise ValueError(msg)

def pinned_manifest(path):
    data=guard.read_pinned(path,MANIFEST_BLOB)
    obj=json.loads(data)
    require(obj['id']=='classic-no-auto-standby-experimental' and len(obj['edits'])==1 and
            obj['edits'][0]['finding']=='F07' and obj['edits'][0]['window']=='W2' and
            obj['edits'][0]['bank']=='both','standalone scope mismatch')
    return obj

def independent_checker():
    path=Path(__file__).resolve().with_name('packed_code_union.py')
    data=guard.read_pinned(path,CHECKER_BLOB)
    module=types.ModuleType('standby_independent_checker')
    module.__file__=str(path)
    exec(compile(data,str(path),'exec'),module.__dict__)
    return module

def review(raw,manifest):
    guard.owner_local()
    reg.p.verify_tools()
    checker=independent_checker()
    codec=reg.p.packer.codec
    old=checker.verify(raw,codec)
    require(hashlib.sha256(raw).hexdigest()==guard.BASELINE,'original mismatch')
    require(old[2]==old[3],'original W2 copies')
    packed,report=reg.p.packer.build(raw,manifest)
    require(report['output_sha256']==EXPECTED and len(packed)==0x80000 and
            report['changed_bytes']==38 and report['configuration_preserved'] is True and
            report['outside_allowed_ranges_unchanged'] is True,'standalone identity/scope')
    require(report['release_approved'] is False and report['hardware_validated'] is False,'unexpected approval')
    new=checker.verify(packed,codec)
    # Independent prior CRC/packing algebra on the exact historical manifest.
    small=tuple((int(e['offset'],16),e['expected'],e['replacement']) for e in manifest['edits'])
    independent,reserved=checker.reconstruct(raw,old,codec,('standalone-review',small,False,(),EXPECTED,38))
    require(independent==new,'independent reconstructed view mismatch')
    require(old[:2]==new[:2] and not reserved[0] and not reserved[1],'W1 changed')
    prior,local,combined=checker.w2_domain(old[2])
    rows={}
    combined_record=reg.catalog()['profiles']['classic-exp02']['code_data_evidence']
    combined_reserved=set()
    for a,o,n in checker.E02: combined_reserved.update(range(a,a+len(bytes.fromhex(n))))
    for i,bank in ((2,0),(3,1)):
        require(reserved[i]<=combined_reserved,'standalone reservation not a subset')
        row=checker.screen(old[i],new[i],reserved[i],combined,checker.SYNTH,0)
        require(row['changed_payload']==3 and row['reserved']==3 and
                row['finite_reserved_overlap']==row['finite_payload_overlap']==row['synthetic_changed_overlap']==0,
                'standalone CODE screen mismatch')
        require(row['changed_payload']<=combined_record['views'][f'W2b{bank}']['changed_payload'],'combined comparison mismatch')
        rows[f'W2b{bank}']=row
    require(len(checker.diff(raw,packed))==38,'independent raw diff')
    return {'schema':1,'scope':'historical-standalone-offline-review','candidate_sha256':EXPECTED,
            'baseline_sha256':guard.BASELINE,'manifest_blob':MANIFEST_BLOB,'manifest_commit':W05_COMMIT,
            'independent_checker_blob':CHECKER_BLOB,'spi_changed_bytes':38,'W2_payload_changed_bytes':6,
            'dependent_metadata_changed_bytes':32,'outer_checksums':10,'inner_checksums':2,
            'configuration_preserved':True,'W1_unchanged':True,'W2_copies_verified':True,
            'independent_packing_identity_match':True,'finite_W2_domain':len(combined),'views':rows,
            'standalone_reserved_subset_of_classic_exp02':True,'all_path_code_data_proven':False,
            'historical_timer_execution_rerun':False,'actual_hardware_validated':False,'physical_restore_proven':False,
            'full_G2_qualified':False,'release_approved':False,'image_exported':False,
            'registered_profile_added':False,'modified_export_hold_retained':True}

def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('baseline',type=Path);p.add_argument('manifest',type=Path)
    a=p.parse_args(argv)
    try:
        guard.owner_local()
        manifest=pinned_manifest(a.manifest)
        raw,_=reg.load_input(a.baseline)
        print(json.dumps(review(raw,manifest),sort_keys=True,indent=2))
    except (OSError,ValueError,TypeError,KeyError,RuntimeError) as e:
        print('FAIL: '+str(e),file=sys.stderr);return 1
    return 0
if __name__=='__main__':sys.exit(main())
