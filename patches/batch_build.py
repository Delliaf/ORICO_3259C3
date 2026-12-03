#!/usr/bin/env python3
"""Registered batch report from one owner-local snapshot. No firmware export."""
import argparse
import hashlib
import json
from pathlib import Path
import sys
import zipfile
import registered_build as reg
import qualification_guard as guard
import batch_inputs as dependencies

MAX_REPORT=2*1024*1024
ROW_KEYS=('sha256','size','changed_bytes','configuration_preserved','reproducible_repack',
          'outer_checksums','inner_checksums','formal_blockers','output_policy','gates',
          'code_data_evidence','bundle_origin')
TOP_KEYS={'schema','kind','baseline_sha256','input','profile_count','profiles','audit_export_hold',
          'full_original_dependent_qualification','all_path_code_data_proven','image_exported',
          'release_approved','hardware_validated','inputs_lock'}
INPUT_KEYS={'sha256','size','input_kind','input_file_sha256','input_file_size',
            'two_dump_and_header_match','physical_backup_confirmed','outer_checksums','inner_checksums'}

def require(ok,msg):
    if not ok: raise ValueError(msg)

def canonical(obj):
    return (json.dumps(obj,sort_keys=True,indent=2,allow_nan=False)+'\n').encode('utf-8')

def validate_record(record):
    require(type(record) is dict and set(record)==INPUT_KEYS,'batch input record schema')
    require(record['sha256']==guard.BASELINE and type(record['size']) is int and record['size']==0x80000
            and record['physical_backup_confirmed'] is False
            and record['outer_checksums']==10 and record['inner_checksums']==2,'batch input record identity')
    digest=record['input_file_sha256']
    require(type(digest) is str and len(digest)==64 and all(c in '0123456789abcdef' for c in digest),'batch input digest')
    kind=record['input_kind'];size=record['input_file_size']
    require(type(size) is int and 0<size<=reg.inputs.MAX_ARCHIVE,'batch input size')
    require((kind=='raw' and size==0x80000 and digest==guard.BASELINE and record['two_dump_and_header_match'] is False)
            or (kind=='zip' and record['two_dump_and_header_match'] is True),'batch input provenance')

def validate_report(obj,registry=None):
    # Check declared content against pinned catalog, not proof of actual execution.
    registry=reg.catalog() if registry is None else registry
    require(type(obj) is dict and set(obj)==TOP_KEYS,'batch report schema')
    require(type(obj['schema']) is int and obj['schema']==1 and obj['kind']=='registered-offline-batch'
            and obj['baseline_sha256']==guard.BASELINE and type(obj['profile_count']) is int and obj['profile_count']==10,
            'batch report identity')
    require(all(obj[k] is False for k in ('all_path_code_data_proven','image_exported','release_approved','hardware_validated'))
            and obj['full_original_dependent_qualification']=='not-run'
            and obj['audit_export_hold']==registry['audit_export_hold'],'batch report scope')
    validate_record(obj['input'])
    require(type(obj['profiles']) is dict and set(obj['profiles'])==set(registry['profiles']),'batch profile inventory')
    origins=set()
    for name,row in obj['profiles'].items():
        expected=registry['profiles'][name]
        require(type(row) is dict and set(row)==set(ROW_KEYS),'batch row schema: '+name)
        require(row['sha256']==expected['sha256'] and type(row['size']) is int and row['size']==0x80000
                and type(row['changed_bytes']) is int and row['changed_bytes']==expected['changed_bytes']
                and row['configuration_preserved'] is True and row['reproducible_repack'] is True
                and row['outer_checksums']==10 and row['inner_checksums']==2,'batch row identity: '+name)
        gates={'G0':'offline-only','G1':'pass-offline','G2':'blocked' if expected['formal_blockers'] else 'not-run',
               'G3':'not-run','G4':'not-run','G5':'not-run','G6':'blocked'}
        require(row['formal_blockers']==expected['formal_blockers'] and row['output_policy']==expected['output_policy']
                and row['gates']==gates and row['code_data_evidence']==expected['code_data_evidence'],
                'batch row gate/evidence mismatch: '+name)
        if expected['modules']:
            require(row['bundle_origin'] in ('external-verified-bytes','historical-digest-recovery'),'batch module provenance')
            origins.add(row['bundle_origin'])
        else:
            require(row['bundle_origin']=='none','batch unexpected bundle provenance')
    require(len(origins)==1,'batch inconsistent module provenance')
    require(obj['inputs_lock']==dependencies.locks(next(iter(origins))),'batch dependency lock mismatch')

def batch(raw,input_record,manifest_dir,bundle_path=None):
    """Build every profile in memory using the same raw bytes; release none."""
    guard.owner_local()
    validate_record(input_record)
    require(type(raw) is bytes and hashlib.sha256(raw).hexdigest()==guard.BASELINE,
            'batch baseline mismatch')
    registry=reg.catalog()
    inputs_lock=dependencies.preflight(manifest_dir,bundle_path)
    # Packer rechecks each exact pinned manifest/bundle at time of use.
    rows={}
    for name,expected in sorted(registry['profiles'].items()):
        path=manifest_dir if name in reg.W05 else None
        bundle=bundle_path if expected['modules'] else None
        image,report=reg.build(raw,name,path,bundle)
        digest=hashlib.sha256(image).hexdigest()
        require(len(image)==0x80000 and digest==expected['sha256'] and report['sha256']==digest,
                'batch profile hash mismatch: '+name)
        require(sum(a!=b for a,b in zip(raw,image))==expected['changed_bytes'] and
                report['changed_bytes']==expected['changed_bytes'] and
                report['configuration_preserved'] is True and report['reproducible_repack'] is True and
                report['outer_checksums']==10 and report['inner_checksums']==2 and
                report['release_approved'] is False and report['hardware_validated'] is False and
                report['image_exported'] is False and report['output_policy']==expected['output_policy'],
                'batch profile structural/scope mismatch: '+name)
        require(report['formal_blockers']==expected['formal_blockers'] and
                (not expected['formal_blockers'] or report['gates']['G2']=='blocked'),
                'batch audit gate mismatch: '+name)
        require(report['code_data_evidence']==expected['code_data_evidence'],'batch CODE evidence mismatch')
        if name=='original-reference':
            require(image==raw,'batch original identity')
        # Whitelisted, sanitized summary only. No raw image, changed bytes or private child report.
        rows[name]={k:report[k] for k in ROW_KEYS}
    require(set(rows)==set(registry['profiles']) and len(rows)==10,'incomplete batch')
    result={'schema':1,'kind':'registered-offline-batch','baseline_sha256':guard.BASELINE,
            'input':input_record,'profile_count':len(rows),'profiles':rows,
            'audit_export_hold':registry['audit_export_hold'],'inputs_lock':inputs_lock,
            'full_original_dependent_qualification':'not-run','all_path_code_data_proven':False,
            'image_exported':False,'release_approved':False,'hardware_validated':False}
    validate_report(result,registry)
    return result

def read_report(path):
    require(path.is_file() and path.stat().st_size<=MAX_REPORT,'missing or oversized batch report')
    with path.open('rb') as f: data=f.read(MAX_REPORT+1)
    require(0<len(data)<=MAX_REPORT,'batch report size')
    def pairs(items):
        out={}
        for k,v in items:
            require(k not in out,'duplicate report key: '+k)
            out[k]=v
        return out
    def reject_constant(x):
        raise ValueError('invalid report constant: '+x)
    obj=json.loads(data,object_pairs_hook=pairs,parse_constant=reject_constant)
    require(type(obj) is dict and data==canonical(obj),'batch report must use exact canonical encoding')
    validate_report(obj)
    return data

def save(path,report):
    path=path.resolve()
    require(not path.is_relative_to(reg.ROOT) and path.parent.is_dir() and not path.exists(),
            'batch report must be a new file outside source tree')
    validate_report(report)
    data=canonical(report)
    require(len(data)<=MAX_REPORT,'batch report size')
    reg.write_file(path,data)
    return hashlib.sha256(data).hexdigest()

def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    sub=p.add_subparsers(dest='command',required=True)
    for name in ('pack-all','verify-batch'):
        c=sub.add_parser(name);c.add_argument('baseline',type=Path)
        c.add_argument('--manifest-dir',type=Path,required=True)
        c.add_argument('--bundle',type=Path)
        if name=='pack-all':c.add_argument('--report',type=Path)
        else:c.add_argument('report',type=Path)
    c=sub.add_parser('inspect-batch',help='validate report content without original; no execution attestation')
    c.add_argument('report',type=Path)
    a=p.parse_args(argv)
    try:
        if a.command=='inspect-batch':
            data=read_report(a.report)
            print(json.dumps({'report_schema_and_registry_match':True,'report_sha256':hashlib.sha256(data).hexdigest(),
                              'profile_count':10,'actual_reconstruction_verified':False,
                              'execution_attested':False,'release_approved':False},sort_keys=True,indent=2))
            return 0
        guard.owner_local()
        old=read_report(a.report) if a.command=='verify-batch' else None
        if a.command=='pack-all' and a.report:
            require(not a.report.exists() and not a.report.resolve().is_relative_to(reg.ROOT)
                    and a.report.resolve().parent.is_dir(),'batch report must be a new file outside source tree')
        dependencies.preflight(a.manifest_dir,a.bundle)
        raw,record=reg.load_input(a.baseline)
        result=batch(raw,record,a.manifest_dir,a.bundle)
        data=canonical(result)
        if old is not None:
            require(old==data,'batch report differs from exact reconstructed result')
            print(json.dumps({'exact_batch_match':True,'report_sha256':hashlib.sha256(data).hexdigest(),
                              'profile_count':10,'image_exported':False,'release_approved':False},sort_keys=True,indent=2))
        else:
            if a.report:save(a.report,result)
            sys.stdout.write(data.decode('utf-8'))
    except (OSError,ValueError,TypeError,KeyError,RuntimeError,zipfile.BadZipFile) as e:
        print('FAIL: '+str(e),file=sys.stderr);return 1
    return 0
if __name__=='__main__':sys.exit(main())
