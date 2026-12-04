#!/usr/bin/env python3
"""Read-only comparison of registered historical qualification reports.

Verifies saved file identities, scope, and explicit evidence fields against an
already verified registered batch. Does not execute firmware or attest a run.
"""
import argparse
import hashlib
import json
from pathlib import Path
import sys
import batch_build as batch_tool
import registered_build as reg

LIMIT=2*1024*1024
NAMES=('classic-exp05','hybrid-exp05','joint-exp05')
FIELDS=('sha256','changed_bytes','code_data_evidence','formal_blockers',
        'configuration_preserved','outer_checksums','inner_checksums','output_policy')
FALSE=('hardware_validated','release_approved','image_exported',
       'export_gate_passed','qualification_fresh_compile')

def require(ok,msg):
    if not ok: raise ValueError(msg)

def sha(data):
    return hashlib.sha256(data).hexdigest()

def unique(items):
    result={}
    for k,v in items:
        require(k not in result,'duplicate report key: '+k)
        result[k]=v
    return result

def bad_constant(x):
    raise ValueError('invalid report constant: '+x)

def decode(data):
    require(type(data) is bytes and 0<len(data)<=LIMIT,'report size')
    result=json.loads(data,object_pairs_hook=unique,parse_constant=bad_constant)
    require(type(result) is dict,'report object')
    return result

def read(path):
    require(path.is_file() and path.stat().st_size<=LIMIT,'missing or oversized report')
    with path.open('rb') as f:data=f.read(LIMIT+1)
    decode(data)
    return data

def verify_one(batch,name,summary_data,detail_data):
    require(name in NAMES,'unsupported profile')
    summary=decode(summary_data);detail=decode(detail_data)
    require(summary['profile']==name and summary['baseline_sha256']==batch['baseline_sha256'],
            'summary profile/baseline mismatch')
    require(sha(detail_data)==summary['full_qualifier_report_sha256'],'detailed report hash mismatch')
    for k in FIELDS:
        require(summary[k]==batch['profiles'][name][k],'batch identity/evidence mismatch: '+k)
    require(summary['input']==batch['input'],'input provenance mismatch')
    require(summary['historical_suite_completed'] is True and summary['dependency_snapshot_rebuilt'] is True,
            'historical completion/environment missing')
    require(summary['gates']['G2']=='blocked' and summary['gates']['G6']=='blocked'
            and all(summary['gates'][k]=='not-run' for k in ('G3','G4','G5'))
            and all(summary[k] is False for k in FALSE),'historical scope mismatch')
    require(summary['qualification_compile_attestation']=='not-attested-by-wrapper','compile attestation mismatch')
    reg.validate_full(name,detail,summary['sha256'])
    # Old reports deliberately do not acquire a new source snapshot assertion.
    source_status='not-recorded'
    if 'qualification_source_snapshot' in summary:
        import historical_snapshot as historical
        require(summary['qualification_source_snapshot']==historical.summary(),'historical source declaration mismatch')
        source_status='matches-current-pin-declaration'
    row={'sha256':summary['sha256'],'changed_bytes':summary['changed_bytes'],
         'summary_sha256':sha(summary_data),'detail_sha256':sha(detail_data),'detail_size':len(detail_data),
         'G2':'blocked','historical_suite_completed':True,'historical_source_snapshot_status':source_status}
    if name!='joint-exp05':
        mode='nas-classic' if name=='classic-exp05' else 'nas-hybrid'
        r=detail['profiles'][mode];q=r['qualification']
        require(q['in_memory_image_sha256']==summary['sha256'] and r['local_output_requested'] is False,
                'historical image/output mismatch')
        require(q['selected_native_modules']==reg.catalog()['profiles'][name]['modules'],'historical module inventory')
        require(r['historical_abi14']['identical_results'] is True and r['current_emulator']['identical_results'] is True,
                'historical execution evidence missing')
        require(r['placement_regression']['state_match_except_steps'] is True and
                r['placement_regression']['caller_negative_view_rejected'] is True,'placement evidence missing')
        require(q['parking_regression']['repeat_native_reports_identical'] is True and
                q['session_regression']['identical_results'] is True,'parking/session evidence missing')
        require(q['w03_regression']['synthetic_capacity_check_passed'] is True and
                q['w04_regression']['full_state_bus_match'] is True,'historical W03/W04 evidence missing')
        require(q['w03_regression']['capacity_table_freshness_proven'] is False and
                q['w04_regression']['physical_durability_proven'] is False,'historical physical scope mismatch')
        row.update(w03_cases=q['w03_regression']['cases'],w04_cases=q['w04_regression']['cases'],
                   parking_pairs=q['parking_regression']['pairs'],abi14_sessions=r['historical_abi14']['sessions'],
                   abi15_sessions=r['current_emulator']['sessions'],
                   placement_pairs=r['placement_regression']['caller_pairs'],selected_modules=len(q['selected_native_modules']))
    return row

def inventory(batch_path,paths):
    data=batch_tool.read_report(batch_path)
    batch=decode(data)
    require(set(paths)==set(NAMES),'exact three profile reports required')
    rows={name:verify_one(batch,name,read(paths[name]/'report.json'),read(paths[name]/'PRIVATE_qualification.json'))
          for name in NAMES}
    return {'schema':1,'kind':'historical-exp05-report-inventory','batch_sha256':sha(data),'profiles':rows,
            'stored_report_consistency_verified':True,'executed_this_invocation':False,
            'execution_attested':False,'release_approved':False,'hardware_validated':False,'image_exported':False}

def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('batch',type=Path)
    for n in NAMES:p.add_argument('--'+n,type=Path,required=True)
    a=p.parse_args(argv)
    try:
        reg.guard.owner_local()
        result=inventory(a.batch,{n:getattr(a,n.replace('-','_')) for n in NAMES})
        print(json.dumps(result,sort_keys=True,indent=2))
    except (OSError,ValueError,TypeError,KeyError,RuntimeError) as e:
        print('FAIL: '+str(e),file=sys.stderr);return 1
    return 0
if __name__=='__main__':sys.exit(main())
