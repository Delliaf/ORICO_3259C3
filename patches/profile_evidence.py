"""Bind existing bounded W08.35 evidence to an exact registered profile.

This is report provenance, not a new experiment or a placement clearance.
"""
import hashlib
import json
from pathlib import Path
import qualification_guard as guard

ROOT=Path(__file__).resolve().parents[1]
REL='release/handoffs/2026-12-03-W08.35-packed-code-union.json'
COMMIT='6933c19cd47397ccc4afa7a0181c83a5d8fd3b93'
BLOB='43d8e5d31195fc802a147aacf8811b1d04571c7a'
SHA='19c0c8ec924a0c7ff2006be17322c8ec5b9e3fea3e69380afa7bccc1f5d874d3'
VIEWS=('W1b0','W1b1','W2b0','W2b1')

def require(ok,msg):
    if not ok: raise ValueError(msg)

def load(registry,path=None):
    """Refuse missing/stale evidence rather than silently reporting zero hits."""
    path=ROOT/REL if path is None else Path(path)
    require(path.is_file() and path.stat().st_size<=65536,'pinned CODE evidence missing or oversized')
    data=path.read_bytes()
    require(len(data)<=65536 and guard.blob(data)==BLOB and hashlib.sha256(data).hexdigest()==SHA,
            'pinned CODE evidence mismatch')
    r=json.loads(data)
    require(r['schema']==1 and r['baseline_sha256']==guard.BASELINE and
            r['all_path_code_data_proven'] is False and r['W1_nested_new_targets_included'] is False and
            r['image_exported'] is False and r['hardware_validated'] is False and r['release_approved'] is False,
            'CODE evidence scope mismatch')
    require(set(r['profiles'])==set(registry),'CODE evidence profile inventory mismatch')
    result={}
    for name,row in registry.items():
        e=r['profiles'][name]
        require(e['sha256']==row['sha256'] and e['spi_changed_bytes']==row['changed_bytes'],
                'CODE evidence profile identity mismatch: '+name)
        require(set(e['views'])==set(VIEWS),'CODE evidence view inventory')
        for view in e['views'].values():
            require(view['all_path_unknown'] is True,'CODE evidence unknown paths missing')
            for k in ('changed_payload','changed_inner_checksum','finite_payload_overlap','finite_checksum_overlap',
                      'finite_reserved_overlap','synthetic_changed_overlap','synthetic_reserved_overlap','reserved'):
                require(type(view[k]) is int and view[k]>=0,'invalid CODE count')
            require(view['changed_payload']<=view['reserved'],'invalid CODE reservation')
        result[name]={'source':{'commit':COMMIT,'path':REL,'blob':BLOB,'sha256':SHA},
                      'evidence_kind':'historical-exact-packed-comparison',
                      'profile_sha256':e['sha256'],'spi_changed_bytes':e['spi_changed_bytes'],
                      'finite_domains':r['finite_domains'],'views':e['views'],
                      'finite_changed_overlap':sum(v['finite_payload_overlap']+v['finite_checksum_overlap'] for v in e['views'].values()),
                      'synthetic_changed_overlap':sum(v['synthetic_changed_overlap'] for v in e['views'].values()),
                      'all_path_code_data_proven':False,'W1_nested_new_targets_included':False,
                      'executed_this_invocation':False,'placement_approved':False,'release_approved':False}
    return result

def attach(report,evidence):
    require(report['sha256']==evidence['profile_sha256'] and report['changed_bytes']==evidence['spi_changed_bytes'],
            'packed image/evidence identity mismatch')
    report['code_data_evidence']=evidence
    return report
