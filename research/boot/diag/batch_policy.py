"""Selected policy summary of validated complete USB Bench 0.5.0 reports.
Read-only offline; page-control masks are never interpreted as actual settings.
"""
from verify_report050 import inspect as verify

LABELS=('current','changeable','default','saved')


def summarize(report):
    out=verify(report)
    modes=out['mode_rows']
    pairs={(r['page'],r['control']):r['selected_equal'] for r in out['mode_width_comparisons']}
    power=out['power_proposal']
    result={}
    for pc,label in enumerate(LABELS):
        cache=modes[f'std_mode10_08_{pc}']
        power6=modes[f'std_mode6_1a_{pc}']
        result[label]={
            'meaning':'changeability_mask' if pc==1 else 'reported_setting',
            'standby_z':power6.get('standby_z') if pairs['1A',pc] else None,
            'standby_timer_raw':power6.get('timer_raw_be32') if pairs['1A',pc] else None,
            'wce':cache.get('wce') if pairs['08',pc] else None,
            'rcd':cache.get('rcd') if pairs['08',pc] else None,
            'power_widths_agree':pairs['1A',pc], 'cache_widths_agree':pairs['08',pc],
        }
    def field(name):
        cur=result['current'][name];mask=result['changeable'][name]
        if cur is None or mask is None: return 'unresolved'
        if name=='standby_timer_raw':
            return 'full_mask_reported' if mask==0xffffffff else 'zero_mask_reported' if mask==0 else 'partial_mask_reported'
        return 'changeable_reported' if mask else 'not_changeable_reported'
    current=result['current'];saved=result['saved'];default=result['default']
    def differences(a,b):
        return {k: {'first':a[k], 'second':b[k]} for k in ('standby_z','standby_timer_raw','wce','rcd')
                if a[k] is not None and b[k] is not None and a[k]!=b[k]}
    return {'schema':'orico.diag.batch_policy.v1','provenance':'validated_report_selected_fields_only',
            'selected':result, 'changeability':{k:field(k) for k in ('standby_z','standby_timer_raw','wce','rcd')},
            'current_vs_saved_differences':differences(current,saved),
            'current_vs_default_differences':differences(current,default),
            'reported_power_saveable':power['saveable_advertised'],
            'logical_device':out['logical_device'],'scsi_queries':out['scsi_queries'],
            'good':out['good'],'rejected':out['rejected'],'reported_rotation':out['rotation_reported'],
            'capacity_bytes':out['capacity_bytes'],'logical_block_bytes':out['logical_block_bytes'],
            'lbpu_reported':out['lbpu_reported'],'lbpme_reported':out['lbpme_reported'],
            'report_luns':out['report_luns'],'selected_width_disagreements':[r for r in out['mode_width_comparisons'] if not r['selected_equal']],
            'selected_fields_only':True,'raw_mode_pages_verified':False,
            'same_device_attested':False,'persistence_proven':False,
            'physical_cache_state_proven':False,'physical_standby_proven':False,
            'setting_write_authorized':False,'live_authorized':False}


def compare(first,second):
    a,b=summarize(first),summarize(second)
    changes=[];unknown=[]
    for label in LABELS:
        for field in ('standby_z','standby_timer_raw','wce','rcd'):
            x,y=a['selected'][label][field],b['selected'][label][field]
            row={'page_control':label,'field':field,'before':x,'after':y}
            if x is None or y is None:unknown.append(row)
            elif x!=y:changes.append(row)
    return {'schema':'orico.diag.batch_policy.compare.v1','first':a,'second':b,
            'reported_changes':changes,'unresolved_comparisons':unknown,
            'logical_address_equal':a['logical_device']==b['logical_device'],
            'same_device_attested':False,'persistence_proven':False,'causality_established':False,
            'full_page_equality_proven':False,'physical_effects_proven':False,'live_authorized':False}
