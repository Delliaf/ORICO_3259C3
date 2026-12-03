"""Offline cross-source comparison of selected USB Bench and SMART observations.
A difference is not proof of damage, ownership, or a required correction.
"""
import media_evidence as media
import smart_report as smart

FIELDS=('capacity_bytes','logical_block_bytes','reported_physical_block_bytes',
        'rotation_class','rotation_rpm')


def compare(smart_obj,bench_obj):
    a=smart.selected(smart_obj)
    b=media.extract(bench_obj)
    f=a['fields'];m=b['media']
    errors=[]
    for name in ('capacity_bytes','block_count','logical_block_size','physical_block_size'):
        if name in f and f[name]==0:errors.append('zero_'+name)
    if f.get('logical_block_size') and f.get('physical_block_size'):
        if f['physical_block_size']%f['logical_block_size']:
            errors.append('physical_size_not_multiple_of_logical')
    if all(k in f for k in ('block_count','logical_block_size','capacity_bytes')):
        if f['block_count']*f['logical_block_size']!=f['capacity_bytes']:
            errors.append('smart_capacity_product_disagrees')
    unavailable=a['invocation_or_command_error_reported']
    rotation=f.get('rotation',{})
    rotation_class=rotation.get('classification')
    if rotation_class not in ('rotating','non_rotating'):rotation_class=None
    usb_class=m['rotation_class'] if m['rotation_class'] in ('rotating','non_rotating') else None
    values={
        'capacity_bytes':(f.get('capacity_bytes'),m['capacity_bytes']),
        'logical_block_bytes':(f.get('logical_block_size'),m['logical_block_bytes']),
        'reported_physical_block_bytes':(f.get('physical_block_size'),m['reported_physical_block_bytes']),
        'rotation_class':(rotation_class,usb_class),
        'rotation_rpm':(rotation.get('rpm'),m['rotation'] if usb_class=='rotating' else None),
    }
    rows=[]
    for name in FIELDS:
        x,y=values[name]
        if unavailable:status='smart_command_error_reported'
        elif name in FIELDS[:3] and errors:status='inconsistent_smart_geometry'
        elif x is None or y is None:status='unresolved'
        else:status='equal' if x==y else 'different'
        rows.append({'field':name,'smart_reported':x,'usb_reported':y,'status':status})
    candidate=b['historical_candidate']
    historical=None
    if candidate is not None and candidate['two_reported_passes_agree']:
        x=rotation.get('rpm');y=candidate['candidate_word217']
        status=('smart_command_error_reported' if unavailable else
                'unresolved' if x is None or media.classify(y)!='rotating' else
                'equal' if x==y else 'different')
        historical={'smart_reported_rpm':x,'historical_candidate_word217':y,
                    'status':status,'fresh_identify_proven':False,'candidate_owner_attested':False}
    return {'schema':'orico.diag.smart_usb_media.compare.v1',
            'provenance':'selected_unverified_report_comparison','smart':a,'usb':b,
            'smart_geometry_consistency_issues':errors,'comparisons':rows,
            'historical_rotation_comparison':historical,
            'stock_rc16_metadata_pattern_matches':not m['lbpme'] and not m['lbprz'] and
                m['reported_physical_block_bytes']==m['logical_block_bytes'],
            'stock_pattern_is_not_running_code_attestation':True,
            'same_device_attested':False,'native_geometry_proven':False,
            'physical_trim_support_proven':False,'disk_damage_established':False,
            'root_cause':'not established','live_authorized':False}
