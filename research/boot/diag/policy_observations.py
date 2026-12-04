"""Two-session selected policy evidence comparison, offline only.
No physical identity, runtime state, persistence or causality inferred.
"""
from verify_report050 import inspect, require
import power_stage

LABELS=('current','changeable','default','saved')
FIELDS=('standby_z','standby_timer_raw','wce','rcd')
STOP_STATES={'stopped_standard_transport_error','stopped_standard_scsi_error','stopped_standard_invalid_response'}


def observation(a,b):
    # Inputs are selected field observations, not settings or device state.
    if a is None and b is None: state='unobserved'
    elif a is None or b is None: state='single_width_reported'
    elif a==b: state='both_widths_agree'
    else: state='width_disagreement'
    return {'state':state,'mode10':a,'mode6':b,
            'agreed_value':a if state=='both_widths_agree' else None}


def selected(report):
    if power_stage.matches_profile(report):
        out=power_stage.inspect(report)
        rows={}
        p10=tuple((bool(page['standby_z_bit']),page['timer_raw_be32']) if page is not None else (None,None)
                  for page in (out['pages'][label] for label in LABELS))
        scope='power_stage'
        stage_complete=out['complete']
        batch_complete=False
    else:
        partial=report.get('state') in STOP_STATES
        out=inspect(report,partial=partial)
        rows=out['validated_mode_rows'] if partial else out['mode_rows']
        power=out['power_proposal']
        p10=(
            (bool(power['current_standby_z']),power['current_timer_raw']),
            (bool(power['changeable_standby_z_mask']),power['changeable_timer_mask']),
            (bool(power['default_standby_z']),power['default_timer_raw']),
            (bool(power['saved_standby_z']),power['saved_timer_raw']),
        )
        scope='standard_batch'
        stage_complete=batch_complete=not partial
    def get(name,key):
        row=rows.get(name)
        return row.get(key) if row is not None and row['status']=='good' else None
    result={}
    for pc,label in enumerate(LABELS):
        p=f'std_mode6_1a_{pc}';c10=f'std_mode10_08_{pc}';c6=f'std_mode6_08_{pc}'
        result[label]={
            'meaning':'changeability_mask' if pc==1 else 'reported_setting',
            'standby_z':observation(p10[pc][0],get(p,'standby_z')),
            'standby_timer_raw':observation(p10[pc][1],get(p,'timer_raw_be32')),
            'wce':observation(get(c10,'wce'),get(c6,'wce')),
            'rcd':observation(get(c10,'rcd'),get(c6,'rcd')),
        }
    return {'schema':'orico.diag.policy_observations.v1',
            'provenance':'validated_selected_report_fields_only','complete':batch_complete,
            'capture_scope':scope,'stage_complete':stage_complete,
            'logical_device':out['logical_device'],'selected':result,
            'good':out['good'],'rejected':out['rejected'],
            'terminal_operation':out.get('terminal_operation'),
            'physical_device_attested':False,'runtime_policy_attested':False,
            'persistence_proven':False,'raw_page_equality_proven':False,
            'setting_write_authorized':False,'live_authorized':False}


def compare(first,second):
    a,b=selected(first),selected(second)
    rows=[]
    for label in LABELS:
        for field in FIELDS:
            x=a['selected'][label][field];y=b['selected'][label][field]
            # Require both widths agreeing in each capture to classify
            # confirmed *reported-field* differences. Preserve lesser evidence.
            if x['state']=='width_disagreement' or y['state']=='width_disagreement':
                state='unresolved_width_disagreement'
            elif x['state']=='both_widths_agree' and y['state']=='both_widths_agree':
                state='agreed_reported_value_equal' if x['agreed_value']==y['agreed_value'] else 'agreed_reported_value_changed'
            else:
                overlaps=[k for k in ('mode10','mode6') if x[k] is not None and y[k] is not None]
                if not overlaps:state='unresolved_no_common_width'
                else:state='single_width_difference' if any(x[k]!=y[k] for k in overlaps) else 'single_width_equal'
            rows.append({'page_control':label,'field':field,'classification':state,'before':x,'after':y})
    return {'schema':'orico.diag.policy_observation_compare.v1',
            'first':a,'second':b,'comparisons':rows,
            'logical_address_equal':a['logical_device']==b['logical_device'],
            'same_device_attested':False,'chronological_order_attested':False,
            'causality_established':False,'runtime_policy_attested':False,
            'persistence_proven':False,'physical_cache_state_proven':False,
            'physical_standby_proven':False,'live_authorized':False}
