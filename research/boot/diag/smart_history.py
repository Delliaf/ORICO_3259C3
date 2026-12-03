"""Compare two saved ATA SMART observations. No device I/O or identifiers exported."""
from smart_report import selected, require, uint
from datetime import datetime, timedelta, timezone

def identity(obj, key):
    value=obj.get(key)
    if value is None:return None
    require(isinstance(value,str) and len(value)<=256,'invalid reported identity field')
    return value.strip() or None

def timestamp(obj):
    t=obj.get('local_time')
    if t is None:return None
    require(isinstance(t,dict),'invalid reported timestamp')
    # Representable UTC time through year 9999.
    return uint(t['time_t'],253402300799)

def geometry_valid(fields):
    for k in ('capacity_bytes','block_count','logical_block_size','physical_block_size'):
        if k in fields and not fields[k]:return False
    if all(k in fields for k in ('block_count','logical_block_size','capacity_bytes')):
        if fields['block_count']*fields['logical_block_size']!=fields['capacity_bytes']:return False
    if fields.get('logical_block_size') and fields.get('physical_block_size'):
        if fields['physical_block_size']%fields['logical_block_size']:return False
    return True


def compare(first,second):
    a,b=selected(first),selected(second)
    x,y=a['fields'],b['fields']
    ti,tj=timestamp(first),timestamp(second)
    pairs={}
    for key in ('model_name','serial_number','firmware_version'):
        u,v=identity(first,key),identity(second,key)
        pairs[key]='missing' if u is None or v is None else 'equal' if u==v else 'different'
    for key in ('capacity_bytes','logical_block_size'):
        u,v=x.get(key),y.get(key)
        pairs[key]='missing' if u is None or v is None else 'invalid' if not u or not v else 'equal' if u==v else 'different'
    protocols=[]
    for obj in (first,second):
        device=obj.get('device',{})
        require(isinstance(device,dict),'invalid device metadata')
        proto=device.get('protocol')
        require(proto is None or isinstance(proto,str) and len(proto)<=32,'invalid device protocol')
        protocols.append(proto=='ATA')
    time_state='missing' if ti is None or tj is None else 'increasing' if ti<tj else 'not_increasing'
    gate='comparable_reported_observations'
    if a['invocation_or_command_error_reported'] or b['invocation_or_command_error_reported']:
        gate='command_error_reported'
    elif not all(protocols):gate='ata_protocol_not_established'
    elif not geometry_valid(x) or not geometry_valid(y):gate='inconsistent_reported_geometry'
    elif any(v=='different' for v in pairs.values()):gate='reported_identity_or_geometry_differs'
    elif any(v!='equal' for v in pairs.values()):gate='incomplete_identity_or_geometry'
    elif time_state!='increasing':gate='time_order_unresolved'
    permitted=gate=='comparable_reported_observations'
    def observation(u,v):
        state=gate if not permitted else 'missing' if u is None or v is None else 'equal' if u==v else 'increased' if v>u else 'decreased'
        return {'first':u,'second':v,'status':state,
                'numeric_difference':v-u if permitted and u is not None and v is not None else None}
    counters={k:observation(x.get(k),y.get(k)) for k in ('power_on_hours','power_cycle_count')}
    aa={row['id']:row for row in a['selected_ata_attributes']}
    bb={row['id']:row for row in b['selected_ata_attributes']}
    attrs=[]
    for aid in sorted(set(aa)|set(bb)):
        u,v=aa.get(aid,{}),bb.get(aid,{})
        attrs.append({'id':aid,'raw_numeric':observation(u.get('raw_value'),v.get('raw_value')),
                      'normalized':observation(u.get('value'),v.get('value'))})
    return {'schema':'orico.diag.smart_history.v1','provenance':'saved_unverified_ata_smart_reports',
            'comparison_gate':gate,'reported_identity_field_comparisons':pairs,
            'time_order':time_state,'reported_interval_seconds':tj-ti if ti is not None and tj is not None and ti<tj else None,
            'reported_time_utc':[(datetime(1970,1,1,tzinfo=timezone.utc)+timedelta(seconds=t)).isoformat() if t is not None else None for t in (ti,tj)],
            'smartctl_exit_statuses':[a['smartctl_exit_status'],b['smartctl_exit_status']],
            'reported_power_counters':counters,'selected_attribute_changes':attrs,
            'same_device_attested':False,'fresh_measurements_attested':False,
            'counter_wrap_or_reset_established':False,'attribute_meanings_vendor_dependent':True,
            'physical_power_loss_established':False,'causality_established':False,
            'health_guaranteed':False,'live_authorized':False}
