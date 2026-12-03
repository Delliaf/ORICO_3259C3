"""Selected offline smartctl JSON import. Never runs smartctl or touches disks."""
from standard_storage import rotation, require, bundle

def uint(v,cap=(1<<64)-1):
    require(type(v) is int and 0<=v<=cap,'invalid integer')
    return v

def boolean(v):
    require(type(v) is bool,'invalid bool')
    return v

def object_(v):
    require(isinstance(v,dict),'invalid object')
    return v

def selected(obj):
    obj=object_(obj)
    fmt=obj.get('json_format_version')
    require(isinstance(fmt,list) and len(fmt)==2 and uint(fmt[0],255)==1 and uint(fmt[1],255)>=0,'unsupported smartctl JSON format')
    code=uint(object_(obj['smartctl'])['exit_status'],255)
    f={}
    # Bits 0-2 indicate invocation/open/command errors. Data can be partial.
    if 'smart_status' in obj: f['smart_passed']=boolean(object_(obj['smart_status'])['passed'])
    if 'rotation_rate' in obj:
        n=uint(obj['rotation_rate'],65535)
        f['rotation']={'reported_rate':n,'classification':'non_rotating' if n==0 else
                       'rotating' if 1025<=n<=65534 else 'unresolved','rpm':n if 1025<=n<=65534 else None}
    if 'user_capacity' in obj:
        c=object_(obj['user_capacity']); f['capacity_bytes']=uint(c['bytes'])
        if 'blocks' in c:f['block_count']=uint(c['blocks'])
    for k in ('logical_block_size','physical_block_size','power_cycle_count'):
        if k in obj:f[k]=uint(obj[k])
    if 'temperature' in obj and 'current' in object_(obj['temperature']):
        v=obj['temperature']['current']
        require(type(v) is int and -100<=v<=200,'invalid temperature')
        f['temperature_c']=v
    if 'power_on_time' in obj and 'hours' in object_(obj['power_on_time']):
        f['power_on_hours']=uint(obj['power_on_time']['hours'])
    attrs=[]
    allowed={5,9,10,12,187,188,190,194,196,197,198,199}
    if 'ata_smart_attributes' in obj:
        rows=object_(obj['ata_smart_attributes'])['table']
        require(isinstance(rows,list) and len(rows)<=256,'invalid attribute table')
        seen=set()
        for row in rows:
            row=object_(row); a=uint(row['id'],255)
            require(a not in seen,'duplicate attribute'); seen.add(a)
            if a not in allowed: continue
            r={'id':a}
            for k in ('value','worst','thresh'):
                if k in row:r[k]=uint(row[k],255)
            if 'raw' in row and 'value' in object_(row['raw']):
                r['raw_value']=uint(row['raw']['value'])
            attrs.append(r)
    return {'schema':'orico.diag.smart.import.v1','fields':f,
            'selected_ata_attributes':attrs,'smartctl_exit_status':code,
            'invocation_or_command_error_reported':bool(code&7),
            'reported_health_or_history_bits':code&248,
            'provenance':'offline_unverified_smartctl_report',
            'health_guaranteed':False,'attribute_meanings_vendor_dependent':True,
            'physical_device_attested':False,'live_authorized':False}

def compare(smart,standard):
    a=selected(smart); b=bundle(standard); f=a['fields']; r=b['responses']
    warnings=[]
    if not a['invocation_or_command_error_reported']:
        cap=r.get('capacity16',{})
        if cap.get('capacity_bytes') is not None and f.get('capacity_bytes') is not None and cap['capacity_bytes']!=f['capacity_bytes']:
            warnings.append('reported_capacity_disagreement')
        if cap.get('logical_block_bytes') is not None and f.get('logical_block_size') is not None and cap['logical_block_bytes']!=f['logical_block_size']:
            warnings.append('reported_block_size_disagreement')
        x=f.get('rotation',{});y=r.get('vpd_b1',{})
        if x.get('classification')=='rotating' and y.get('classification')=='non_rotating':
            warnings.append('rotating_reported_by_smartctl_non_rotating_by_scsi')
        elif x.get('classification')=='non_rotating' and y.get('classification')=='rotating':
            warnings.append('non_rotating_reported_by_smartctl_rotating_by_scsi')
        elif x.get('rpm') is not None and y.get('rpm') is not None and x['rpm']!=y['rpm']:
            warnings.append('reported_rpm_disagreement')
    return {'schema':'orico.diag.smart.crosscheck.v1','smart':a,'standard':b,
            'cross_report_disagreements':warnings,'same_device_established':False,
            'root_cause':'not established','live_authorized':False}
