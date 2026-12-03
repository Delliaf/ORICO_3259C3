"""Import isolated power-stage observations, including early stops.
No transport or setting changes. Only finalized reports after successful inquiry.
"""
import math
from power_report import HOST, OPS, LABELS, page, require, uint, exact
from trial031 import logical_address as logical
from trial040 import power_preflight as power
from bench_evidence import BASELINE

STOP_STATES={'stopped_power_transport_error','stopped_power_scsi_error','stopped_power_invalid_response'}

def matches_profile(r):
    return r.get('trial_mode')=='standard_power_page_preflight' and r.get('version') in ('0.4.0','0.5.0')

def inspect(r):
    require(isinstance(r,dict) and matches_profile(r) and r.get('schema')=='orico.usb.trial.v1'
        and r.get('profile_baseline_sha256')==BASELINE,'unsupported power stage profile')
    state=r.get('state')
    complete=state=='complete'
    require(complete or state in STOP_STATES,'unsupported power stage state')
    require(r.get('owner_confirmed_expendable_single_disk') is True and r.get('bay_owner_label') is None
            and 'standard_batch' not in r,'isolated power stage required')
    if r['version']=='0.5.0' and complete:
        require(r.get('standard_batch_authorized') is False,'explicit skipped standard stage required')
    else:
        require('standard_batch_authorized' not in r,'unexpected standard consent')
    target=r['target'];d=target['usb_device_descriptor']
    require((d['vid'],d['pid'],d['bcdDevice'],target['usb_service'])==('152D','0561','0007','UASPStor')
        and len(target['storage_interfaces'])==1,'wrong reported target')
    steps=r['steps']
    require(isinstance(steps,list) and 6<=len(steps)<=9,'wrong power stage count')
    require(tuple(s['name'] for s in steps[:4])==HOST and all(s['status']=='ok' for s in steps[:4]),'wrong host steps')
    end=-1
    for s in steps:
        start=uint(s['host_start_ns'],(1<<64)-1);stop=uint(s['host_end_ns'],(1<<64)-1)
        require(end<=start<=stop,'host chronology');end=stop
    accepted=steps[4:] if complete else steps[4:-1]
    require(len(accepted)==5 if complete else 1<=len(accepted)<=4,'power prefix length')
    require([s['name'] for s in steps[4:]]==['lun1_'+name for name in OPS[:len(steps)-4]],'wrong step names')
    address=None;pages={}
    def request(q,name):
        c,n=('120000002400',36) if name=='inquiry' else (power.command(name)[0].hex(),48)
        require(q['operation']==name and q['cdb_hex']==c and uint(q['requested'],n)==n,'wrong request identity')
        cap=uint(q['captured_length'],n);transfer=uint(q['driver_transfer_length'],n)
        status=uint(q['scsi_status'],255)
        return cap,transfer,status,n
    for name,s in zip(OPS,accepted):
        q=s['result'];address=logical.require_match(q['scsi_address'],address)
        cap,transfer,status,n=request(q,name)
        require(s['status']=='scsi_good' and status==0 and cap==transfer==n,'invalid prefix result')
        obj=q['response']
        if name=='inquiry':
            require(obj['vendor']=='External' and obj['product'].rstrip('\0 ').strip()=='USB3.0' and obj['revision']=='0007','inquiry mismatch')
        else:pages[name]=page(name,obj)
    device=logical.summary(address)
    require(exact(r['logical_device'],device),'logical summary mismatch')
    record=r['power_preflight']
    require(record['schema']=='orico.diag.power_preflight.v1' and record['complete'] is complete
            and record['write_performed'] is False and record['physical_effects_proven'] is False,'preflight summary mismatch')
    require(set(record['pages'])==set(pages) and all(exact(page(n,record['pages'][n]),p) for n,p in pages.items()),'page summary mismatch')
    terminal=None;proposal=None
    if complete:
        proposal=power.proposal(pages)
        require(exact(record['proposal'],proposal),'proposal mismatch')
    else:
        require('proposal' not in record,'partial stage contains complete proposal')
        s=steps[-1];name=OPS[len(accepted)];q=s.get('result')
        if state=='stopped_power_transport_error':
            require(s['status']=='error','transport status mismatch')
            if q is None:
                require(isinstance(s.get('error'),dict),'missing transport record')
            else:
                require(s.get('address_contract_failed') is True and q.get('operation')==name,'address failure metadata')
                try:logical.require_match(q.get('scsi_address'),address)
                except ValueError:pass
                else:raise ValueError('address failure without disagreement')
        else:
            require(isinstance(q,dict),'terminal result absent')
            logical.require_match(q['scsi_address'],address)
            cap,transfer,status,n=request(q,name)
            if state=='stopped_power_scsi_error':
                require(s['status']=='scsi_status_nonzero' and status!=0 and 'response' not in q,'terminal status mismatch')
            else:
                obj=q.get('response',{})
                require(s['status']=='scsi_good' and status==0 and isinstance(obj,dict)
                    and (cap!=48 or transfer!=48 or obj.get('length')!=48 or obj.get('layout_ok') is not True
                         or obj.get('page_control')!=power.PAGES[name]),'terminal invalid response mismatch')
        terminal=name
    return {'schema':'orico.diag.power.stage.v1','provenance':'validated_report_selected_fields_only',
            'trial':r['version'],'state':state,'complete':complete,'logical_device':device,
            'good':len(accepted),'rejected':0,'terminal_operation':terminal,
            'pages':{label:pages.get(n) for label,n in zip(LABELS,power.ORDER)},
            'proposal':proposal,'not_attempted_operations':list(OPS[len(accepted)+1:]) if not complete else [],
            'raw_mode_pages_verified':False,'same_device_attested':False,
            'runtime_policy_attested':False,'persistence_proven':False,
            'terminal_cause_established':False,'write_performed':False,'live_authorized':False}
