"""Offline consistency of completed 050 reports; no transport, authenticity or writes."""
import argparse
import hashlib
import json
import math
import re
import statistics
from pathlib import Path
from trial031 import logical_address as logical
from trial040 import power_preflight as power
from trial050 import standard_batch as std

BASE='6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f'
HOST=('scan_already_connected','usb_speed','usb_config','usb_bos')
PREFIX=('inquiry',*power.ORDER,'vpd_00')
FIXED={'inquiry':('120000002400',36),'inquiry_full':('120000006000',96),
       'capacity_10':('25000000000000000000',8),'capacity_16':('9e100000000000000000000000200000',32)}
for page,n in [('00',64),('80',64),('83',128),('B0',64),('B1',64),('B2',8)]:
    FIXED['vpd_'+page.lower()]=(f'1201{page.lower()}00{n:02x}00',n)


def require(ok,message):
    if not ok: raise ValueError(message)


def uint(v,cap):
    require(type(v) is int and 0<=v<=cap,'invalid integer');return v


def boolean(v):
    require(type(v) is bool,'invalid bool');return v


def exact(a,b):
    return json.dumps(a,sort_keys=True,allow_nan=False)==json.dumps(b,sort_keys=True,allow_nan=False)


def expect(name):
    if name in FIXED:return FIXED[name]
    c,n=power.command(name) if name in power.PAGES else std.command(name)
    return c.hex(),n


def inspect(r, *, partial=False):
    # The complete verifier remains strict by default. Partial only accepts
    # a finished stop in the additional standard stage, after full preflight.
    stops={'stopped_standard_transport_error','stopped_standard_scsi_error','stopped_standard_invalid_response'}
    require(type(partial) is bool,'invalid verifier scope')
    terminal=None
    require(r.get('schema')=='orico.usb.trial.v1' and r.get('version')=='0.5.0' and r.get('profile_baseline_sha256')==BASE,'wrong profile')
    require((r.get('state') in stops if partial else r.get('state')=='complete') and r.get('trial_mode')=='standard_metadata_batch' and r.get('owner_confirmed_expendable_single_disk') is True and r.get('standard_batch_authorized') is True and r.get('bay_owner_label') is None,'completed isolated batch required')
    target=r['target'];d=target['usb_device_descriptor']
    require((d['vid'],d['pid'],d['bcdDevice'],target['usb_service'])==('152D','0561','0007','UASPStor') and len(target['storage_interfaces'])==1,'wrong reported target')
    steps=r['steps'];require(isinstance(steps,list) and 4+len(PREFIX)<=len(steps)<=55,'step count')
    require(tuple(s['name'] for s in steps[:4])==HOST and all(s['status']=='ok' for s in steps[:4]),'host steps')
    prior=-1
    for s in steps:
        t=uint(s['host_start_ns'],(1<<64)-1);end=uint(s['host_end_ns'],(1<<64)-1)
        require(prior<=t<=end,'host step order');prior=end
    successful_steps=steps[4:-1] if partial else steps[4:]
    queries=[s['result'] for s in successful_steps]
    require(tuple(q['operation'] for q in queries[:5])==PREFIX[:5],'power prefix sequence')
    advertised=None
    expected=list(PREFIX)
    if len(queries)>=6:
        require(queries[5]['operation']=='vpd_00','VPD prefix sequence')
        advertised=queries[5]['response']['advertised_pages']
        require(isinstance(advertised,list) and all(isinstance(p,str) and re.fullmatch('[0-9A-F]{2}',p) for p in advertised) and len(advertised)==len(set(advertised)),'VPD advertised list')
        expected.extend([*(f'vpd_{p.lower()}' for p in std.PAGES if p in advertised),*std.META,*std.NEW_OPS])
    if partial:
        require(5<=len(queries)<len(expected),'partial sequence length')
        terminal=steps[-1]
        next_name=expected[len(queries)]
        require(terminal['name']=='lun1_'+next_name,'unexpected terminal operation')
    else:
        require(len(queries)==len(expected) and advertised is not None,'complete sequence length')
    require([q['operation'] for q in queries]==expected[:len(queries)],'wrong query order')
    address=logical.checked(queries[0]['scsi_address']);device=logical.summary(address)
    require(exact(r['logical_device'],device),'logical record mismatch')
    response={};rows=[];good=[];bad=[];power_pages={};mode_rows={}
    for i,(name,s,q) in enumerate(zip(expected,successful_steps,queries)):
        logical.require_match(q['scsi_address'],address)
        cdb,n=expect(name)
        require(q['cdb_hex']==cdb and uint(q['requested'],n)==n,'request mismatch')
        cap=uint(q['captured_length'],n);require(uint(q['driver_transfer_length'],n)==cap,'transfer mismatch')
        ms=q['duration_ms'];require(type(ms) in (float,int) and math.isfinite(ms) and ms>=0,'invalid duration')
        status=uint(q['scsi_status'],255)
        if status:
            sense=q['sense'];require(name in std.NEW_OPS and status==2 and std.unsupported(q) and s['status']=='scsi_status_nonzero' and 'response' not in q,'unexpected rejection')
            for k,lim in [('key',15),('asc',255),('ascq',255)]:uint(sense[k],lim)
            rows.append({'operation':name,'state':'unsupported_reported'});bad.append(ms)
            if name in std.MODE_OPS:mode_rows[name]={'status':'rejected','sense':[sense['key'],sense['asc'],sense['ascq']]}
            continue
        require(s['status']=='scsi_good' and cap>0,'wrong good status');good.append(ms)
        p=q['response'];require(uint(p['length'],n)==cap,'response length mismatch')
        if name in FIXED or name in power.PAGES:require(cap==n,'fixed request length mismatch')
        if i>=5:rows.append({'operation':name,'state':'good'})
        if name!='inquiry':require(p['layout_ok'] is True,'layout mismatch')
        if name in ('inquiry','inquiry_full'):
            require(p['vendor']=='External' and p['product'].rstrip('\0 ').strip()=='USB3.0' and p['revision']=='0007','inquiry mismatch')
        elif name in power.PAGES:
            require(uint(p['page_control'],3)==power.PAGES[name],'power control mismatch')
            z={k:p[k] for k in ('length','page_control','layout_ok','ps','standby_z_bit','timer_raw_be32','page_sha256','other_page_fields_sha256')}
            boolean(z['ps']);uint(z['standby_z_bit'],1);uint(z['timer_raw_be32'],0xffffffff)
            require(all(isinstance(z[k],str) and re.fullmatch('[0-9a-f]{64}',z[k]) for k in ('page_sha256','other_page_fields_sha256')),'invalid reported digest')
            power_pages[name]=z
        elif name.startswith('vpd_'):
            require(p['page']==name[4:].upper() and p['complete'] is True and 4<=uint(p['declared_length'],cap)<=cap,'VPD mismatch')
            if name in ('vpd_b1','vpd_b2'):
                b=bytes.fromhex(p['raw_hex']);require(len(b)==cap and b[1]==int(name[4:],16) and int.from_bytes(b[2:4],'big')+4==cap,'raw VPD mismatch')
                if name=='vpd_b1':require(uint(p['reported_rotation_rate'],65535)==int.from_bytes(b[4:6],'big'),'rotation mismatch')
                else:require(boolean(p['reported_lbpu'])==bool(b[5]&128),'LBPU mismatch')
        elif name.startswith('capacity_'):
            wide=name=='capacity_16';last=uint(p['last_lba'],(1<<(64 if wide else 32))-1);bs=uint(p['logical_block_bytes'],0xffffffff)
            require(bs>0 and boolean(p['capacity_saturated'])==(not wide and last==0xffffffff),'capacity mismatch')
            if wide:
                require(uint(p['reported_capacity_bytes'],(1<<96)-1)==(last+1)*bs,'capacity product mismatch');boolean(p['lbpm_e']);boolean(p['lbprz']);uint(p['physical_block_exponent'],15)
        elif name in std.MODE_OPS:
            width,page,pc=std.MODE_OPS[name];h=8 if width==10 else 4
            require(uint(p['page_code'],63)==page and uint(p['page_control'],3)==pc,'mode identity mismatch')
            plen=uint(p['page_length'],cap);require(h+plen==uint(p['declared_length'],cap) and plen>=2,'mode length mismatch')
            z={'status':'good','page_length':plen,'saveable_reported':boolean(p['saveable_reported']),'header_write_protected':boolean(p['header_write_protected'])}
            if page==8:require(plen>=3,'cache length');z.update(wce=boolean(p['wce']),rcd=boolean(p['rcd']))
            elif page==1:require(plen>=4,'recovery length');z.update(awre=boolean(p['awre']),arre=boolean(p['arre']),read_retry_count=uint(p['read_retry_count'],255))
            elif page==10:require(plen>=3,'control length');z.update(control_flags_byte2=uint(p['control_flags_byte2'],255))
            elif page==26:require(plen>=12,'power length');z.update(standby_z=boolean(p['standby_z']),timer_raw_be32=uint(p['timer_raw_be32'],0xffffffff))
            elif page==28:require(plen>=12,'exceptions length');z.update(dexcpt=boolean(p['dexcpt']),mrie=uint(p['mrie'],15),interval_timer_raw=uint(p['interval_timer_raw'],0xffffffff),report_count=uint(p['report_count'],0xffffffff))
            mode_rows[name]=z
        elif name=='std_report_luns':
            a=p['addresses'];require(isinstance(a,list) and uint(p['declared_length'],cap)==8+8*len(a) and p['physical_mapping_proven'] is False,'LUN list length')
            for item in a:
                uint(item['address_method'],3)
                if item['simple_logical_lun'] is not None:uint(item['simple_logical_lun'],16383)
        response[name]=p
    pre=r['power_preflight'];proposal=power.proposal(power_pages)
    require(pre['schema']=='orico.diag.power_preflight.v1' and pre['complete'] is True and pre['write_performed'] is False and pre['physical_effects_proven'] is False and exact(pre['pages'],power_pages) and exact(pre['proposal'],proposal),'power summary mismatch')
    batch=r['standard_batch'];require(batch['schema']=='orico.diag.standard_batch.v1' and batch['complete'] is (not partial) and batch['write_performed'] is False and exact(batch['rows'],rows) and batch['skipped_unadvertised']==([] if advertised is None else [p for p in std.PAGES if p not in advertised]),'batch summary mismatch')
    if partial:
        state=r['state']
        q=terminal.get('result')
        observed_status=None
        if state=='stopped_standard_transport_error':
            require(terminal['status']=='error','terminal transport status')
            if q is not None:
                require(isinstance(q,dict) and terminal.get('address_contract_failed') is True and q.get('operation')==next_name,'terminal address failure metadata')
                # The failed address itself is not a trusted observation.
                try:
                    logical.require_match(q.get('scsi_address'),address)
                except (ValueError,TypeError):
                    pass
                else:
                    raise ValueError('address failure without disagreement')
            else:
                require(isinstance(terminal.get('error'),dict),'missing transport error')
        else:
            require(isinstance(q,dict) and q['operation']==next_name,'terminal operation mismatch')
            logical.require_match(q['scsi_address'],address)
            cdb,n=expect(next_name)
            require(q['cdb_hex']==cdb and uint(q['requested'],n)==n,'terminal request mismatch')
            cap=uint(q['captured_length'],n);transfer=uint(q['driver_transfer_length'],n)
            observed_status=uint(q['scsi_status'],255)
            if state=='stopped_standard_scsi_error':
                require(terminal['status']=='scsi_status_nonzero' and observed_status!=0 and 'response' not in q
                        and not (next_name in std.NEW_OPS and std.unsupported(q)),'terminal SCSI error mismatch')
            else:
                p=q.get('response',{})
                require(terminal['status']=='scsi_good' and observed_status==0 and isinstance(p,dict),'terminal invalid response status')
                invalid=(cap==0 or transfer!=cap or p.get('layout_ok') is not True or
                         (next_name.startswith('vpd_') and p.get('complete') is not True))
                if next_name=='vpd_00' and not invalid:
                    pages=p.get('advertised_pages',[])
                    invalid=not isinstance(pages,list) or not all(isinstance(x,str) for x in pages)
                require(invalid,'terminal response not demonstrably invalid')
        return {'schema':'orico.diag.standard_batch.partial.v1',
                'provenance':'owner_report_consistency_only','state':state,
                'successful_prefix_queries':len(queries),'good':len(good),'rejected':len(bad),
                'terminal_operation':next_name,'terminal_reported_scsi_status':observed_status,
                'logical_device':device,'advertised_pages':advertised,
                'power_proposal':proposal,'validated_mode_rows':mode_rows,
                'planned_query_count':len(expected) if advertised is not None else None,
                'not_attempted_operations':expected[len(queries)+1:] if advertised is not None else None,
                'complete':False,'mode_payload_hashes_recomputed':False,
                'same_device_attested':False,'physical_mapping_proven':False,
                'terminal_cause_established':False,'write_performed':False,'live_authorized':False}
    # Compare only selected fields; no raw mode payloads were retained.
    pairs=[]
    for page in std.PAGE_CODES:
        for pc in range(4):
            a=mode_rows[f'std_mode6_{page:02x}_{pc}']
            if page==26:
                q=power_pages[power.ORDER[pc]]
                b={'status':'good','page_length':40,'saveable_reported':q['ps'],'standby_z':bool(q['standby_z_bit']),'timer_raw_be32':q['timer_raw_be32']}
                a={k:a[k] for k in b} if a['status']=='good' else a
            else:b=mode_rows[f'std_mode10_{page:02x}_{pc}']
            pairs.append({'page':f'{page:02X}','control':pc,'selected_equal':exact(a,b)})
    cap=response['capacity_16'];rot=response.get('vpd_b1',{}).get('reported_rotation_rate');lbpu=response.get('vpd_b2',{}).get('reported_lbpu')
    luns=[x['simple_logical_lun'] for x in response['std_report_luns']['addresses']] if 'std_report_luns' in response else None
    return {'schema':'orico.diag.standard_batch.import.v1','provenance':'owner_report_consistency_only','scsi_queries':len(queries),'good':len(good),'rejected':len(bad),'good_median_ms':statistics.median(good),'reject_at_least_1000ms':sum(x>=1000 for x in bad),'reject_total_ms':round(sum(bad),3),'logical_device':device,'advertised_pages':advertised,'power_proposal':proposal,'mode_rows':mode_rows,'mode_width_comparisons':pairs,'rotation_reported':rot,'lbpu_reported':lbpu,'lbpme_reported':cap['lbpm_e'],'lbprz_reported':cap['lbprz'],'capacity_bytes':cap['reported_capacity_bytes'],'logical_block_bytes':cap['logical_block_bytes'],'report_luns':luns,'mode_payload_hashes_recomputed':False,'same_device_attested':False,'physical_mapping_proven':False,'write_performed':False,'live_authorized':False}


def load(path):
    p=Path(path);require(p.is_file() and p.stat().st_size<=1<<20,'bounded file required')
    raw=p.read_bytes()
    def pairs(xs):
        d={}
        for k,v in xs:require(k not in d,'duplicate key');d[k]=v
        return d
    def reject(_):raise ValueError('nonfinite JSON')
    r=inspect(json.loads(raw,object_pairs_hook=pairs,parse_constant=reject));r['input_sha256']=hashlib.sha256(raw).hexdigest();return r

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('report');a=p.parse_args();print(json.dumps(load(a.report),sort_keys=True,indent=2))
