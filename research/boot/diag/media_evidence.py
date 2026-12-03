"""Selected media evidence from archived USB Bench reports. Offline, no transport.
Only standard response observations and explicitly labelled historical candidates.
"""
import re
import math
from trial031 import logical_address as logical
from bench_evidence import BASELINE

OPS=('vpd_00','vpd_b0','vpd_b1','vpd_b2','capacity_10','capacity_16')
# Recorded standard read-only metadata request identities; comparison only.
REQUESTS={'vpd_00':('120100004000',64),'vpd_b0':('1201b0004000',64),
          'vpd_b1':('1201b1004000',64),'vpd_b2':('1201b2000800',8),
          'capacity_10':('25000000000000000000',8),
          'capacity_16':('9e100000000000000000000000200000',32)}

def require(ok,msg):
    if not ok: raise ValueError(msg)

def uint(x,maximum):
    require(type(x) is int and 0<=x<=maximum,'invalid unsigned integer');return x

def boolean(x):
    require(type(x) is bool,'invalid bool');return x

def rawhex(x,n):
    require(isinstance(x,str) and len(x)==2*n and re.fullmatch('[0-9a-fA-F]+',x) is not None,'invalid hex length/content')
    return bytes.fromhex(x)

def vpd(p,code,n):
    require(p['page']==f'{code:02X}' and p['layout_ok'] is True and p['complete'] is True
            and uint(p['length'],n)==n and uint(p['declared_length'],n)==n,'VPD metadata mismatch')
    b=rawhex(p['raw_hex'],n)
    require(b[0]&31==0 and b[1]==code and int.from_bytes(b[2:4],'big')+4==n,'VPD raw header mismatch')
    return b

def classify(n):
    return 'unknown' if n==0 else 'non_rotating' if n==1 else 'rotating' if 1025<=n<=65534 else 'reserved'

def extract(report):
    require(isinstance(report,dict) and report.get('schema')=='orico.usb.trial.v1'
        and report.get('version') in ('0.3.1','0.5.0')
        and report.get('profile_baseline_sha256')==BASELINE and report.get('state')=='complete'
        and report.get('owner_confirmed_expendable_single_disk') is True
        and report.get('bay_owner_label') is None,'unsupported selected media report')
    version=report['version']
    require(report.get('trial_mode')==('standard_metadata_batch' if version=='0.5.0' else 'single_spare_bay_and_experimental_foreground'),'wrong capture mode')
    target=report['target'];d=target['usb_device_descriptor']
    require((d['vid'],d['pid'],d['bcdDevice'],target['usb_service'])==('152D','0561','0007','UASPStor')
        and len(target['storage_interfaces'])==1,'wrong reported device profile')
    steps=report['steps'];require(isinstance(steps,list) and 1<=len(steps)<=100,'invalid step count')
    a=logical.checked(report['logical_device']['scsi_address'])
    require(report['logical_device']==logical.summary(a),'logical summary mismatch')
    chosen={}
    previous=-1
    for s in steps:
        start=uint(s['host_start_ns'],(1<<64)-1);end=uint(s['host_end_ns'],(1<<64)-1)
        require(previous<=start<=end,'invalid host step chronology');previous=end
        q=s.get('result',{})
        if not isinstance(q,dict) or q.get('operation') not in OPS:continue
        name=q['operation']
        require(name not in chosen and s['status']=='scsi_good' and uint(q['scsi_status'],255)==0,'duplicate or failed selected response')
        logical.require_match(q['scsi_address'],a)
        cdb,n=REQUESTS[name]
        require(s['name']=='lun1_'+name and q['cdb_hex']==cdb,'selected request identity mismatch')
        duration=q['duration_ms']
        require(type(duration) in (int,float) and math.isfinite(duration) and duration>=0,'invalid selected reported duration')
        require(all(uint(q[k],n)==n for k in ('requested','captured_length','driver_transfer_length')),'selected transfer length mismatch')
        p=q['response'];require(p['layout_ok'] is True and uint(p['length'],n)==n,'selected layout mismatch')
        chosen[name]=p
    require(tuple(chosen)==OPS,'missing or reordered selected responses')
    p=chosen['vpd_00'];adv=p['advertised_pages']
    require(p['page']=='00' and p['complete'] is True and isinstance(adv,list)
        and all(isinstance(x,str) and re.fullmatch('[0-9A-F]{2}',x) for x in adv)
        and len(set(adv))==len(adv) and p['declared_length']==4+len(adv)
        and {'B0','B1','B2'}<=set(adv),'advertisement mismatch')
    b0=vpd(chosen['vpd_b0'],0xb0,64);b1=vpd(chosen['vpd_b1'],0xb1,64);b2=vpd(chosen['vpd_b2'],0xb2,8)
    rate=int.from_bytes(b1[4:6],'big');lbpu=bool(b2[5]&128)
    require(rate==uint(chosen['vpd_b1']['reported_rotation_rate'],65535)
        and lbpu==boolean(chosen['vpd_b2']['reported_lbpu']),'raw/selected field mismatch')
    c10,c16=chosen['capacity_10'],chosen['capacity_16']
    l10=uint(c10['last_lba'],0xffffffff);l16=uint(c16['last_lba'],(1<<64)-1)
    bs10=uint(c10['logical_block_bytes'],0xffffffff);bs16=uint(c16['logical_block_bytes'],0xffffffff)
    require(bs10>0 and bs16>0 and l16!=(1<<64)-1 and boolean(c10['capacity_saturated'])==(l10==0xffffffff)
        and c16['capacity_saturated'] is False,'invalid capacity fields')
    size=(l16+1)*bs16;require(uint(c16['reported_capacity_bytes'],(1<<96)-1)==size,'capacity arithmetic mismatch')
    lbpme=boolean(c16['lbpm_e']);lbprz=boolean(c16['lbprz'])
    exp=uint(c16['physical_block_exponent'],15)
    media={'rotation':rate,'rotation_class':classify(rate),'capacity_bytes':size,
           'logical_block_bytes':bs16,'reported_physical_block_bytes':bs16*(1<<exp),
           'capacity10_saturated':l10==0xffffffff,'capacity10_last_lba':l10,'capacity16_last_lba':l16,
           'lbpu':lbpu,'lbpme':lbpme,'lbprz':lbprz,
           'max_unmap_lba_count':int.from_bytes(b0[20:24],'big'),
           'max_unmap_descriptors':int.from_bytes(b0[24:28],'big'),
           'optimal_unmap_granularity':int.from_bytes(b0[28:32],'big')}
    signature=(media['rotation']==1 and media['lbpu'] and
               media['max_unmap_lba_count']==65472 and media['max_unmap_descriptors']==1 and
               media['optimal_unmap_granularity']==1)
    warnings=[]
    if bs10!=bs16 or (l10!=0xffffffff and l10!=l16) or (l10==0xffffffff and l16<0xffffffff):
        warnings.append('reported_capacity_width_disagreement')
    if lbpu and not lbpme:warnings.append('unmap_advertised_without_lbpme')
    cached=None
    projection={'status':'no_historical_candidate','ata_trim_bit_reported':None,
                'ata_rotation_class_reported':None,'candidate_projection_bit_matches':None,
                'mode0e_assumed_for_reference_only':True,'actual_mode_proven':False,
                'candidate_owner_attested':False,'fresh_ata_identify_proven':False,
                'actual_runtime_projection_proven':False}
    if version=='0.3.1':
        # Selected historic values, never an actual fresh ATA command or an
        # inferred physical context. Require duplicate agreement between passes.
        rec=report['port_comparison']
        require(rec['schema']=='orico.diag.port_compare.v1' and rec['atomic'] is False
            and rec['candidate_identify_is_not_fresh_ata_command'] is True
            and rec['physical_mapping_proven'] is False and rec['logical_device']==logical.summary(a),'invalid candidate provenance')
        passes=rec['passes'];require(len(passes)==2,'missing candidate pass')
        values=[]
        for i,p in enumerate(passes):
            require(uint(p['pass'],1)==i and p['complete'] is True and len(p['blocks'])==12,'invalid candidate pass')
            found={}
            for row in p['blocks']:
                fields=row['selected_fields']
                for k in ('candidate_identify_word217_le','candidate_identify_word169_le','rotation_words','provisioning'):
                    if k in fields:
                        require(k not in found,'duplicate selected candidate')
                        found[k]=fields[k]
            require(set(found)=={'candidate_identify_word217_le','candidate_identify_word169_le','rotation_words','provisioning'},'missing selected candidate')
            values.append((int.from_bytes(rawhex(found['candidate_identify_word217_le'],2),'little'),
                           int.from_bytes(rawhex(found['candidate_identify_word169_le'],2),'little'),
                           rawhex(found['rotation_words'],8)==bytes(8),
                           rawhex(found['provisioning'],4)[0]))
        stable=values[0]==values[1]
        r,t,z,flag=values[0] if stable else (None,None,None,None)
        cached={'two_reported_passes_agree':stable,'candidate_word217':r,
                'candidate_word169':t,'reported_rotation_words_all_zero':z,
                'first_provisioning_candidate_byte':flag,
                'fresh_ata_identify_proven':False,'candidate_owner_attested':False}
        if stable:
            # The stock geometry tail in the verified single-device mode
            # projects word169 bit0, not word217. This is a conditional
            # consistency check of historical observations, never a proof
            # of active mode, fresh ATA data, or matching physical owner.
            bit=bool(t&1)
            projection.update(status='selected_historical_candidate_consistent' if flag==int(bit) else 'selected_historical_candidate_disagrees',
                              ata_trim_bit_reported=bit,ata_rotation_class_reported=classify(r),
                              candidate_projection_bit_matches=flag==int(bit))
        else:
            projection['status']='unstable_historical_candidate'
        if stable and classify(r)=='rotating' and media['rotation_class']=='non_rotating':
            warnings.append('candidate_rotating_but_vpd_non_rotating')
        if stable and z and media['rotation_class']=='non_rotating':
            warnings.append('zero_rotation_words_with_non_rotating_vpd')
    return {'schema':'orico.diag.media.selected.v1','trial':version,'logical_device':logical.summary(a),
            'media':media,'historical_candidate':cached,'observed_disagreements':warnings,
            'historical_projection_comparison':projection,
            'shared_policy_signature':{'matches_selected_nonzero_branch_constants':signature,
                'historical_candidate_nonzero':None if cached is None or cached['first_provisioning_candidate_byte'] is None
                    else cached['first_provisioning_candidate_byte']!=0,
                'reference_scope':'stock single-device B1 and selected B0/B2 literal stores, zeroed response',
                'actual_runtime_branch_proven':False,'candidate_owner_attested':False,
                'physical_trim_support_proven':False},
            'provenance':'selected_fields_only_not_full_report_verification',
            'same_device_attested':False,'physical_mapping_proven':False,
            'actual_rotation_proven':False,'actual_trim_support_proven':False,
            'live_authorized':False}

def compare(first,second):
    a,b=extract(first),extract(second)
    equal={k:a['media'][k]==b['media'][k] for k in a['media']}
    return {'schema':'orico.diag.media.compare.v1','first':a,'second':b,
            'selected_fields_equal':equal,'all_selected_fields_equal':all(equal.values()),
            'logical_address_equal':a['logical_device']==b['logical_device'],
            'same_device_attested':False,'actual_rotation_proven':False,
            'actual_trim_support_proven':False,'root_cause':'not established','live_authorized':False}
