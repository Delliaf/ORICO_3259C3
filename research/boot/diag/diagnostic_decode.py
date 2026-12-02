#!/usr/bin/env python3
"""ORICO 105.1.0.7 offline response decoder. No transport/device APIs."""
import argparse,hashlib,json
from pathlib import Path
BASE='6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f'
PAGES={0:None,0x80:None,0x83:None,0xb0:64,0xb1:64,0xb2:8,0xc1:12,0xc3:87}
KINDS=('chip_identity','vpd','power_current','fixed_pair','saved_context','sense_fixed','status_header','alternate_status')
def decode(kind,data):
    if kind not in KINDS or not isinstance(data,bytes) or len(data)>65539:raise ValueError('unsupported response or size')
    r={'kind':kind,'profile_baseline_sha256':BASE,'capture_provenance':'unverified offline input','live_allowed':False,'received_length':len(data),'fields':{}}
    f=r['fields'];expected=None
    def field(name,p,n,fmt='int'):
        if p+n<=min(len(data),expected if expected is not None else len(data)):
            b=data[p:p+n];f[name]=int.from_bytes(b,'big') if fmt=='int' else b.hex() if fmt=='hex' else '[redacted]'
    if kind=='vpd':
        if len(data)<4:r.update(status='truncated_header',expected_length=None);return r
        page=data[1];expected=4+int.from_bytes(data[2:4],'big');f['page']=f'{page:02X}';f['peripheral_type']=data[0]&31
        if page not in PAGES:r.update(status='unsupported_page',expected_length=expected);return r
        if PAGES[page] is not None and expected!=PAGES[page]:raise ValueError('unexpected stock VPD length')
        if page==0:f['advertised_pages']=[f'{b:02X}' for b in data[4:expected]]
        elif page==0x80:f['serial_payload']='[redacted]'
        elif page==0x83:f['identifier_payload']='[redacted]'
        elif page==0xb0:
            for name,p,n in [('reported_optimal_transfer_granularity',6,2),('reported_max_transfer_blocks',8,4),('reported_optimal_transfer_blocks',12,4),('reported_max_prefetch_blocks',16,4),('reported_max_unmap_lba_count',20,4),('reported_max_unmap_descriptors',24,4),('reported_optimal_unmap_granularity',28,4)]:field(name,p,n)
        elif page==0xb1:field('reported_nominal_rotation_rate',4,2);field('reported_flags_byte_7',7,1,'hex')
        elif page==0xb2:
            field('reported_threshold_exponent',4,1);field('reported_provisioning_flags',5,1,'hex')
            if len(data)>=6:f['reported_lbpu']=bool(data[5]&128)
        elif page==0xc1:field('opaque_type',4,1,'hex');f['static_label_not_link_speed']=data[5:min(len(data),12)].rstrip(b'\0').decode('ascii','replace')
        elif page==0xc3:field('configured_vid',8,2,'hex');field('configured_pid',10,2,'hex');field('configured_serial',64,20,'redact')
    elif kind=='chip_identity':
        expected=16
        if data[:min(4,len(data))]!=b'\xf4\xe7\x15\x2d'[:min(4,len(data))]:raise ValueError('unexpected chip response signature')
        field('chip_id',4,2,'hex');field('opaque_tail',12,4,'redact')
        if len(data)>=6 and f['chip_id'] not in ('0561','0562','0563','0565'):raise ValueError('unknown stock chip id')
    elif kind=='power_current':
        expected=48
        if len(data)>=2 and data[:2]!=b'\0\x2e':raise ValueError('unexpected mode data length')
        if len(data)>=10 and data[8:10]!=b'\x9a\x26':raise ValueError('unexpected current power page')
        if len(data)>=12:f['standby_enable']=bool(data[11]&1)
        if len(data)>=20:
            field('timer_raw_be32',16,4);n=int.from_bytes(data[16:20],'big',signed=True)
            f['vendor_host_scaled_timer']=((abs(n)//10)*(-1 if n<0 else 1)) if f['standby_enable'] else 0
    elif kind=='sense_fixed':
        expected=18
        if data and data[0]!=0x70:raise ValueError('unexpected stock fixed sense format')
        if len(data)>=8 and data[7]!=10:raise ValueError('unexpected stock additional sense length')
        field('sense_key_raw',2,1,'hex');field('asc',12,1,'hex');field('ascq',13,1,'hex')
        field('information',3,4,'redact');field('command_specific_information',8,4,'redact')
    elif kind in ('status_header','alternate_status'):
        if data and data[0]!=3:raise ValueError('unexpected stock status header type')
        if len(data)<16:
            r.update(status='truncated_header',expected_length=None if kind=='status_header' else 34);return r
        n=int.from_bytes(data[14:16],'big')
        if n not in (0,18) or (kind=='alternate_status' and n!=18):raise ValueError('unexpected stock sense length')
        expected=16+n
        field('tag',2,2,'hex');field('scsi_status',6,1,'hex');f['declared_sense_length']=n
        if kind=='status_header' and n:
            f['sense']=decode('sense_fixed',data[16:34])['fields']
        elif kind=='alternate_status':
            field('alternate_context_status',16,1,'hex');field('sense_key_raw',18,1,'hex');field('asc',28,1,'hex');field('ascq',29,1,'hex')
    elif kind=='fixed_pair':expected=2;field('opaque_pair',0,2,'hex')
    else:expected=1;field('saved_context_byte',0,1,'hex')
    r['expected_length']=expected;r['status']='complete' if len(data)==expected else 'truncated' if len(data)<expected else 'trailing_bytes'
    return r
def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('kind',choices=KINDS);p.add_argument('response',type=Path);a=p.parse_args()
    if not a.response.is_file() or a.response.stat().st_size>65539:raise ValueError('regular bounded capture file required')
    print(json.dumps(decode(a.kind,a.response.read_bytes()),indent=2,sort_keys=True))
if __name__=='__main__':main()
