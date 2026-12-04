"""Offline consistency check of a completed 0.3.0 single-disk report.
Private payloads remain local; stdout contains selected numeric observations.
"""
import argparse
import json
from pathlib import Path
import logical_address as logical
import port_compare as ports
import foreground_diag as fg
import bulk_fields as bulk


def require(condition, message):
    if not condition:
        raise ValueError(message)


def verify(report, private):
    require(report.get('version') == '0.3.0' and report.get('state') == 'complete', 'wrong report version/state')
    require(report.get('foreground_authorized') is True and report.get('owner_confirmed_expendable_single_disk') is True, 'consent missing')
    require(report.get('factory_chip_id') == '0565' and report.get('c3_vid_pid_matches_usb') is True and report.get('fixed_ram_matches_vpd_c3') is True, 'identity gate')
    steps = report['steps']
    ss = [s for s in steps if 'scsi_status' in s.get('result', {})]
    require(len(steps) == 50 and len(ss) == 46 and all(s['status'] == 'scsi_good' and s['result']['scsi_status'] == 0 for s in ss), 'incomplete request set')
    address = logical.checked(ss[0]['result']['scsi_address'])
    for s in ss:
        logical.require_match(s['result']['scsi_address'], address)
    expected = list(ports.ORDER)*2
    rs = [s for s in ss if s['result']['operation'] in ports.ORDER]
    require(len(private) == 24 and [s['result']['operation'] for s in rs] == expected, 'RAM coverage')
    passes = report['port_comparison']['passes']
    require(len(passes) == 2 and all(p['complete'] is True and len(p['blocks']) == 12 for p in passes), 'missing pass')
    buffers = []
    for i, (row, step, name) in enumerate(zip(private, rs, expected)):
        res = step['result']; resp = res['response']; a, n = bulk.FIELDS[name]
        block = passes[i//12]['blocks'][i%12]
        raw = bytes.fromhex(row['raw_hex'])
        require(row['operation'] == name and row['address'] == resp['address'] == block['address'] == f'{a:04X}', 'RAM address mismatch')
        require(len(raw) == res['requested'] == res['captured_length'] == res['driver_transfer_length'] == n, 'RAM length mismatch')
        require(row['host_start_ns'] == step['host_start_ns'] == block['start_ns'] and row['host_end_ns'] == step['host_end_ns'] == block['end_ns'], 'RAM timestamp mismatch')
        require(all(resp['selected_fields'].get(k) == v for k,v in ports.selected_fields(name,raw).items()) and resp['selected_fields'] == block['selected_fields'], 'selected field mismatch')
        buffers.append(raw)
    mm = report['foreground_mmio']
    require(mm['complete'] is True and len(mm['samples']) == 5, 'foreground incomplete')
    tail = ss[-7:]
    require([s['result']['operation'] for s in tail] == ['xd_config_identity',*fg.ORDER,'xd_config_identity'], 'foreground order mismatch')
    for s in (tail[0],tail[-1]):
        q=s['result']; response=q['response']
        require(q['captured_length']==q['driver_transfer_length']==4 and response.get('layout_ok') is True and (response.get('configured_vid'),response.get('configured_pid'))==('152d','0561'), 'foreground identity mismatch')
    observed = {}
    for s,sample,name in zip(tail[1:-1],mm['samples'],fg.ORDER):
        dec = fg.validate(name,s['result'])
        require(dec is not None and all(sample.get(k)==v for k,v in dec.items()) and sample['operation']==name and sample['host_start_ns']==s['host_start_ns'] and sample['host_end_ns']==s['host_end_ns'], 'foreground response mismatch')
        observed[dec['address']]=dec['raw_hex']
    return {'version':'0.3.0','scsi_good':46,'logical_device':logical.summary(address),
            'manual_bay_label_verified':False,'ram_blocks_per_pass':12,'bytes_per_pass':sum(map(len,buffers[:12])),
            'ram_passes_equal':buffers[:12]==buffers[12:],'foreground_mmio':observed,
            'atomic':False,'side_effects_characterized':False,'physical_mapping_proven':False}


if __name__ == '__main__':
    ap=argparse.ArgumentParser(description=__doc__);ap.add_argument('report');ap.add_argument('private_ram');a=ap.parse_args()
    r=json.loads(Path(a.report).read_text(encoding='utf-8'));p=[json.loads(line) for line in Path(a.private_ram).read_text(encoding='utf-8').splitlines()]
    print(json.dumps(verify(r,p),sort_keys=True,indent=2))
