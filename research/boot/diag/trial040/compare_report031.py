"""Offline comparison of an owner-local 030/031 pair. No device I/O."""
import argparse
import copy
import json
from pathlib import Path
from verify_report030 import verify, require


def compare(a, ar, b, br):
    require(a.get('version') == '0.3.0' and b.get('version') == '0.3.1', 'version pair mismatch')
    aa = verify(a, ar)
    # The 031 report has the same command/response contract as 030; validate
    # its new metadata first, then adapt only the version for the 030 verifier.
    require(b.get('bay_owner_label') is None, '031 manual bay label must be absent')
    z = copy.deepcopy(b); z['version'] = '0.3.0'
    bb = verify(z, br)
    require(b.get('logical_device') == bb['logical_device'] == b.get('port_comparison',{}).get('logical_device'), '031 logical device mismatch')
    require(aa['logical_device'] == bb['logical_device'], 'logical address differs across sessions')
    def steps(r):
        return [s['result'] for s in r['steps'] if 'scsi_status' in s.get('result',{})]
    sa,sb = steps(a),steps(b)
    require(len(sa)==len(sb)==46, 'SCSI count mismatch')
    keys=('operation','cdb_hex','requested','captured_length','driver_transfer_length','scsi_address','scsi_status','response')
    require(all(x[k]==y[k] for x,y in zip(sa,sb) for k in keys), 'response contract differs')
    require(len(ar)==len(br)==24, 'RAM count mismatch')
    require(all(x[k]==y[k] for x,y in zip(ar,br) for k in ('operation','address','raw_hex')), 'RAM differs across sessions')
    require(aa['ram_passes_equal'] and bb['ram_passes_equal'], 'RAM differs within session')
    power = next(x['response'] for x in sb if x['operation']=='power_current')
    return {'scsi_responses_equal':46,'ram_blocks_equal':24,'ram_bytes_equal':sum(len(bytes.fromhex(r['raw_hex'])) for r in br),
            'logical_device':bb['logical_device'],'foreground_mmio':bb['foreground_mmio'],
            'standby_enabled':power['standby_enabled'],'timer_raw_be32':power['timer_raw_be32'],
            'atomic':False,'physical_mapping_proven':False,'physical_side_effects_characterized':False}


def read_json(path): return json.loads(Path(path).read_text(encoding='utf-8'))
def read_jsonl(path): return [json.loads(x) for x in Path(path).read_text(encoding='utf-8').splitlines()]

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for key in ('report030','ram030','report031','ram031'):p.add_argument(key)
    a=p.parse_args()
    print(json.dumps(compare(read_json(a.report030),read_jsonl(a.ram030),read_json(a.report031),read_jsonl(a.ram031)),sort_keys=True,indent=2))
