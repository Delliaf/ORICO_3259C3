"""Focused repeat of previously observed 0.2.1 XDATA block reads.
No new CDB, address, width, or MMIO. No physical port semantics assumed.
"""
import bulk_fields as bulk

ORDER = ('ram_block_3480','ram_block_3400','ram_block_3440','ram_block_34c0',
         'ram_block_3500','ram_block_3600','ram_block_3740','ram_block_3780',
         'ram_block_3f80','ram_block_4c00','ram_block_4c40','ram_block_4c80')
# Entire fields fit within their already-tested blocks. Only selected metadata.
EXTRACTS = {
    'candidate_failure_bytes': (0x3414, 2),
    'candidate_identify_header': (0x3600, 6),
    'candidate_identify_word169_le': (0x3752, 2),
    'candidate_identify_word217_le': (0x37b2, 2),
    'candidate_cpu_projection_3450': (0x3450, 1),
    'candidate_cpu_projection_3510': (0x3510, 5),
    'candidate_cpu_projection_3518': (0x3518, 4),
    'capacity_candidates_4c5f': (0x4c5f, 5),
    'capacity_candidates_4c66': (0x4c66, 5),
    'capacity_candidate_4c79': (0x4c79, 7),
    'capacity_candidate_4c80': (0x4c80, 8),
}
assert len(set(ORDER)) == len(ORDER) and set(ORDER) <= set(bulk.FIELDS)


def selected_fields(name, raw):
    address, length = bulk.FIELDS[name]
    if len(raw) != length:
        raise ValueError('invalid block length')
    return {k: raw[p-address:p-address+n].hex()
            for k, (p,n) in EXTRACTS.items() if address <= p and p+n <= address+length}


def capture(scsi, report, save, sleep, output=print):
    """Fixed previously observed blocks only, 24 requests, no automatic retry."""
    m = report['port_comparison'] = {
        'schema': 'orico.diag.port_compare.v1', 'bay_owner_label': report['bay_owner_label'],
        'atomic': False, 'observer_effect_possible': True, 'physical_mapping_proven': False,
        'candidate_identify_is_not_fresh_ata_command': True,
        'failure_zero_does_not_exclude_transient_error': True,
        'passes': [], 'expected_blocks_per_pass': len(ORDER), 'expected_passes': 2}
    save()
    for i in range(2):
        p = {'pass': i, 'complete': False, 'blocks': []}; m['passes'].append(p); save()
        for name in ORDER:
            res = scsi(name)
            if not res.get('ok'): return 'stopped_port_transport_error'
            q = res['data']; r = q.get('response', {}); a,n = bulk.FIELDS[name]
            if q.get('scsi_status') != 0: return 'stopped_port_scsi_error'
            if (q.get('captured_length') != n or q.get('driver_transfer_length') != n
                or r.get('layout_ok') is not True or r.get('length') != n
                or r.get('address') != f'{a:04X}'):
                return 'stopped_port_invalid_response'
            fields = r.get('selected_fields', {})
            if name == ORDER[0] and fields.get('vid_pid') != '152d0561':
                return 'stopped_port_identity_mismatch'
            step = report['steps'][-1]
            p['blocks'].append({'address': r['address'], 'start_ns': step['host_start_ns'],
                                'end_ns': step['host_end_ns'], 'selected_fields': fields}); save()
            output(f'    Bay {report["bay_owner_label"]}, pass {i+1}/2: {r["address"]}', flush=True)
        p['complete'] = True; save()
        if i == 0: sleep(2)
    return 'complete'
