"""Bounded experimental W2 foreground MMIO observations, not live UART/CPU debug.
Only fixed one-byte read addresses with verified original MOVX read sites.
Reading MMIO can change hardware state; separate owner consent and spare disk.
"""
BASELINE = '6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f'
# Original reads at the MOVX instruction PC in both bank mirrors.
FIELDS = {
    'fg_control_7054': (0x7054, (0x7c85, 0x861e)),
    'fg_wait_7e10': (0x7e10, (0xcdd8,)),
    'fg_wait_7e08': (0x7e08, (0xd52e,)),
    'fg_wait_7e27': (0x7e27, (0xb89c,)),
    'fg_event_5008': (0x5008, (0x4a52, 0x4a7a, 0x4a8e, 0x4b2c)),
}
# Event status last: unknown read-to-clear/latch behavior; never automatically repeat.
ORDER = tuple(FIELDS)


def command(name):
    address, _ = FIELDS[name]
    return bytes([0xdf, 0x10, 0, 0, 1, 0, address >> 8, address & 255, 0, 0, 0, 0xfd]), 1


def decode(name, data):
    address, pcs = FIELDS[name]
    return {'address': f'{address:04X}', 'length': len(data), 'layout_ok': len(data) == 1,
            'raw_hex': data.hex() if len(data) == 1 else None,
            'original_read_pcs': [f'{pc:04X}' for pc in pcs],
            'meaning': 'logical MMIO candidate, physical interpretation unverified',
            'side_effects': 'unknown', 'atomic': False}


def validate(name, q):
    """Never accept non-GOOD, short/overlong or malformed payload."""
    r = q.get('response', {})
    if not isinstance(r, dict): return None
    if q.get('scsi_status') != 0 or q.get('captured_length') != 1 or q.get('driver_transfer_length') != 1:
        return None
    a, _ = FIELDS[name]
    v = r.get('raw_hex')
    if r.get('layout_ok') is not True or r.get('length') != 1 or r.get('address') != f'{a:04X}' or not isinstance(v, str) or len(v) != 2:
        return None
    try: b = bytes.fromhex(v)
    except ValueError: return None
    return decode(name, b) if len(b) == 1 else None


def _anchor(scsi):
    res = scsi('xd_config_identity')
    if not res.get('ok'): return False
    q = res['data']; r = q.get('response', {})
    return (q.get('scsi_status') == 0 and q.get('captured_length') == 4
            and q.get('driver_transfer_length') == 4 and r.get('layout_ok') is True
            and (r.get('configured_vid'), r.get('configured_pid')) == ('152d', '0561'))


def capture(scsi, report, save, output=print):
    m = report['foreground_mmio'] = {'schema': 'orico.diag.foreground.v1',
        'experimental': True, 'physical_side_effects_characterized': False,
        'atomic': False, 'reset_default': False, 'observer_effect_possible': True,
        'no_retry': True, 'complete': False, 'samples': []}
    save()
    if not _anchor(scsi): return 'stopped_foreground_pre_anchor'
    for name in ORDER:
        res = scsi(name)
        if not res.get('ok'): return 'stopped_foreground_transport_error'
        q = res['data']
        if q.get('scsi_status') != 0: return 'stopped_foreground_scsi_error'
        sample = validate(name, q)
        if sample is None: return 'stopped_foreground_invalid_response'
        step = report['steps'][-1]
        sample.update(operation=name, host_start_ns=step['host_start_ns'], host_end_ns=step['host_end_ns'])
        m['samples'].append(sample); save()
        output(f'    experimental {sample["address"]} = {sample["raw_hex"]}', flush=True)
    if not _anchor(scsi): return 'stopped_foreground_post_anchor'
    m['complete'] = True; save()
    return 'complete'
