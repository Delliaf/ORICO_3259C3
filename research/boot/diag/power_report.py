"""Offline import of 0.4.0 power preflight reports; no transport or writes.

Checks report-internal consistency, not authenticity or device state.
Only allowlisted numeric fields and reported digests are retained.
"""
import json
import re
from trial040 import power_preflight as power
from trial031 import logical_address as logical
from bench_evidence import BASELINE

HOST = ('scan_already_connected', 'usb_speed', 'usb_config', 'usb_bos')
OPS = ('inquiry', *power.ORDER)
LABELS = ('current', 'changeable', 'default', 'saved')
FIELDS = ('length', 'page_control', 'layout_ok', 'ps', 'standby_z_bit',
          'timer_raw_be32', 'page_sha256', 'other_page_fields_sha256')


def require(ok, message):
    if not ok:
        raise ValueError(message)


def uint(value, maximum):
    require(type(value) is int and 0 <= value <= maximum, 'invalid integer')
    return value


def digest(value):
    require(isinstance(value, str) and re.fullmatch('[0-9a-f]{64}', value) is not None,
            'invalid reported digest')
    return value


def exact(a, b):
    # JSON canonical equality distinguishes booleans from integers.
    return json.dumps(a, sort_keys=True, allow_nan=False) == json.dumps(b, sort_keys=True, allow_nan=False)


def page(name, obj):
    require(isinstance(obj, dict), 'invalid page object')
    q = {k: obj[k] for k in FIELDS}
    require(uint(q['length'], 48) == 48 and uint(q['page_control'], 3) == power.PAGES[name]
            and q['layout_ok'] is True and type(q['ps']) is bool, 'invalid page contract')
    uint(q['standby_z_bit'], 1)
    uint(q['timer_raw_be32'], 0xffffffff)
    digest(q['page_sha256'])
    digest(q['other_page_fields_sha256'])
    return q


def inspect(obj):
    require(isinstance(obj, dict) and obj.get('schema') == 'orico.usb.trial.v1'
            and obj.get('version') == '0.4.0'
            and obj.get('trial_mode') == 'standard_power_page_preflight'
            and obj.get('profile_baseline_sha256') == BASELINE, 'unsupported report profile')
    require(obj.get('state') == 'complete' and obj.get('owner_confirmed_expendable_single_disk') is True
            and obj.get('bay_owner_label') is None, 'incomplete preflight or missing owner consent record')
    steps = obj['steps']
    require(isinstance(steps, list) and len(steps) == 9, 'wrong step count')
    require(tuple(s['name'] for s in steps[:4]) == HOST
            and all(s['status'] == 'ok' for s in steps[:4]), 'unexpected host step')
    previous_end = -1
    for s in steps:
        start = uint(s['host_start_ns'], (1 << 64)-1)
        end = uint(s['host_end_ns'], (1 << 64)-1)
        require(previous_end <= start <= end, 'invalid host step ordering')
        previous_end = end
    pages = {}
    address = None
    for name, step in zip(OPS, steps[4:]):
        q = step['result']
        require(step['status'] == 'scsi_good' and uint(q['scsi_status'], 255) == 0
                and q['operation'] == name, 'unexpected SCSI result')
        address = logical.require_match(q['scsi_address'], address)
        expected = 36 if name == 'inquiry' else 48
        for key in ('requested', 'captured_length', 'driver_transfer_length'):
            require(uint(q[key], expected) == expected, 'wrong response length')
        require(q['cdb_hex'] == ('120000002400' if name == 'inquiry' else power.command(name)[0].hex()),
                'unexpected request in read-only preflight')
        if name == 'inquiry':
            r = q['response']
            require(r.get('vendor') == 'External' and r.get('revision') == '0007'
                    and isinstance(r.get('product'), str) and r['product'].rstrip('\x00 ').strip() == 'USB3.0',
                    'inquiry profile mismatch')
        else:
            pages[name] = page(name, q['response'])
    device = logical.summary(address)
    require(exact(obj.get('logical_device'), device), 'logical metadata mismatch')
    record = obj['power_preflight']
    require(record.get('schema') == 'orico.diag.power_preflight.v1'
            and record.get('complete') is True and record.get('write_performed') is False
            and record.get('physical_effects_proven') is False, 'invalid read-only preflight record')
    require(set(record['pages']) == set(power.ORDER), 'wrong page set')
    require(all(exact(page(n, record['pages'][n]), pages[n]) for n in power.ORDER), 'page copies disagree')
    proposal = power.proposal(pages)
    require(exact(record.get('proposal'), proposal), 'proposal copies disagree')
    return {'schema': 'orico.diag.power.import.v1', 'trial': '0.4.0',
            'provenance': 'imported_report_internal_consistency_only',
            'logical_device': device, 'scsi_good_reported': 5,
            'pages': {label: pages[name] for label, name in zip(LABELS, power.ORDER)},
            'proposal': proposal, 'digests_recomputed_from_raw_pages': False,
            'same_device_established': False, 'physical_effects_proven': False,
            'live_authorized': False}


def compare(first, second):
    a, b = inspect(first), inspect(second)
    rows = []
    for label in LABELS:
        x, y = a['pages'][label], b['pages'][label]
        rows.append({'page': label, 'standby_before': x['standby_z_bit'],
                     'standby_after': y['standby_z_bit'], 'timer_before': x['timer_raw_be32'],
                     'timer_after': y['timer_raw_be32'], 'ps_equal': x['ps'] == y['ps'],
                     'reported_full_digest_equal': x['page_sha256'] == y['page_sha256'],
                     'reported_other_fields_digest_equal': x['other_page_fields_sha256'] == y['other_page_fields_sha256'],
                     'reported_fields_equal': exact(x, y)})
    same_address = exact(a['logical_device'], b['logical_device'])
    current = rows[0]
    pattern = (same_address and current['standby_before'] == 1 and current['standby_after'] == 0
               and current['timer_before'] == current['timer_after'] and current['ps_equal']
               and current['reported_other_fields_digest_equal'] and not current['reported_full_digest_equal']
               and all(r['reported_fields_equal'] for r in rows[1:]))
    return {'schema': 'orico.diag.power.compare.v1', 'first': a, 'second': b,
            'pages': rows, 'logical_address_equal': same_address,
            'reported_current_only_disable_pattern': pattern,
            'same_device_established': False, 'causality_established': False,
            'persistence_proven': False, 'physical_effects_proven': False,
            'live_authorized': False}
