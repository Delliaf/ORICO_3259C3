"""Offline selected USB bench evidence and actual backup verification.

No transport, raw CDB, arbitrary memory access, or hardware approval.
"""
import hashlib
import re

BASELINE = '6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f'
FLASH_SIZE = 524288
SCHEMAS = {
    'orico.diag.hardware.selected.v1': '0.1.9',
    'orico.diag.hardware.extended.v1': '0.2.0',
    'orico.diag.hardware.mmio.v1': '0.2.1',
}
# Only selected technical fields previously published by DIAG. Do not export
# arbitrary address data, saved CPU context, CDBs, serials or payloads.
XDATA = {'342C': 1, '342E': 1, '3459': 1, '34A5': 4, '34AC': 4,
         '3508': 1, '4C6D': 5}
MMIO = {addr: 1 for addr in ('7026', '7058', '7059', '7CFF', '50E2', '714C')}


def _mapping(obj):
    if not isinstance(obj, dict):
        raise ValueError('object required')
    return obj


def _integer(value):
    if type(value) is not int or not 0 <= value <= 1000000:
        raise ValueError('invalid count')
    return value


def _fields(obj, allowed, space):
    result = {}
    for address, value in _mapping(obj).items():
        if address not in allowed:
            continue
        width = allowed[address]
        if not isinstance(value, str) or not re.fullmatch('[0-9a-fA-F]{%d}' % (2 * width), value):
            raise ValueError('invalid selected field')
        result[space + ':' + address] = value.upper()
    return result


def selected(obj):
    obj = _mapping(obj)
    schema = obj.get('schema')
    if not isinstance(schema, str) or schema not in SCHEMAS:
        raise ValueError('unsupported selected bench schema')
    version = SCHEMAS[schema]
    flash = 'not_reported'
    if version == '0.1.9':
        if obj['profile']['baseline_reference'] != BASELINE:
            raise ValueError('wrong baseline reference')
        xdata = obj['selected_xdata_hex']
        good = obj['capture']['scsi_good']
        mmio = {}
    elif version == '0.2.0':
        if obj['baseline_sha256'] != BASELINE:
            raise ValueError('wrong baseline reference')
        xdata = obj['w2_ram']['selected_hex']
        good = obj['scsi_good']
        mmio = {}
        # 0.2.0 is a known invalid full backup, irrespective of equality.
        flash = 'known_invalid_trial'
    else:
        xdata = obj['selected_hex']
        good = obj['scsi_good']
        mmio = obj['mmio']['values_hex']
        f = _mapping(obj['flash'])
        h = _mapping(obj['source_hashes'])
        match = (h.get('flash_pass1') == h.get('flash_pass2') == BASELINE
                 and f.get('bytes') == FLASH_SIZE and f.get('passes') == 2
                 and f.get('verified_chunks') == 32
                 and f.get('passes_equal') is True
                 and f.get('baseline_hash_match') is True)
        flash = 'reported_baseline_match' if match else 'not_established'
    fields = _fields(xdata, XDATA, 'W2_XDATA')
    fields.update(_fields(mmio, MMIO, 'MMIO'))
    return {'schema': 'orico.diag.bench.import.v1', 'trial': version,
            'provenance': 'imported_selected_report_unverified',
            'scsi_good_reported': _integer(good), 'flash_report': flash,
            'fields': fields, 'atomic': False, 'reset_default': False,
            'observer_effect_possible': True, 'running_code_attested': False,
            'live_authorized': False}


def compare(first, second):
    a, b = selected(first), selected(second)
    af, bf = a['fields'], b['fields']
    rows = []
    for key in sorted(af.keys() | bf.keys()):
        before, after = af.get(key), bf.get(key)
        state = ('missing' if before is None or after is None else
                 'equal' if before == after else 'different')
        rows.append({'field': key, 'before': before, 'after': after, 'state': state})
    return {'schema': 'orico.diag.bench.compare.v1', 'first': a, 'second': b,
            'differences': rows, 'same_device_established': False,
            'causality_established': False, 'live_authorized': False}


def verify_flash(first, second):
    if any(not isinstance(x, bytes) or len(x) != FLASH_SIZE for x in (first, second)):
        raise ValueError('two exact 512 KiB byte images required')
    hashes = [hashlib.sha256(x).hexdigest() for x in (first, second)]
    equal = first == second
    match = equal and hashes == [BASELINE, BASELINE]
    return {'schema': 'orico.diag.flash.verify.v1', 'bytes_per_image': FLASH_SIZE,
            'sha256': hashes, 'images_equal': equal, 'baseline_match': match,
            'status': 'baseline_bytes_match' if match else 'reject_as_baseline_backup',
            'independent_acquisition_established': False,
            'running_code_attested': False, 'restore_qualified': False,
            'live_authorized': False}
