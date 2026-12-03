"""Standard SCSI MODE SENSE power-page preflight; no write operations."""
import hashlib

PAGES = {
    'power_probe_current': 0,
    'power_probe_changeable': 1,
    'power_probe_default': 2,
    'power_probe_saved': 3,
}
ORDER = tuple(PAGES)


def command(name):
    pc = PAGES[name]
    return bytes([0x5a, 8, 0x1a | (pc << 6), 0, 0, 0, 0, 0, 48, 0]), 48


def decode(name, data):
    pc = PAGES[name]
    r = {'length': len(data), 'page_control': pc, 'layout_ok': False}
    if (len(data) != 48 or int.from_bytes(data[:2], 'big') != 46
            or data[6:8] != b'\x00\x00' or data[8] & 0x7f != 0x1a
            or data[9] != 38):
        return r
    page = data[8:48]
    comparable = bytearray(page)
    comparable[0] &= 0x7f  # PS indication is not a setting.
    comparable[3] &= 0xfe  # exclude only standby-enable bit
    r.update(layout_ok=True, ps=bool(page[0] & 0x80),
             standby_z_bit=page[3] & 1,
             timer_raw_be32=int.from_bytes(page[8:12], 'big'),
             page_sha256=hashlib.sha256(page).hexdigest(),
             other_page_fields_sha256=hashlib.sha256(comparable).hexdigest())
    return r


def proposal(pages):
    if tuple(pages) != ORDER or not all(p['layout_ok'] and p['page_control'] == PAGES[n] for n,p in pages.items()):
        raise ValueError('incomplete page control set')
    current, mask, default, saved = (pages[n] for n in ORDER)
    enabled = current['standby_z_bit'] == 1
    changeable = mask['standby_z_bit'] == 1
    return {'state': ('candidate_for_separate_review' if enabled and changeable else
                      'already_disabled' if not enabled else 'not_advertised_changeable'),
            'current_standby_z': current['standby_z_bit'], 'requested_standby_z': 0,
            'current_timer_raw': current['timer_raw_be32'], 'requested_timer_raw': current['timer_raw_be32'],
            'changeable_standby_z_mask': mask['standby_z_bit'], 'changeable_timer_mask': mask['timer_raw_be32'],
            'default_standby_z': default['standby_z_bit'], 'default_timer_raw': default['timer_raw_be32'],
            'saved_standby_z': saved['standby_z_bit'], 'saved_timer_raw': saved['timer_raw_be32'],
            'saveable_advertised': current['ps'], 'write_performed': False,
            'persistence_proven': False, 'physical_standby_proven': False,
            'non_target_fields_baseline_sha256': current['other_page_fields_sha256']}


def capture(scsi, report, save):
    record = report['power_preflight'] = {'schema': 'orico.diag.power_preflight.v1',
        'complete': False, 'pages': {}, 'write_performed': False, 'physical_effects_proven': False}
    save()
    for name in ORDER:
        result = scsi(name)
        if not result.get('ok'): return 'stopped_power_transport_error'
        q = result['data']
        if q.get('scsi_status') != 0: return 'stopped_power_scsi_error'
        response = q.get('response', {})
        if (q.get('captured_length') != 48 or q.get('driver_transfer_length') != 48
                or response.get('length') != 48 or response.get('layout_ok') is not True
                or response.get('page_control') != PAGES[name]):
            return 'stopped_power_invalid_response'
        record['pages'][name] = response
        save()
    record['proposal'] = proposal(record['pages'])
    record['complete'] = True
    save()
    return 'complete'
