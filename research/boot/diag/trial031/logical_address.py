"""Host SCSI address provenance, never a physical bay inference."""
KEYS = ('port', 'path', 'target', 'lun')


def checked(address):
    if not isinstance(address, dict) or set(address) != set(KEYS):
        raise ValueError('SCSI address missing or malformed')
    if any(type(address[k]) is not int or not 0 <= address[k] <= 255 for k in KEYS):
        raise ValueError('invalid SCSI address component')
    return {k: address[k] for k in KEYS}


def require_match(actual, expected):
    a = checked(actual)
    if expected is not None and a != checked(expected):
        raise ValueError('SCSI address changed; stop before further diagnostic requests')
    return a


def summary(address):
    a = checked(address)
    return {'scsi_address': a, 'logical_lun': a['lun'],
            'source': 'Windows IOCTL_SCSI_GET_ADDRESS',
            'physical_bay': None, 'physical_mapping_proven': False}
