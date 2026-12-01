#!/usr/bin/env python3
"""ORICO 105.1.0.7 offline experimental image builder. Never flashes hardware."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import sys
import zipfile
import zlib

SHA = '6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f'
SIZE = 0x80000
BANKS = (0, 0x20000)
K = 0x9f364376
CODE_END = 0xdf65  # not permission to assume these bytes are all instructions
FIELDS = ((0, 0x3fc, 'header'), (0x400, 0x7fc, 'config'),
          (0x1000, 0xfffc, 'window1'), (0x10000, 0x1fff8, 'code'),
          (0x400, 0x1fffc, 'footer'))


def require(ok, message):
    if not ok:
        raise ValueError(message)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def crc(data, init=0xffffffff):
    require(len(data) % 4 == 0, 'unaligned CRC range')
    reordered = b''.join(data[i:i+4][::-1] for i in range(0, len(data), 4))
    value = zlib.crc32(reordered, int(f'{init:032b}'[::-1], 2) ^ 0xffffffff) ^ 0xffffffff
    return int(f'{value:032b}'[::-1], 2)


# Independent MSB-first polynomial implementation; no zlib or shared reordering.
REV = bytes(int(f'{i:08b}'[::-1], 2) for i in range(256))
TABLE = []
for i in range(256):
    v = i << 24
    for _ in range(8):
        v = ((v << 1) ^ (0x04c11db7 if v & 0x80000000 else 0)) & 0xffffffff
    TABLE.append(v)


def crc_independent(data, init=0xffffffff):
    require(len(data) % 4 == 0, 'unaligned CRC range')
    v = init
    for i in range(0, len(data), 4):
        for j in (3, 2, 1, 0):
            v = ((v << 8) & 0xffffffff) ^ TABLE[(v >> 24) ^ REV[data[i+j]]]
    return v


def field(data, b, start, stop, name):
    buf = data[b+start:b+stop]
    init = 0 if name == 'footer' else 0xffffffff
    a, c = crc(buf, init), crc_independent(buf, init)
    require(a == c, 'CRC implementations disagree')
    return a ^ (K if name == 'footer' else 0)


def verify(data):
    require(len(data) == SIZE, 'wrong image size')
    result = []
    for b in BANKS:
        require(data[b+0x1fff0:b+0x1fff8] == b'EXROMEND', 'missing EXROMEND')
        for start, stop, name in FIELDS:
            value = field(data, b, start, stop, name)
            require(data[b+stop:b+stop+4] == value.to_bytes(4, 'big'), f'CRC mismatch {b:#x}/{name}')
            result.append({'bank': b, 'field': name, 'value': f'{value:08X}'})
        require(data[b+0x208:b+0x20c] == data[b+0x1fffc:b+0x20000], 'footer mirror mismatch')
    require(data[0x10000:0x1fffc] == data[0x30000:0x3fffc], 'Window 2 copies differ')
    return result


def load(path):
    path = Path(path)
    require(path.is_file(), 'input must be a regular file')
    if zipfile.is_zipfile(path):
        with zipfile.ZipFile(path) as z:
            def read(name, size):
                entries = [i for i in z.infolist() if i.filename.rsplit('/', 1)[-1] == name]
                require(len(entries) == 1 and entries[0].file_size == size, f'invalid ZIP member {name}')
                return z.read(entries[0])
            data = read('orico_spi_1.bin', SIZE)
            require(data == read('orico_spi_2.bin', SIZE), 'independent dumps differ')
            require(data[:512] == read('orico_header.bin', 512), 'header mismatch')
    else:
        require(path.stat().st_size == SIZE, 'wrong raw file size')
        data = path.read_bytes()
    require(sha(data) == SHA, 'unexpected baseline SHA-256')
    return data


def strict_json(path):
    def pairs(items):
        out = {}
        for k, v in items:
            require(k not in out, f'duplicate JSON key {k}')
            out[k] = v
        return out
    return json.loads(Path(path).read_text(encoding='utf-8'), object_pairs_hook=pairs)


def edits_for(manifest, data):
    require(type(manifest) is dict and set(manifest) == {'schema','id','baseline_sha256','bank_policy','status','edits'}, 'invalid manifest keys')
    require(type(manifest['schema']) is int and manifest['schema'] == 1, 'unsupported schema')
    require(manifest['baseline_sha256'] == SHA, 'wrong manifest baseline')
    require(manifest['bank_policy'] == 'both-window2-copies', 'unsupported bank policy')
    require(manifest['status'] == 'experimental-not-approved', 'no release manifests supported')
    require(isinstance(manifest['id'], str) and re.fullmatch(r'[A-Za-z0-9_-]{1,80}',manifest['id']), 'invalid ID')
    require(type(manifest['edits']) is list, 'edits must be a list')
    occupied = set()
    out = []
    for e in manifest['edits']:
        require(type(e) is dict and set(e) == {'finding','cpu','expected','replacement'}, 'invalid edit keys')
        require(isinstance(e['finding'], str) and re.fullmatch(r'F\d{2,}',e['finding']), 'invalid finding ID')
        require(isinstance(e['cpu'], str) and re.fullmatch(r'0x[0-9a-fA-F]{4}',e['cpu']), 'invalid CPU address')
        addr = int(e['cpu'], 16)
        for key in ('expected','replacement'):
            require(isinstance(e[key], str) and re.fullmatch(r'(?:[0-9a-fA-F]{2})+', e[key]), 'invalid hex bytes')
        old, new = bytes.fromhex(e['expected']), bytes.fromhex(e['replacement'])
        require(len(old) == len(new) and old != new, 'edit must change bytes without changing length')
        require(0 <= addr < addr+len(old) <= CODE_END, 'edit outside bounded Window 2')
        span = set(range(addr,addr+len(old)))
        require(not span & occupied, 'overlapping edits')
        occupied |= span
        for b in BANKS:
            p = b+0x10000+addr
            require(data[p:p+len(old)] == old, f'expected bytes mismatch at {p:#x}')
        out.append((addr,old,new,e['finding']))
    return sorted(out)


def build(data, manifest):
    require(sha(data) == SHA, 'unexpected baseline SHA-256')
    before = verify(data)
    edits = edits_for(manifest, data)
    image = bytearray(data)
    allowed = set()
    code_changes = []
    def put(p, value):
        image[p:p+len(value)] = value
        allowed.update(range(p,p+len(value)))
    for b in BANKS:
        for addr, old, new, finding in edits:
            p = b+0x10000+addr
            put(p,new)
            code_changes.append({'finding':finding,'flash':f'0x{p:05X}','expected':old.hex(),'replacement':new.hex()})
        if edits:
            for i in (3,4):
                start, stop, name = FIELDS[i]
                put(b+stop, field(image,b,start,stop,name).to_bytes(4,'big'))
            put(b+0x208,image[b+0x1fffc:b+0x20000])
            put(b+0x3fc,field(image,b,*FIELDS[0]).to_bytes(4,'big'))
    after = verify(image)
    changed = {i for i,(a,b) in enumerate(zip(data,image)) if a!=b}
    require(changed <= allowed, 'unexpected byte changes')
    require(bool(changed) == bool(edits), 'unexpected no-op')
    result = bytes(image)
    report = {'id':manifest['id'],'status':'experimental-not-approved','baseline_sha256':SHA,
              'manifest_sha256':sha(json.dumps(manifest,sort_keys=True,separators=(',',':')).encode()),
              'output_sha256':sha(result),'size':len(result),'changed_bytes':len(changed),
              'changed_offsets':[f'0x{i:05X}' for i in sorted(changed)],'code_changes':code_changes,
              'crc_before':before,'crc_after':after,'footer_mirrors_verified':True,
              'outside_allowed_ranges_unchanged':True,'hardware_validated':False,'release_approved':False}
    return result,report


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('input',type=Path); p.add_argument('manifest',type=Path)
    p.add_argument('--experimental-output-dir',type=Path,help='new directory; omit for in-memory dry run')
    args = p.parse_args()
    try:
        data = load(args.input)
        image, report = build(data,strict_json(args.manifest))
        if args.experimental_output_dir is not None:
            dest = args.experimental_output_dir
            dest.mkdir(exist_ok=False)  # never reuse existing path
            with (dest/'EXPERIMENTAL_NOT_APPROVED.bin').open('xb') as f: f.write(image)
            require(sha((dest/'EXPERIMENTAL_NOT_APPROVED.bin').read_bytes()) == report['output_sha256'], 'output readback mismatch')
            with (dest/'report.json').open('x',encoding='utf-8') as f: json.dump(report,f,indent=2)
        print(json.dumps(report,indent=2))
    except (OSError,ValueError,TypeError,zipfile.BadZipFile) as exc:
        print(f'FAIL: {exc}',file=sys.stderr); return 1
    return 0


if __name__ == '__main__':
    sys.exit(main())
