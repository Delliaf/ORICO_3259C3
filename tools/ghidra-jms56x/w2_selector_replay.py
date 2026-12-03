#!/usr/bin/env python3
"""Owner-local W2 startup/UART and inline selector replay on pinned Phase15 C.
No device I/O, generated code or firmware output. Not a reset-origin test.
"""
import argparse
import csv
import ctypes as ct
import hashlib
import io
import itertools
import json
from pathlib import Path
import subprocess
import tempfile
import zipfile

ARCHIVE = '1858c9636a20f107a8313d41a0ef2d89d6679f7aa39408e93c6211ecd02a3998'
BACKUP = '81c287b77dfb050ee8c3ea184bc5c863466ef1245a30c0f3fc4c08531e87c311'
RAW = '6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f'
CODE = '2efc016a0ee58c921b0f68f3a957df6b2e45bc2607f24a479aac29b30b6b7e54'
MEMBERS = ('phase14/w1_cpu.h', 'phase15/w2_cpu.h', 'phase15/out/w2_lift_LOCAL.c')
R = ct.CFUNCTYPE(ct.c_int, ct.c_void_p, ct.c_uint16, ct.POINTER(ct.c_uint8))
W = ct.CFUNCTYPE(ct.c_int, ct.c_void_p, ct.c_uint16, ct.c_uint8)


def need(ok, reason):
    if not ok:
        raise ValueError(reason)


def sha(b):
    return hashlib.sha256(b).hexdigest()


class CPU(ct.Structure):
    _fields_ = [('iram', ct.c_uint8 * 256), ('sfr', ct.c_uint8 * 128),
                ('pc', ct.c_uint16), ('code', ct.POINTER(ct.c_uint8)),
                ('code_size', ct.c_size_t), ('ctx', ct.c_void_p), ('xread', R), ('xwrite', W)]

    def get(self, a):
        return self.iram[a] if a < 128 else self.sfr[a - 128]

    def put(self, a, v):
        if a < 128:
            self.iram[a] = v
        else:
            self.sfr[a - 128] = v

    def dp(self):
        a = 0x82 + 2 * self.get(0x86)
        return self.get(a) | self.get(a + 1) << 8


def oracle(code, base, key):
    """Independent table walk, including short-circuit and terminator accesses."""
    reads = []
    for p in range(base, len(code) - 3, 3):
        reads.append((0x5a99, p))
        if not code[p]:
            reads.append((0x5a9e, p + 1))
            if not code[p + 1]:
                reads.extend(((0x5aa3, p + 2), (0x5aa7, p + 3)))
                return int.from_bytes(code[p + 2:p + 4], 'big'), reads
        reads.append((0x5ab0, p + 2))
        if code[p + 2] == key:
            reads.extend(((0x5aa3, p), (0x5aa7, p + 1)))
            return int.from_bytes(code[p:p + 2], 'big'), reads
    raise ValueError('missing table terminator')


def run(archive, backup):
    a, b = archive.read_bytes(), backup.read_bytes()
    need(sha(a) == ARCHIVE and sha(b) == BACKUP, 'archive/backup identity')
    z = zipfile.ZipFile(io.BytesIO(a)); spi = zipfile.ZipFile(io.BytesIO(b))
    raw = [spi.read(n) for n in spi.namelist() if n.endswith(('orico_spi_1.bin', 'orico_spi_2.bin'))]
    need(len(raw) == 2 and raw[0] == raw[1] and sha(raw[0]) == RAW, 'raw identity')
    need(len(raw[0]) == 524288 and raw[0].startswith(spi.read('orico_header.bin')), 'header')
    code = raw[0][0x10000:0x1df65]
    need(code == raw[0][0x30000:0x3df65] and sha(code) == CODE, 'W2 identity')
    cb = (ct.c_uint8 * len(code)).from_buffer_copy(code)
    tables = list(csv.DictReader(z.read('phase16/out/w2_switches.csv').decode().splitlines()))
    sites = (0x246a, 0x48ee)
    expected = {}
    for site in sites:
        need(code[site:site + 3] == bytes.fromhex('125a93'), 'call identity')
        rows = [r for r in tables if int(r['call'], 16) == site]
        need(all(r['key_width'] == '1' and int(r['table'], 16) == site + 3 for r in rows), 'table identity')
        named = {int(r['key'], 16): int(r['target'], 16) for r in rows if r['key'] != 'default'}
        default, = [int(r['target'], 16) for r in rows if r['key'] == 'default']
        for k in range(256):
            target, reads = oracle(code, site + 3, k)
            need(target == named.get(k, default), 'catalog divergence')
            expected[site, k] = target, reads
    counts = dict(selector=0, startup=0, busy=0, invalid_dps=0, alternate_dptr=0, steps=0,
                  code_reads=0, uart_writes=0, xdata_reads=0, peak_stack=0)
    digest = hashlib.sha256()
    with tempfile.TemporaryDirectory() as td:
        td = Path(td)
        for n in MEMBERS:
            (td / Path(n).name).write_bytes(z.read(n))
        lib = td / 'w2.so'
        subprocess.run(['gcc', '-std=c11', '-O0', '-Wall', '-Wextra', '-Werror', '-pedantic',
                        '-fPIC', '-shared', str(td / 'w2_lift_LOCAL.c'), '-o', str(lib)], check=True)
        step = ct.CDLL(str(lib)).w2_step; step.argtypes = [ct.POINTER(CPU)]; step.restype = ct.c_int

        def execute(start, bank, sp, ie, key, ready, dps=0):
            c = CPU(); c.pc = start; c.code = cb; c.code_size = len(code)
            for i in range(256): c.iram[i] = (i * 17 + key) & 255
            c.put(0x81, sp); c.put(0xd0, bank * 8); c.put(0xa8, ie); c.put(0xe0, key)
            c.put(0x86, dps); c.put(0x84, 0xff); c.put(0x85, 0xff); c.put(0x98, 0x80)
            values = [key, key ^ 0x55, key ^ 0xaa, 255 - key]
            bus, movc, uart = [], [], []
            @R
            def rd(_, addr, out):
                if not 0x347a <= addr <= 0x347d: return 1
                out[0] = values[addr - 0x347a]; bus.append((addr, out[0])); return 0
            @W
            def wr(_, addr, value): return 1
            c.xread, c.xwrite = rd, wr
            polls = 0; peak = sp; status = 0
            for n in range(4096):
                pc = c.pc
                if pc == 0xdcd9 or pc == 0xdce4:
                    polls += 1
                    if ready is not None and polls > ready: c.put(0x98, c.get(0x98) | 2); polls = 0
                op = code[pc]
                addr = (c.dp() + c.get(0xe0)) & 65535 if op == 0x93 and dps <= 1 else None
                status = step(ct.byref(c)); counts['steps'] += 1
                if status: break
                peak = max(peak, c.get(0x81))
                if addr is not None:
                    need(c.get(0xe0) == code[addr], 'MOVC value'); movc.append((pc, addr))
                if pc in (0xdce1, 0xdcec): uart.append(c.get(0x99))
                if pc == 0x5aad: break
                if ready is None and polls == 32 and pc in (0xdcd9, 0xdce4): break
            else: raise ValueError('step budget')
            counts['peak_stack'] = max(counts['peak_stack'], peak - sp)
            return c, status, bus, movc, uart, values

        for site, key, bank, sp in itertools.product(sites, range(256), range(4), (0x5f, 0xaf)):
            c, status, bus, movc, uart, _ = execute(site, bank, sp, 0x85, key, 0)
            target, reads = expected[site, key]
            need(status == 0 and c.pc == target and movc == reads and not bus and not uart, 'selector trace')
            need(c.get(0x81) == sp and c.get(0xe0) == 0 and c.dp() == target and c.get(0xd0) & 0x18 == bank * 8, 'selector frame')
            need(c.get(0xa8) == 0x85 and c.get(0x86) == 0, 'selector IE/DPS')
            counts['selector'] += 1; counts['code_reads'] += len(movc)
            digest.update(repr((site, key, bank, sp, target, movc)).encode())
        for key, bank, sp, ie in itertools.product(range(256), range(4), (0x5f, 0xaf), (5, 0x85)):
            c, status, bus, movc, uart, values = execute(0x2439, bank, sp, ie, key, key % 3)
            target, reads = expected[0x246a, key]
            source = 0x92e8; end = code.index(0, source)
            want_movc = [(0xd8b8, p) for p in range(source, end + 1)]
            want_uart = [10, 13, *code[source:end]]
            for v in values:
                hi, lo = 0xbdd2 + (v >> 4), 0xbdd2 + (v & 15)
                want_movc.extend(((0xce8a, hi), (0xce92, lo))); want_uart.extend((code[hi], code[lo], 0x20))
            want_uart.extend((10, 13)); want_movc.extend(reads)
            want_bus = list(zip(range(0x347a, 0x347e), values)) + [(0x347a, key)]
            need(status == 0 and c.pc == target and bus == want_bus and movc == want_movc and uart == want_uart, 'startup trace')
            need(c.get(0x81) == sp and c.get(0xa8) == ie and c.get(0x86) == 0 and c.get(0xd0) & 0x18 == bank * 8, 'startup frame')
            counts['startup'] += 1; counts['code_reads'] += len(movc); counts['uart_writes'] += len(uart); counts['xdata_reads'] += len(bus)
            digest.update(repr((key, bank, sp, ie, target, bus, movc, uart)).encode())
        for bank in range(4):
            c, status, bus, movc, uart, _ = execute(0x2439, bank, 0x5f, 0x85, 0, None)
            need(status == 0 and c.pc == 0xdcdb and not bus and not movc and not uart, 'permanent UART wait'); counts['busy'] += 1
            for dps, fault in ((1, -4), (2, -20)):
                c, status, bus, movc, uart, _ = execute(0x246a, bank, 0x5f, 0x85, 0, 0, dps)
                need(status == fault and c.pc == 0x5a99 and not bus and not movc and not uart, 'DPS fault boundary')
                counts['alternate_dptr' if dps == 1 else 'invalid_dps'] += 1
    return {'counts': counts, 'trace_sha256': digest.hexdigest(), 'archive_sha256': ARCHIVE,
            'baseline_sha256': RAW, 'code_sha256': CODE, 'gcc': subprocess.check_output(['gcc', '--version'], text=True).splitlines()[0],
            'scope': 'Pinned Phase15 lifted C; explicit post-PIO local entry and UART readiness; DPS0 conditional, no IRQ or hardware proof.'}


if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__); p.add_argument('archive', type=Path); p.add_argument('backup', type=Path)
    args = p.parse_args(); print(json.dumps(run(args.archive, args.backup), sort_keys=True))
