"""Strict flat-window firmware instruction probe. Not a simulated hardware boot."""
import argparse
import ctypes as C
import json
from pathlib import Path
import sys
import zipfile
from .memory.spi import BASELINE, ImageError, parse, read_source
from .tools.build import BUILD, LIBNAME

REASONS = ('ok', 'unmapped-code', 'unmodeled-sfr', 'unmodeled-xdata', 'unknown-movx-page',
           'reserved-opcode', 'unmodeled-reti', 'divide-by-zero', 'bad-argument')
SPACES = ('none', 'code', 'sfr', 'xdata')

class CpuSession:
    """Native instruction engine with opaque C ABI, no peripheral defaults."""
    def __init__(self, code, pc=0, library=None):
        self.handle = None
        if not isinstance(code, bytes) or not 1 <= len(code) <= 65536:
            raise ValueError('CODE must contain 1..65536 immutable bytes')
        if type(pc) is not int or not 0 <= pc <= 65535:
            raise ValueError('invalid PC')
        lib = self.lib = C.CDLL(str(library or BUILD/LIBNAME))
        lib.emu_session_abi.argtypes = []
        lib.emu_session_abi.restype = C.c_uint
        if lib.emu_session_abi() != 1:
            raise ValueError('unsupported CPU library ABI')
        lib.emu_session_create.argtypes = [C.POINTER(C.c_uint8), C.c_size_t, C.c_uint16]
        lib.emu_session_create.restype = C.c_void_p
        lib.emu_session_destroy.argtypes = [C.c_void_p]
        lib.emu_session_destroy.restype = None
        lib.emu_session_pc.argtypes = [C.c_void_p]
        lib.emu_session_pc.restype = C.c_uint
        lib.emu_session_step.argtypes = [C.c_void_p, C.POINTER(C.c_uint16)]
        lib.emu_session_step.restype = C.c_int
        lib.emu_session_state.argtypes = [C.c_void_p, C.POINTER(C.c_uint8), C.POINTER(C.c_uint8)]
        lib.emu_session_state.restype = None
        raw = (C.c_uint8 * len(code)).from_buffer_copy(code)
        self.handle = lib.emu_session_create(raw, len(code), pc)
        if not self.handle:
            raise MemoryError('native CPU allocation failed')

    def close(self):
        if self.handle:
            self.lib.emu_session_destroy(self.handle)
            self.handle = None

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()

    def _active(self):
        if not self.handle:
            raise RuntimeError('CPU session closed')
        return self.handle

    @property
    def pc(self):
        return self.lib.emu_session_pc(self._active())

    def state(self):
        iram, sfr = (C.c_uint8 * 256)(), (C.c_uint8 * 128)()
        self.lib.emu_session_state(self._active(), iram, sfr)
        return {'pc': self.pc, 'iram': bytes(iram), 'sfr': bytes(sfr)}

    def step(self):
        result = (C.c_uint16 * 6)()
        reason = self.lib.emu_session_step(self._active(), result)
        if not 0 <= reason < len(REASONS) or not 0 <= result[4] < len(SPACES):
            raise RuntimeError('invalid native response')
        return {'pc': result[0], 'next_pc': self.pc, 'opcode': result[2] if result[3] else None,
                'reason': REASONS[reason], 'space': SPACES[result[4]],
                'address': result[1] if reason else None,
                'write': bool(result[5]) if reason else None}

    def run(self, budget=10000, breakpoints=(), trace=False):
        if type(budget) is not int or not 1 <= budget <= 1000000:
            raise ValueError('instruction budget must be 1..1000000')
        stops = set(breakpoints)
        if any(type(p) is not int or not 0 <= p <= 65535 for p in stops):
            raise ValueError('invalid breakpoint')
        events, coverage = [], set()
        executed, last, stop = 0, None, 'budget'
        for _ in range(budget):
            if self.pc in stops:
                stop = 'breakpoint'
                break
            last = self.step()
            if trace:
                events.append(last)
            if last['reason'] != 'ok':
                stop = 'trap'
                break
            coverage.add(last['pc'])
            executed += 1
        report = {'stop': stop, 'steps': executed, 'pc': self.pc, 'last': last,
                  'coverage': sorted(coverage)}
        if trace:
            report['trace'] = events
        return report

def probe(image, bank, window, pc=0, budget=10000, breakpoints=(), trace=False, code_limit=None):
    data = image.code(bank, window)
    # Flat offset-0 view is experimental. Do not silently execute W2 tail as ROM.
    maximum = min(len(data), 0xdf65) if window == 2 else len(data)
    limit = maximum if code_limit is None else code_limit
    if type(limit) is not int or not 1 <= limit <= len(data):
        raise ValueError('invalid CODE limit')
    with CpuSession(data[:limit], pc) as cpu:
        report = cpu.run(budget, breakpoints, trace)
        sfr = cpu.state()['sfr']
    report.update({'image_sha256': image.digest, 'bank': bank, 'window': window,
                   'mapping': 'experimental-flat-offset-0', 'code_limit': limit,
                   'hardware_validated': False, 'peripherals': 'unmodeled',
                   'registers': {'a': sfr[0x60], 'b': sfr[0x70], 'sp': sfr[1],
                                 'psw': sfr[0x50], 'dptr': sfr[2] | (sfr[3]<<8)}})
    return report

def number(value):
    return int(value, 0)

def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('image', type=Path)
    p.add_argument('--expected-sha256', default=BASELINE)
    p.add_argument('--bank', type=int, choices=(0, 1), required=True)
    p.add_argument('--window', type=int, choices=(1, 2), required=True)
    p.add_argument('--pc', type=number, default=0)
    p.add_argument('--steps', type=int, default=10000)
    p.add_argument('--breakpoint', type=number, action='append', default=[])
    p.add_argument('--code-limit', type=number)
    p.add_argument('--trace', action='store_true')
    a = p.parse_args(argv)
    try:
        report = probe(parse(read_source(a.image), a.expected_sha256), a.bank, a.window,
                       a.pc, a.steps, a.breakpoint, a.trace, a.code_limit)
        print(json.dumps(report, indent=2))
        return 2 if report['stop'] == 'trap' else 0
    except (OSError, ImageError, ValueError, RuntimeError, zipfile.BadZipFile) as exc:
        print(f'FAIL: {exc}', file=sys.stderr)
        return 1

if __name__ == '__main__':
    sys.exit(main())
