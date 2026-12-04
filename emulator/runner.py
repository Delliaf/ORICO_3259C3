"""Strict flat-window firmware instruction probe. Not a simulated hardware boot."""
import argparse
import ctypes as C
import hashlib
from dataclasses import dataclass
import json
from pathlib import Path
import sys
import zipfile
from .memory.code_map import CodeMap
from .memory.spi import BASELINE, ImageError, parse, read_source
from .tools.build import BUILD, LIBNAME

REASONS = ('ok', 'unmapped-code', 'unmodeled-sfr', 'unmodeled-xdata', 'unknown-movx-page',
           'reserved-opcode', 'unmodeled-reti', 'divide-by-zero', 'bad-argument', 'unknown-mask-rom')
SPACES = ('none', 'code', 'sfr', 'xdata')
PROFILES = ('flat', 'dual-dptr-experimental', 'page-a0-hypothesis', 'page-96-hypothesis')
READ = C.CFUNCTYPE(C.c_int, C.c_void_p, C.c_uint16, C.POINTER(C.c_uint8))
WRITE = C.CFUNCTYPE(C.c_int, C.c_void_p, C.c_uint16, C.c_uint8)

@dataclass(frozen=True)
class Snapshot:
    code_sha256: str
    profile: str
    pc: int
    iram: bytes
    sfr: bytes
    bus: object
    irq: object = None
    ie_map: tuple | None = None
    taskfile_latch: int | None = None
    service_readback: int | None = None
    service_queue: bool = False
    service_dispatch: bool = False
    service_integrity: bool = False
    service_gate: bool = False
    service_deferred: bool = False
    service_event: bool = False
    startup_latches: str | None = None


class CpuSession:
    """Native instruction engine with opaque C ABI, no peripheral defaults."""
    def __init__(self, code, pc=0, library=None, *, profile='flat', bus=None, irq=None, ie_map=None, taskfile_latch=None, service_readback=None, service_queue=False, service_dispatch=False, service_integrity=False, service_gate=False, service_deferred=False, service_event=False, startup_latches=None):
        self.irq = irq
        # None = strict legacy; () = opt-in IE latch with no interrupt sources.
        if ie_map is not None:
            if type(ie_map) is not tuple or any(type(x) is not tuple or len(x)!=2 or not isinstance(x[0],str) or type(x[1]) is not int or not 0<=x[1]<=6 for x in ie_map):
                raise ValueError('explicit IE bindings required')
            names={n for n,b in ie_map};bits={b for n,b in ie_map}
            if len(names)!=len(ie_map) or len(bits)!=len(ie_map) or names!=(set(irq.by_name) if irq is not None else set()):
                raise ValueError('IE bindings must cover sources uniquely')
            ie_map=tuple(sorted(ie_map))
        self.ie_map=ie_map
        if taskfile_latch is not None and (type(taskfile_latch) is not int or taskfile_latch not in (0xaa,0xba)):
            raise ValueError('explicit taskfile opcode latch AA or BA required')
        self.taskfile_latch=taskfile_latch
        if service_readback is not None and (type(service_readback) is not int or service_readback not in (0xab,0xbb)):
            raise ValueError('explicit service readback AB or BB required')
        self.service_readback=service_readback
        if type(service_queue) is not bool or (service_queue and (profile!='flat' or ie_map is None)):
            raise ValueError('service queue requires explicit flat IE profile')
        self.service_queue=service_queue
        if type(service_dispatch) is not bool or (service_dispatch and not service_queue):
            raise ValueError('dispatch requires explicit service queue profile')
        self.service_dispatch=service_dispatch
        if type(service_integrity) is not bool or (service_integrity and (service_readback is None or profile!='flat')):
            raise ValueError('integrity requires explicit flat readback profile')
        self.service_integrity=service_integrity
        if type(service_gate) is not bool or (service_gate and not service_integrity):
            raise ValueError('gate requires explicit integrity profile')
        self.service_gate=service_gate
        if type(service_deferred) is not bool or (service_deferred and not (service_gate and service_dispatch)):
            raise ValueError('deferred service requires gate and dispatch profiles')
        self.service_deferred=service_deferred
        if type(service_event) is not bool or (service_event and not service_deferred):
            raise ValueError('event requires explicit deferred profile')
        self.service_event=service_event
        if startup_latches not in (None,'w1b0','w1b1','w2','w2-uart','w2-copy','w2-return','w2-reconnect') or (startup_latches is not None and (profile!='flat' or ie_map is None)):
            raise ValueError('explicit flat IE startup latch profile required')
        if startup_latches in ('w2-copy','w2-return','w2-reconnect') and irq is not None:
            raise ValueError('bounded W2 copy profile excludes IRQ controller')
        self.startup_latches=startup_latches
        self.handle = None
        kinds = None
        if isinstance(code, CodeMap):
            code_digest = code.digest()
            code, kinds = code.materialize()
        elif isinstance(code, bytes) and 1 <= len(code) <= 65536:
            code_digest = hashlib.sha256(code).hexdigest()
        else:
            raise ValueError('CODE must be immutable bytes or CodeMap')
        if type(pc) is not int or not 0 <= pc <= 65535:
            raise ValueError('invalid PC')
        if profile not in PROFILES:
            raise ValueError('invalid CPU profile')
        self.profile, self.bus = profile, bus
        self.code_sha256 = code_digest
        self.callback_error = None
        lib = self.lib = C.CDLL(str(library or BUILD/LIBNAME))
        lib.emu_session_abi.argtypes = []
        lib.emu_session_abi.restype = C.c_uint
        if lib.emu_session_abi() != 15:
            raise ValueError('unsupported CPU library ABI')
        if startup_latches in ('w2-uart','w2-copy','w2-return','w2-reconnect'):
            capability=getattr(lib,'emu_session_startup_profiles',None)
            if capability is None:
                raise ValueError('native ABI15 library lacks selected W2 startup profile')
            capability.argtypes=[]
            capability.restype=C.c_uint
            if capability()<(7 if startup_latches=='w2-reconnect' else 6 if startup_latches=='w2-return' else 5 if startup_latches=='w2-copy' else 4):
                raise ValueError('native ABI15 library lacks selected W2 startup profile')
        lib.emu_session_create.argtypes = [C.POINTER(C.c_uint8), C.c_size_t, C.c_uint16, C.POINTER(C.c_uint8)]
        lib.emu_session_create.restype = C.c_void_p
        lib.emu_session_destroy.argtypes = [C.c_void_p]
        lib.emu_session_destroy.restype = None
        lib.emu_session_pc.argtypes = [C.c_void_p]
        lib.emu_session_pc.restype = C.c_uint
        lib.emu_session_step.argtypes = [C.c_void_p, C.POINTER(C.c_uint16), C.c_uint]
        lib.emu_session_irq_enter.argtypes = [C.c_void_p, C.c_uint16]
        lib.emu_session_irq_enter.restype = C.c_int
        lib.emu_session_step.restype = C.c_int
        lib.emu_session_state.argtypes = [C.c_void_p, C.POINTER(C.c_uint8), C.POINTER(C.c_uint8)]
        lib.emu_session_state.restype = None
        lib.emu_session_profile.argtypes = [C.c_void_p, C.c_uint]
        lib.emu_session_profile.restype = C.c_int
        lib.emu_session_ie.argtypes = [C.c_void_p, C.c_uint]
        lib.emu_session_ie.restype = None
        lib.emu_session_taskfile_latch.argtypes = [C.c_void_p, C.c_uint]
        lib.emu_session_taskfile_latch.restype = None
        lib.emu_session_readback.argtypes = [C.c_void_p, C.c_uint]
        lib.emu_session_readback.restype = None
        lib.emu_session_service_queue.argtypes = [C.c_void_p, C.c_uint]
        lib.emu_session_service_queue.restype = None
        lib.emu_session_service_dispatch.argtypes = [C.c_void_p, C.c_uint]
        lib.emu_session_service_dispatch.restype = None
        lib.emu_session_service_integrity.argtypes = [C.c_void_p, C.c_uint]
        lib.emu_session_service_integrity.restype = None
        lib.emu_session_service_gate.argtypes = [C.c_void_p, C.c_uint]
        lib.emu_session_service_gate.restype = None
        lib.emu_session_service_deferred.argtypes = [C.c_void_p, C.c_uint]
        lib.emu_session_service_deferred.restype = None
        lib.emu_session_service_event.argtypes = [C.c_void_p, C.c_uint]
        lib.emu_session_service_event.restype = None
        lib.emu_session_startup_latches.argtypes = [C.c_void_p, C.c_uint]
        lib.emu_session_startup_latches.restype = None
        lib.emu_session_bus.argtypes = [C.c_void_p, READ, WRITE]
        lib.emu_session_bus.restype = None
        lib.emu_session_restore.argtypes = [C.c_void_p, C.c_uint16, C.POINTER(C.c_uint8), C.POINTER(C.c_uint8)]
        lib.emu_session_restore.restype = C.c_int
        raw = (C.c_uint8 * len(code)).from_buffer_copy(code)
        mapping = None if kinds is None else (C.c_uint8 * len(kinds)).from_buffer_copy(kinds)
        self.handle = lib.emu_session_create(raw, len(code), pc, mapping)
        if not self.handle:
            raise MemoryError('native CPU allocation failed')
        if lib.emu_session_profile(self.handle, PROFILES.index(profile)):
            self.close()
            raise ValueError('native CPU profile rejected')
        lib.emu_session_ie(self.handle, ie_map is not None)
        lib.emu_session_taskfile_latch(self.handle, taskfile_latch or 0)
        lib.emu_session_readback(self.handle, service_readback or 0)
        lib.emu_session_service_queue(self.handle, service_queue)
        lib.emu_session_service_dispatch(self.handle, service_dispatch)
        lib.emu_session_service_integrity(self.handle, service_integrity)
        lib.emu_session_service_gate(self.handle, service_gate)
        lib.emu_session_service_deferred(self.handle, service_deferred)
        lib.emu_session_service_event(self.handle, service_event)
        lib.emu_session_startup_latches(self.handle,(None,"w1b0","w1b1","w2","w2-uart","w2-copy","w2-return","w2-reconnect").index(startup_latches))
        if bus is not None:
            def read(_, address, out):
                try:
                    out[0] = bus.read(address)
                    return 0
                except Exception as exc:
                    self.callback_error = str(exc)
                    return -1
            def write(_, address, value):
                try:
                    bus.write(address, value)
                    return 0
                except Exception as exc:
                    self.callback_error = str(exc)
                    return -1
            self.callbacks = (READ(read), WRITE(write))
            lib.emu_session_bus(self.handle, *self.callbacks)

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

    def snapshot(self):
        s = self.state()
        return Snapshot(self.code_sha256, self.profile, s['pc'], s['iram'], s['sfr'],
                        self.bus.snapshot() if self.bus is not None else None,
                        self.irq.snapshot() if self.irq is not None else None,self.ie_map,self.taskfile_latch,self.service_readback,self.service_queue,self.service_dispatch,self.service_integrity,self.service_gate,self.service_deferred,self.service_event,self.startup_latches)

    def restore(self, snapshot):
        self._active()
        if not isinstance(snapshot, Snapshot) or (snapshot.code_sha256, snapshot.profile) != (self.code_sha256, self.profile):
            raise ValueError('CPU snapshot identity mismatch')
        if (type(snapshot.pc) is not int or not 0 <= snapshot.pc <= 65535 or
            type(snapshot.iram) is not bytes or len(snapshot.iram) != 256 or
            type(snapshot.sfr) is not bytes or len(snapshot.sfr) != 128 or
            ((self.profile != 'flat' or self.startup_latches in ('w2-copy','w2-return','w2-reconnect')) and snapshot.sfr[6] > 1) or
            (self.startup_latches in ('w2-copy','w2-return','w2-reconnect') and snapshot.sfr[6]==1 and snapshot.pc not in (0xab11,0xab12,0xab13))):
            raise ValueError('invalid CPU snapshot')
        if snapshot.startup_latches!=self.startup_latches:
            raise ValueError('startup latch profile mismatch')
        if snapshot.service_event!=self.service_event:
            raise ValueError('service event profile mismatch')
        if snapshot.service_deferred!=self.service_deferred:
            raise ValueError('service deferred profile mismatch')
        if snapshot.service_gate!=self.service_gate:
            raise ValueError('service gate profile mismatch')
        if snapshot.service_integrity!=self.service_integrity:
            raise ValueError('service integrity profile mismatch')
        if snapshot.service_dispatch!=self.service_dispatch:
            raise ValueError('service dispatch profile mismatch')
        if snapshot.service_queue!=self.service_queue:
            raise ValueError('service queue profile mismatch')
        if snapshot.service_readback!=self.service_readback:
            raise ValueError('service readback profile mismatch')
        if snapshot.taskfile_latch!=self.taskfile_latch:
            raise ValueError('taskfile latch profile mismatch')
        if snapshot.ie_map!=self.ie_map:
            raise ValueError('IE profile mismatch')
        if (self.bus is None) != (snapshot.bus is None):
            raise ValueError('snapshot bus mismatch')
        if self.bus is not None:
            self.bus.validate(snapshot.bus)
        if (self.irq is None) != (snapshot.irq is None):
            raise ValueError('snapshot IRQ mismatch')
        if self.irq is not None:
            self.irq.validate(snapshot.irq)
        iram = (C.c_uint8 * 256).from_buffer_copy(snapshot.iram)
        sfr = (C.c_uint8 * 128).from_buffer_copy(snapshot.sfr)
        if self.lib.emu_session_restore(self.handle, snapshot.pc, iram, sfr):
            raise ValueError('native restore rejected')
        if self.bus is not None:
            self.bus.restore(snapshot.bus)
        if self.irq is not None:
            self.irq.restore(snapshot.irq)

    def bind_w2_postboot_irq_lab(self, irq):
        """Late synthetic IRQ binding to SAME original boot CPU; no CPU-state edits.

        This is a source-specific virtual IRQ admission, NOT a silicon IRQ map.
        Older w2-return constructor restrictions remain unchanged.
        """
        from .hardware.irq import Interrupts
        if not isinstance(irq, Interrupts) or len(irq.sources)!=1:
            raise ValueError('single explicit IRQ controller required')
        src=irq.sources[0]
        if (src.name!='synthetic-vector43' or src.vector!=0x43 or src.priority!=0 or
            irq.pending or irq.active or irq.masked):
            raise ValueError('only pristine virtual vector43 admitted')
        if (self.irq is not None or self.ie_map!=() or self.profile!='flat' or
            self.startup_latches!='w2-return' or self.pc!=0x7cdd):
            raise ValueError('only original W2 postboot callback gate admitted')
        st=self.state()
        if (st['sfr'][0x28]!=0x84 or st['sfr'][1]!=0x6f or
            not st['iram'][0x22]&1 or st['iram'][0x6c:0x6e]!=bytes((0x7f,0x5d))):
            raise ValueError('native original IE/callback prerequisite absent')
        baseline=(self.pc,st['iram'],st['sfr'])
        self.irq=irq
        self.ie_map=((src.name,2),)
        after=self.state()
        if (after['pc'],after['iram'],after['sfr'])!=baseline:
            raise RuntimeError('postboot IRQ binding mutated native CPU')
        return baseline

    def reset(self, policy):
        """Apply an explicit synthetic reset; CODE identity remains unchanged."""
        from .hardware.reset import reset_snapshot
        self.restore(reset_snapshot(self,policy))
        self.callback_error = None

    def step(self):
        self.callback_error = None
        handle = self._active()
        eligible=None
        if self.irq is not None and self.ie_map is not None:
            ie=self.state()['sfr'][0x28]
            eligible={n for n,b in self.ie_map if ie&0x80 and ie&(1<<b)}
        source = self.irq.candidate(eligible) if self.irq is not None else None
        if source is not None:
            pc = self.pc
            failed = self.lib.emu_session_irq_enter(handle, source.vector)
            if not failed:
                self.irq.accept(source,eligible)
            return {'pc': pc, 'next_pc': self.pc, 'opcode': None,
                    'reason': REASONS[failed], 'space': 'code',
                    'address': source.vector, 'write': False,
                    'detail': None, 'event': 'irq-entry', 'irq': source.name}
        result = (C.c_uint16 * 10)()
        reason = self.lib.emu_session_step(handle, result, bool(self.irq is not None and self.irq.active))
        if not 0 <= reason < len(REASONS) or not 0 <= result[4] < len(SPACES):
            raise RuntimeError('invalid native response')
        if reason == 0 and self.bus is not None:
            self.bus.advance()
        retired = self.irq.reti() if reason == 0 and result[3] and result[2] == 0x32 and self.irq is not None else None
        report = {'pc': result[0], 'next_pc': self.pc, 'opcode': result[2] if result[3] else None,
                'reason': REASONS[reason], 'space': SPACES[result[4]],
                'address': result[1] if reason else None,
                'write': bool(result[5]) if reason else None, 'detail': self.callback_error}
        if result[6]:
            report['ie_access']={'read':bool(result[6]&1),'write':bool(result[6]&2),'value_after':result[7]}
        if result[8]:
            report['taskfile_write']={'address':result[8],'value':result[9]}
        if retired is not None:
            report.update(event='irq-return', irq=retired)
        return report

    def run(self, budget=10000, breakpoints=(), trace=False):
        if type(budget) is not int or not 1 <= budget <= 1000000:
            raise ValueError('instruction budget must be 1..1000000')
        stops = set(breakpoints)
        if any(type(p) is not int or not 0 <= p <= 65535 for p in stops):
            raise ValueError('invalid breakpoint')
        events, coverage = [], set()
        executed, entries, last, stop = 0, 0, None, 'budget'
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
            if last.get('event') == 'irq-entry':
                entries += 1
                continue
            coverage.add(last['pc'])
            executed += 1
        report = {'stop': stop, 'steps': executed, 'pc': self.pc, 'last': last,
                  'coverage': sorted(coverage)}
        if self.irq is not None:
            report['irq_entries'] = entries
        if trace:
            report['trace'] = events
        return report

def probe(image, bank, window, pc=0, budget=10000, breakpoints=(), trace=False, code_limit=None, *, profile='flat', bus=None):
    data = image.code(bank, window)
    # Flat offset-0 view is experimental. Do not silently execute W2 tail as ROM.
    maximum = min(len(data), 0xdf65) if window == 2 else len(data)
    limit = maximum if code_limit is None else code_limit
    if type(limit) is not int or not 1 <= limit <= len(data):
        raise ValueError('invalid CODE limit')
    code_map = CodeMap.image_view(image, bank, window, limit=limit)
    with CpuSession(code_map, pc, profile=profile, bus=bus) as cpu:
        report = cpu.run(budget, breakpoints, trace)
        sfr = cpu.state()['sfr']
    report.update({'image_sha256': image.digest, 'bank': bank, 'window': window,
                   'mapping': 'experimental-flat-offset-0', 'code_limit': limit,
                   'code_map_sha256': code_map.digest(),
                   'hardware_validated': False, 'cpu_profile': profile, 'peripherals': 'unmodeled' if bus is None else 'explicit-xdata-model',
                   'registers': {'a': sfr[0x60], 'b': sfr[0x70], 'sp': sfr[1],
                                 'psw': sfr[0x50], 'dptr': sfr[2+2*(sfr[6] if profile != 'flat' else 0)] | (sfr[3+2*(sfr[6] if profile != 'flat' else 0)]<<8)}})
    if bus is not None:
        report['xdata_trace'] = list(bus.trace)
        report['instruction_tick'] = bus.tick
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
    p.add_argument('--profile', choices=PROFILES, default='flat')
    a = p.parse_args(argv)
    try:
        report = probe(parse(read_source(a.image), a.expected_sha256), a.bank, a.window,
                       a.pc, a.steps, a.breakpoint, a.trace, a.code_limit, profile=a.profile)
        print(json.dumps(report, indent=2))
        return 2 if report['stop'] == 'trap' else 0
    except (OSError, ImageError, ValueError, RuntimeError, zipfile.BadZipFile) as exc:
        print(f'FAIL: {exc}', file=sys.stderr)
        return 1

if __name__ == '__main__':
    sys.exit(main())
