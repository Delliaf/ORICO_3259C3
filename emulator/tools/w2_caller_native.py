"""Staged native W2 caller differential, isolated synthetic entry.

Uses the existing Phase16 ordered contract; independent CPU engine, not an
independent oracle. Original input is accepted only through verify_baseline.
No device access, implicit MMIO, reset-to-loop or hardware claims.
"""
import argparse
from collections import Counter
import hashlib
from dataclasses import dataclass, replace
import itertools
import json
from pathlib import Path
from emulator.hardware.bus import Bus, BusState, BusFault, Region, integer
from emulator.memory.spi import parse
from emulator.memory.code_map import CodeMap
from emulator.runner import CpuSession
from emulator.tools.w2_boot_uart import UartBoot
from emulator.tools.w2_bab8 import BASELINE, verify_baseline, digest
from emulator.tools.w2_caller_reference import PREFIX, contract


@dataclass(frozen=True)
class CallerInputs:
    readback: bool
    x2: int | None
    x54: int | None
    x58: int | None
    seen: bool
    delay: int | None

    def __post_init__(self):
        if type(self.readback) is not bool or type(self.seen) is not bool:
            raise ValueError('explicit boolean observations required')
        for x in (self.x2, self.x54, self.x58):
            if x is not None:
                integer(x, 255)
        if self.delay is not None and (type(self.delay) is not int or not 1 <= self.delay <= 9):
            raise ValueError('bounded caller delay required')


@dataclass(frozen=True)
class OrderedState(BusState):
    cursor: int
    sites: tuple


class OrderedBus(Bus):
    """Strict ordered byte-access fixture, no externally injected events."""
    def __init__(self, wanted, seeds):
        if type(wanted) is not tuple or type(seeds) is not dict:
            raise ValueError('immutable contract and explicit seed mapping required')
        for pc, op, address, value in wanted:
            integer(pc, 65535); integer(address, 65535); integer(value, 255)
            if op not in ('r', 'w'):
                raise ValueError('invalid contract operation')
        for address, value in seeds.items():
            integer(address, 65535); integer(value, 255)
        addresses = {a for _, _, a, _ in wanted}
        if addresses - seeds.keys():
            raise ValueError('missing explicit seed')
        self.wanted = wanted
        self.seeds = dict(seeds)
        super().__init__(tuple(Region(a,a,'isolated explicit caller fixture',reset=v) for a,v in sorted(seeds.items())))
        self.profile = digest((self.profile, wanted, 'ordered-caller-v1'))
        self.cursor = 0
        self.sites = []
        self._pc = None

    def _access(self, op, address, value):
        integer(address, 65535)
        if self._pc is None:
            raise BusFault('CPU step required')
        current = (self._pc, op, address, self.values.get(address) if op == 'r' else value)
        if self.cursor >= len(self.wanted) or current != self.wanted[self.cursor]:
            self.trace.append((self.tick, 'read' if op == 'r' else 'write', address, None if op == 'r' else value, 'denied'))
            self.sites.append(self._pc)
            raise BusFault('outside ordered observation')
        result = Bus.read(self,address) if op == 'r' else Bus.write(self,address,value)
        self.sites.append(self._pc)
        self.cursor += 1
        return result

    def read(self, address):
        return self._access('r', address, None)

    def write(self, address, value):
        integer(value, 255)
        return self._access('w', address, value)

    def inject(self, values):
        raise ValueError('external events excluded')

    def schedule(self, tick, address, value):
        raise ValueError('external events excluded')

    def step(self, cpu):
        if cpu.bus is not self or cpu.irq is not None or self._pc is not None:
            raise ValueError('exclusive matching CPU required')
        self._pc = cpu.pc
        try:
            return cpu.step()
        finally:
            self._pc = None

    def snapshot(self):
        return OrderedState(**vars(super().snapshot()),cursor=self.cursor,sites=tuple(self.sites))

    def validate(self, state):
        super().validate(state)
        if not isinstance(state, OrderedState) or state.pending or state.serial != 0:
            raise ValueError('invalid ordered snapshot')
        integer(state.cursor,len(self.wanted))
        if type(state.trace) is not tuple or type(state.sites) is not tuple or len(state.trace)!=len(state.sites):
            raise ValueError('invalid trace')
        values = dict(self.seeds)
        cursor = 0
        last = -1
        for pc, (tick, op, a, v, outcome) in zip(state.sites,state.trace):
            integer(pc,65535);integer(tick,state.tick);integer(a,65535)
            if tick < last or op not in ('read','write') or outcome not in ('ok','denied'):
                raise ValueError('invalid trace entry')
            last=tick
            if op=='write' or outcome=='ok':
                integer(v,255)
            elif v is not None:
                raise ValueError('invalid denied read')
            candidate=(pc,'r' if op=='read' else 'w',a,values.get(a) if op=='read' else v)
            matches=cursor<len(self.wanted) and candidate==self.wanted[cursor]
            if outcome=='denied':
                if matches:raise ValueError('false denied access')
                continue
            if not matches or (op=='read' and v!=values.get(a)):
                raise ValueError('trace contract mismatch')
            if op=='write':values[a]=v
            cursor+=1
        if cursor!=state.cursor or values!=dict(state.values):
            raise ValueError('trace/state mismatch')

    def restore(self,state):
        super().restore(state)
        self.cursor=state.cursor;self.sites=list(state.sites)


def caller_bus(inputs):
    if not isinstance(inputs,CallerInputs):
        raise ValueError('explicit caller inputs required')
    wanted, missing, target = contract(inputs.readback,inputs.x2,inputs.x54,inputs.x58,inputs.seen,inputs.delay)
    seeds = {a:0xa5 for _,op,a,_ in wanted if op=='w'}
    for a,v in ((2,inputs.x2),(0x7054,inputs.x54),(0x7058,inputs.x58)):
        if v is not None:seeds[a]=v
    return OrderedBus(tuple(wanted),seeds), missing, target


def run_case(image, bank, psw, inputs):
    """Original isolated 7C5C entry, NOT a reset-origin test."""
    b,missing,target=caller_bus(inputs)
    with CpuSession(CodeMap.image_view(image,bank,2),0x7c5c,bus=b,ie_map=(),startup_latches='w2-return') as c:
        s=c.snapshot();iram=bytearray(s.iram);sfr=bytearray(s.sfr)
        sfr[1]=0x6f;sfr[0x50]=psw*8;sfr[0x28]=4;sfr[0x18]=0x52
        iram[0x20]=128 if inputs.seen else 0;iram[0x22]=32;iram[0x2f]=255
        for a in (0x34,0x45,0x68,0x69,0x6c,0x6d):iram[a]=0xa5
        c.restore(replace(s,iram=bytes(iram),sfr=bytes(sfr)))
        u=UartBoot(c,b,inputs.delay);before=u.snapshot()
        def finish():
            root=False;stop='wait';fault=None
            for _ in range(512):
                if c.pc==0x7c6f and not root:
                    root=True;st=c.state();i=st['iram'];r=st['sfr']
                    assert b.tick==119 and b.cursor==len(PREFIX) and r[1]==0x6f
                    assert tuple(i[a] for a in (0x68,0x69,0x6c,0x6d))==(0xc6,0xac,0x86,0x18)
                    assert i[0x34]==i[0x45]==0 and i[0x22]==1 and i[0x2f]==0x60
                f=u.step()
                if f['reason']!='ok':
                    stop='missing';fault=(f['pc'],f['address'],f['reason']);break
                if f['pc']==0x5aeb:
                    stop='callback';break
            assert root and b.cursor==len(b.wanted)
            tx=sum(e[0]=='tx' for e in u.events)
            if missing is not None:
                assert stop=='missing' and fault==(*missing,'unmodeled-xdata')
            elif target is None:
                assert stop=='wait' and tx==1 and c.pc in (0xdcd9,0xdcdb)
            else:
                st=c.state();i=st['iram'];r=st['sfr']
                assert stop=='callback' and c.pc==target and r[1]==0x71 and tuple(i[0x70:0x72])==(0xdd,0x7c)
                assert r[6]==0 and r[0x28]==4 and tx==(7 if target==0xdb06 else 0)
                assert (i[0x68]*256+i[0x69],i[0x6c]*256+i[0x6d])==(target,0x8618)
            return (psw,inputs.readback,inputs.x2,inputs.x54,inputs.x58,inputs.seen,inputs.delay,stop,c.pc,b.tick,tx,digest(b.wanted))
        row=finish();end=u.snapshot();u.restore(before)
        assert finish()==row and u.snapshot()==end
        u.restore(end);assert u.snapshot()==end
        return row


def cases(full=False):
    for psw,x2,x58,seen in itertools.product(range(4),range(256) if full else (0,0x10,0xef,0xff),(0,16),(False,True)):
        yield psw,CallerInputs(True,x2,0xfb,x58,seen,2)
    for psw in range(4):
        for args in ((False,None,None,None,False,2),(True,None,None,None,False,2),
                     (True,0,None,None,False,2),(True,0,0xfb,None,False,2),
                     (True,0,0xfb,16,False,None),(True,0,0,16,False,9),(True,0,255,255,True,2)):
            yield psw,CallerInputs(*args)


REFERENCE_SHA256='5afe5aca6933bb006fac0e1ac30f9d818380ed6a6ce5b83d158ff77a07b69917'
REFERENCE_FIELDS=('baseline_sha256','cases','outcomes','callback_targets','steps','matrix_sha256')


def matrix_summary(rows):
    if len(rows)!=2 or rows[0]!=rows[1]:
        raise ValueError('logical views differ')
    outcomes=Counter(r[7] for bank in rows for r in bank)
    targets=Counter(f'{r[8]:04X}' for bank in rows for r in bank if r[7]=='callback')
    return {'baseline_sha256':BASELINE,'cases':sum(map(len,rows)),
            'outcomes':dict(outcomes),'callback_targets':dict(targets),
            'steps':sum(r[9] for bank in rows for r in bank),
            'matrix_sha256':digest(rows)}


def read_reference(path):
    raw=Path(path).read_bytes()
    if hashlib.sha256(raw).hexdigest()!=REFERENCE_SHA256:
        raise ValueError('pinned caller reference report mismatch')
    return json.loads(raw)


def compare_reference(actual,reference):
    differences={k:{'native':actual.get(k),'reference':reference.get(k)}
                 for k in REFERENCE_FIELDS if actual.get(k)!=reference.get(k)}
    return {'reference_sha256':REFERENCE_SHA256,'match':not differences,
            'differences':differences,'scope':'isolated shared-oracle differential'}


def compare(raw,full=False):
    im=parse(raw,BASELINE);matrix=tuple(cases(full))
    rows=[[run_case(im,b,psw,inputs) for psw,inputs in matrix] for b in (0,1)]
    return dict(matrix_summary(rows),abi=15,full=full,replays=2*len(matrix),
                scope='isolated native caller; shared ordered oracle; no reset origin',
                hardware_validated=False,rows=rows[0])


def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('image',type=Path)
    p.add_argument('--out',required=True,type=Path);p.add_argument('--full',action='store_true')
    p.add_argument('--reference',type=Path,help='pinned Phase16 report; requires --full')
    a=p.parse_args()
    if a.reference is not None and not a.full:p.error('--reference requires --full')
    ref=read_reference(a.reference) if a.reference is not None else None
    # Reserve the report before expensive runs; never replace an existing report.
    with a.out.open('x') as f:
        r=compare(verify_baseline(a.image),a.full)
        if ref is not None:r['differential']=compare_reference(r,ref)
        json.dump(r,f,sort_keys=True,indent=2);f.write('\n')
    print('Native isolated caller:',r['cases'],'cases /',r['replays'],'replays')
    return 2 if ref is not None and not r['differential']['match'] else 0


if __name__=='__main__':raise SystemExit(main())

