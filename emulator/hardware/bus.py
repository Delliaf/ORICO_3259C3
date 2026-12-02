"""Explicit, deterministic XDATA model. No implicit RAM or silicon claims."""
from dataclasses import dataclass, asdict
import hashlib
import json


def integer(value, maximum):
    if type(value) is not int or not 0 <= value <= maximum:
        raise ValueError(f'expected integer in 0..{maximum}')
    return value


@dataclass(frozen=True)
class Region:
    start: int
    end: int  # inclusive
    source: str
    confidence: str = 'C'
    reset: int = 0
    readable: bool = True
    write_mask: int = 255

    def __post_init__(self):
        integer(self.start, 65535)
        integer(self.end, 65535)
        integer(self.reset, 255)
        integer(self.write_mask, 255)
        if self.end < self.start or not isinstance(self.source, str) or not self.source.strip():
            raise ValueError('invalid range or missing evidence')
        if self.confidence not in ('A', 'B', 'C') or type(self.readable) is not bool:
            raise ValueError('invalid confidence or permission')


class BusFault(RuntimeError):
    pass


@dataclass(frozen=True)
class BusState:
    profile: str
    tick: int
    values: tuple
    pending: tuple
    serial: int
    trace: tuple


class Bus:
    """Byte store with opt-in ranges and instruction-tick external events.

    A/B/C describes the stated source, not a physical validation result.
    No read side effects, W1C, or inferred physical register functions.
    Trace entries: (tick, operation, address, value, outcome).
    """
    def __init__(self, regions=()):
        self.regions = tuple(sorted(regions, key=lambda r: r.start))
        self.rules = {}
        self.values = {}
        for r in self.regions:
            if not isinstance(r, Region):
                raise TypeError('Region required')
            for a in range(r.start, r.end+1):
                if a in self.rules:
                    raise ValueError('overlapping XDATA ranges')
                self.rules[a] = r
                self.values[a] = r.reset
        self.profile = hashlib.sha256(json.dumps([asdict(r) for r in self.regions], sort_keys=True).encode()).hexdigest()
        self.tick = self.serial = 0
        self.pending = []
        self.trace = []

    def read(self, address):
        integer(address, 65535)
        r = self.rules.get(address)
        if r is None or not r.readable:
            self.trace.append((self.tick, 'read', address, None, 'unmapped' if r is None else 'denied'))
            raise BusFault('XDATA read not modeled/permitted')
        v = self.values[address]
        self.trace.append((self.tick, 'read', address, v, 'ok'))
        return v

    def write(self, address, value):
        integer(address, 65535)
        integer(value, 255)
        r = self.rules.get(address)
        if r is None or r.write_mask == 0:
            self.trace.append((self.tick, 'write', address, value, 'unmapped' if r is None else 'denied'))
            raise BusFault('XDATA write not modeled/permitted')
        self.values[address] = (self.values[address] & ~r.write_mask) | (value & r.write_mask)
        self.trace.append((self.tick, 'write', address, value, 'ok'))

    def inject(self, values):
        """Atomic external event at current instruction boundary (not CPU write)."""
        if type(values) is not tuple or not values:
            raise ValueError('explicit immutable event batch required')
        seen=set()
        for a,v in values:
            integer(a,65535);integer(v,255)
            if a not in self.rules or a in seen or any(e[2]==a for e in self.pending):
                raise ValueError('invalid/conflicting event target')
            seen.add(a)
        for a,v in values:
            self.values[a]=v
            self.trace.append((self.tick,'event',a,v,'ok'))

    def schedule(self, tick, address, value):
        integer(tick, 2**63-1)
        integer(address, 65535)
        integer(value, 255)
        if tick <= self.tick or address not in self.rules:
            raise ValueError('event must target a mapped byte at a future tick')
        self.pending.append((tick, self.serial, address, value))
        self.serial += 1
        self.pending.sort()

    def advance(self):
        self.tick += 1
        while self.pending and self.pending[0][0] <= self.tick:
            _, _, address, value = self.pending.pop(0)
            self.values[address] = value
            self.trace.append((self.tick, 'event', address, value, 'ok'))

    def snapshot(self):
        return BusState(self.profile, self.tick, tuple(sorted(self.values.items())), tuple(self.pending), self.serial, tuple(self.trace))

    def validate(self, state):
        if not isinstance(state, BusState) or state.profile != self.profile:
            raise ValueError('bus profile mismatch')
        integer(state.tick, 2**63-1)
        integer(state.serial, 2**63-1)
        values = dict(state.values)
        if len(values) != len(state.values) or values.keys() != self.rules.keys():
            raise ValueError('invalid snapshot mapping')
        for a, v in state.values:
            integer(a, 65535)
            integer(v, 255)
        seen = set()
        for tick, serial, address, value in state.pending:
            integer(tick, 2**63-1)
            integer(serial, 2**63-1)
            integer(address, 65535)
            integer(value, 255)
            if tick <= state.tick or serial >= state.serial or serial in seen or address not in self.rules:
                raise ValueError('invalid pending event')
            seen.add(serial)
        if tuple(sorted(state.pending)) != state.pending:
            raise ValueError('invalid pending order')

    def restore(self, state):
        self.validate(state)
        self.values = dict(state.values)
        self.tick, self.serial = state.tick, state.serial
        self.pending, self.trace = list(state.pending), list(state.trace)
