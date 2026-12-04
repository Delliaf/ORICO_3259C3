"""Synthetic edge-latched interrupt controller; no JMicron SFR assumptions."""
from dataclasses import dataclass
from .bus import integer

@dataclass(frozen=True)
class IRQ:
    vector: int
    priority: int
    name: str
    def __post_init__(self):
        integer(self.vector, 65535)
        integer(self.priority, 1)
        if not isinstance(self.name, str) or not self.name:
            raise ValueError('IRQ name required')

@dataclass(frozen=True)
class IRQState:
    sources: tuple
    enabled: bool
    masked: tuple
    pending: tuple
    active: tuple

class Interrupts:
    """Priority 1 preempts 0; equal priority never preempts.
    Requests coalesce by source; order is priority then vector then name.
    No timing, hardware enable SFR, automatic flag clear or level sampling.
    """
    def __init__(self, sources):
        self.sources = tuple(sorted(sources, key=lambda x: x.name))
        self.by_name = {s.name: s for s in self.sources}
        if len(self.by_name) != len(self.sources) or len({s.vector for s in self.sources}) != len(self.sources):
            raise ValueError('duplicate IRQ name/vector')
        self.enabled = False
        self.masked = set()
        self.pending = set()
        self.active = []
    def request(self, name):
        if name not in self.by_name:
            raise ValueError('unknown IRQ')
        self.pending.add(name)
    def candidate(self,eligible=None):
        if eligible is None and not self.enabled:
            return None
        threshold = self.by_name[self.active[-1]].priority if self.active else -1
        ready = [self.by_name[n] for n in self.pending - self.masked
                 if eligible is None or n in eligible
                 if self.by_name[n].priority > threshold]
        return min(ready, key=lambda s: (-s.priority, s.vector, s.name), default=None)
    def accept(self, source,eligible=None):
        if source != self.candidate(eligible) or source is None:
            raise ValueError('IRQ not eligible')
        self.pending.remove(source.name)
        self.active.append(source.name)
    def reti(self):
        if not self.active:
            raise ValueError('no active IRQ')
        return self.active.pop()
    def snapshot(self):
        return IRQState(self.sources, self.enabled, tuple(sorted(self.masked)),
                        tuple(sorted(self.pending)), tuple(self.active))
    def validate(self, state):
        if not isinstance(state, IRQState) or state.sources != self.sources or type(state.enabled) is not bool:
            raise ValueError('IRQ snapshot identity mismatch')
        for seq in (state.masked, state.pending, state.active):
            if type(seq) is not tuple or len(set(seq)) != len(seq) or not set(seq) <= self.by_name.keys():
                raise ValueError('invalid IRQ snapshot names')
        priorities = [self.by_name[n].priority for n in state.active]
        if priorities != sorted(set(priorities)):
            raise ValueError('invalid nested priorities')
    def restore(self, state):
        self.validate(state)
        self.enabled = state.enabled
        self.masked, self.pending = set(state.masked), set(state.pending)
        self.active = list(state.active)
