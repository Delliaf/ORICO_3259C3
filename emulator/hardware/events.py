"""Experimental peripheral-event bridge for the native CPU.

Routes are fixture configuration, not discovered JMS56x MMIO/IRQ mappings.
ATA requests originate from the harness, not from firmware. Successful
instruction boundaries can advance the abstract device clock; explicit
advance also works while CPU is stopped. Neither clock represents hardware time.
"""
from dataclasses import dataclass
from .bus import Bus,integer
from ..runner import CpuSession
from ..storage.scheduler import Scheduler,QueueRejected

@dataclass(frozen=True)
class Route:
    port:int
    source:str
    success:tuple
    error:tuple
    no_status:tuple
    def __post_init__(self):
        integer(self.port,1)
        if not isinstance(self.source,str) or not self.source:
            raise ValueError('explicit IRQ source required')
        shapes=[]
        for seq in (self.success,self.error,self.no_status):
            if type(seq) is not tuple or not seq:
                raise ValueError('explicit nonempty status fixture required')
            addresses=[]
            for pair in seq:
                if type(pair) is not tuple or len(pair)!=2:
                    raise ValueError('invalid status pair')
                a,v=pair;integer(a,65535);integer(v,255);addresses.append(a)
            if len(addresses)!=len(set(addresses)):
                raise ValueError('duplicate status address')
            shapes.append(set(addresses))
        if not shapes[0]==shapes[1]==shapes[2]:
            raise ValueError('status shapes must match')
        if dict(self.success)==dict(self.error) or dict(self.success)==dict(self.no_status):
            raise ValueError('failure fixtures must differ from success')

    def values(self,result):
        return self.success if result.ok else self.no_status if result.status is None else self.error

@dataclass(frozen=True)
class EventState:
    identity:tuple
    cpu:object
    scheduler:object
    inflight:tuple
    retired:tuple
    events:tuple

class PeripheralLab:
    """Exclusive single-threaded owner of CPU, bus, IRQ and scheduler.

    Keeps a completed command/tag reserved until the host explicitly takes
    it after ISR return. A faulted ISR retains its result and active IRQ.
    One notification per source is outstanding; subsequent completions wait.
    Completion result is never synthesized from handler return.
    """
    def __init__(self,cpu,scheduler,routes,*,ticks_per_instruction=1):
        if not isinstance(cpu,CpuSession) or type(cpu.bus) is not Bus or cpu.irq is None or cpu.ie_map is None:
            raise ValueError('explicit CPU/Bus/IE configuration required')
        if not isinstance(scheduler,Scheduler):
            raise ValueError('Scheduler required')
        if type(routes) is not tuple or any(not isinstance(r,Route) for r in routes):
            raise ValueError('immutable routes required')
        self.cpu,self.scheduler=cpu,scheduler
        self.routes={r.port:r for r in routes}
        if len(routes)!=2 or set(self.routes)!={0,1} or len({r.source for r in routes})!=2:
            raise ValueError('two independent port routes required')
        if set(r.source for r in routes)!=set(cpu.irq.by_name):
            raise ValueError('routes must cover IRQ sources')
        addresses=[a for r in routes for a,_ in r.success]
        if len(addresses)!=len(set(addresses)) or not set(addresses)<=cpu.bus.rules.keys():
            raise ValueError('status addresses must be mapped and disjoint')
        if cpu.bus.pending or cpu.irq.pending or cpu.irq.active or scheduler._pending or scheduler._completed:
            raise ValueError('lab requires initial empty event queues')
        self.ticks_per_instruction=integer(ticks_per_instruction,1000000)
        self.identity=(tuple(sorted(routes,key=lambda r:r.port)),self.ticks_per_instruction,
                       cpu.code_sha256,cpu.profile,cpu.ie_map,cpu.bus.profile,scheduler.identity)
        self.inflight={}
        self.retired=set()
        self.events=[]

    def submit(self,*args,**kwargs):
        return self.scheduler.submit(*args,**kwargs)

    def _publish(self):
        # This laboratory owns all status bytes and IRQ requests; direct
        # manipulation through the components is outside its contract.
        for c in self.scheduler.completions():
            r=self.routes[c.port]
            if c.serial in self.retired or r.source in self.inflight:
                continue
            if r.source in self.cpu.irq.pending or r.source in self.cpu.irq.active:
                raise RuntimeError('unowned IRQ state')
            values=r.values(c.result)
            self.cpu.bus.inject(values)
            self.cpu.irq.request(r.source)
            self.inflight[r.source]=c.serial
            self.events.append(('publish',self.cpu.bus.tick,self.scheduler.tick,c.port,c.tag,c.serial,r.source,c.result.status,c.result.error,c.result.detail))

    def advance(self,ticks=1):
        self.scheduler.advance(ticks)
        self._publish()

    def step(self):
        self._publish()
        report=self.cpu.step()
        if report['reason']!='ok':
            return report
        event=report.get('event')
        if event=='irq-entry':
            self.events.append(('entry',self.cpu.bus.tick,self.scheduler.tick,report['irq'],self.inflight[report['irq']],report['next_pc']))
            return report
        if event=='irq-return':
            source=report['irq']
            serial=self.inflight.pop(source)
            self.retired.add(serial)
            self.events.append(('reti',self.cpu.bus.tick,self.scheduler.tick,source,serial,report['pc']))
        self.advance(self.ticks_per_instruction)
        return report

    def take(self,port,tag,serial):
        if serial not in self.retired:
            raise QueueRejected('notification-not-retired')
        c=self.scheduler.take(port,tag,serial)
        self.retired.remove(serial)
        return c

    def snapshot(self):
        return EventState(self.identity,self.cpu.snapshot(),self.scheduler.snapshot(),
                          tuple(sorted(self.inflight.items())),tuple(sorted(self.retired)),tuple(self.events))

    def restore(self,state):
        # Trusted in-process snapshots, in-memory media only. Validate joint
        # queue/IRQ invariants, then restore both components or roll back.
        from ..storage.media import Media
        if any(p is not None and type(p.media) is not Media for p in self.scheduler.ports.ports):
            raise ValueError('joint restore requires in-memory media')
        if not isinstance(state,EventState) or state.identity!=self.identity:
            raise ValueError('lab snapshot identity mismatch')
        if any(type(x) is not tuple for x in (state.inflight,state.retired,state.events)):
            raise ValueError('invalid event state')
        inflight=dict(state.inflight);retired=set(state.retired)
        completed={c.serial:c for c in state.scheduler.completed}
        if (len(inflight)!=len(state.inflight) or len(retired)!=len(state.retired)
            or len(set(inflight.values()))!=len(inflight) or set(inflight.values())&retired
            or not (set(inflight.values())|retired)<=completed.keys()
            or set(inflight)!=(set(state.cpu.irq.active)|set(state.cpu.irq.pending))
            or any(self.routes[completed[n].port].source!=s for s,n in inflight.items())):
            raise ValueError('inconsistent joint IRQ/completion snapshot')
        old=self.snapshot()
        try:
            self.cpu.restore(state.cpu)
            self.scheduler.restore(state.scheduler)
        except Exception:
            self.cpu.restore(old.cpu)
            self.scheduler.restore(old.scheduler)
            raise
        self.inflight,self.retired,self.events=inflight,retired,list(state.events)
