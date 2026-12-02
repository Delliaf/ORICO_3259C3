"""Deterministic dual-port command scheduler, not a physical SATA controller.

One clock tick is an abstract scheduler unit, not an 8051 cycle or microsecond.
Queued reads/writes can complete out of order if disjoint; nonqueued commands
and overlapping ranges serialize per port. Completion is an explicit event.
No implicit hardware mapping, interrupt, DMA or USB status.
"""
from dataclasses import dataclass, replace
from .ata import (DualPorts, Request, Result, READ_EXT, WRITE_EXT,
                  WRITE_DMA_FUA_EXT, no_link, bad)
from .media import SECTOR

READ_FPDMA=0x60
WRITE_FPDMA=0x61
MAX_TICK=(1<<63)-1

def bounded(value,lo,hi,name):
    if type(value) is not int or not lo<=value<=hi:
        raise ValueError(f'invalid {name}')
    return value

@dataclass(frozen=True)
class Queued:
    serial:int
    port:int
    tag:int
    request:Request
    ncq:bool
    fua:bool
    submitted:int
    ready:int|None
    deadline:int
    @property
    def extent(self):
        return (self.request.lba,self.request.lba+(self.request.count or 65536))

@dataclass(frozen=True)
class Completion:
    serial:int
    port:int
    tag:int
    tick:int
    result:Result

@dataclass(frozen=True)
class SchedulerState:
    identity:tuple
    tick:int
    serial:int
    pending:tuple
    completed:tuple
    connected:tuple
    suspended:tuple
    devices:tuple

class QueueRejected(RuntimeError):
    """No command accepted and no tag allocated."""
    def __init__(self,reason):
        self.reason=reason
        super().__init__(reason)

class Scheduler:
    def __init__(self,ports,*,depth=32):
        if not isinstance(ports,DualPorts):
            raise TypeError('DualPorts required')
        self.ports=ports
        self.depth=bounded(depth,1,32,'queue depth')
        self.tick=0
        self.serial=0
        self._pending={}
        self._completed={}
        self.connected=[p is not None for p in ports.ports]
        self.suspended=[False,False]
        self.identity=(depth,tuple(None if p is None else
            (p.media.identity,p.rpm,p.smart_supported) for p in ports.ports))

    def submit(self,port,tag,request,*,latency=1,timeout=100,fua=False):
        bounded(port,0,1,'port')
        bounded(tag,0,31,'tag')
        bounded(timeout,1,MAX_TICK-self.tick,'timeout')
        if latency is not None:
            bounded(latency,1,MAX_TICK-self.tick,'latency')
        if not isinstance(request,Request) or type(fua) is not bool:
            raise ValueError('invalid request')
        ncq=request.opcode in (READ_FPDMA,WRITE_FPDMA)
        if fua and request.opcode!=WRITE_FPDMA:
            raise ValueError('FUA flag is only for abstract NCQ writes')
        device=self.ports.ports[port]
        if not self.connected[port] or device is None or not device.media.online:
            raise QueueRejected('offline')
        if self.suspended[port]:
            raise QueueRejected('suspended')
        key=(port,tag)
        if key in self._pending or key in self._completed:
            raise QueueRejected('tag-in-use')
        if sum(k[0]==port for k in (*self._pending,*self._completed))>=self.depth:
            raise QueueRejected('queue-full')
        if self.serial>=MAX_TICK:
            raise QueueRejected('serial-exhausted')
        q=Queued(self.serial,port,tag,request,ncq,fua,self.tick,
                 None if latency is None else self.tick+latency,self.tick+timeout)
        self.serial+=1
        self._pending[key]=q
        return q.serial

    def _blocked(self,q):
        # Nonqueued operations act as full barriers. Overlapping NCQ commands
        # serialize conservatively, including read/read, for a simple oracle.
        for other in self._pending.values():
            if other.port!=q.port or other.serial>=q.serial:
                continue
            if not (q.ncq and other.ncq):
                return True
            a,b=q.extent;c,d=other.extent
            if a<d and c<b:
                return True
        return False

    def _finish(self,q,result):
        key=(q.port,q.tag)
        del self._pending[key]
        self._completed[key]=Completion(q.serial,q.port,q.tag,self.tick,result)

    def _execute(self,q):
        req=q.request
        if q.ncq:
            # Decoded abstract NCQ fields; no wire taskfile encoding.
            if req.feature!=0:
                return bad(detail='unsupported-ncq-feature')
            op=READ_EXT if req.opcode==READ_FPDMA else WRITE_DMA_FUA_EXT if q.fua else WRITE_EXT
            req=replace(req,opcode=op)
        return self.ports.execute(q.port,req)

    def advance(self,ticks=1):
        bounded(ticks,0,MAX_TICK-self.tick,'advance')
        end=self.tick+ticks
        while self.tick<end:
            # Jump to next observable event rather than iterate idle ticks.
            future=[q.deadline for q in self._pending.values() if q.deadline>self.tick]
            future.extend(q.ready for q in self._pending.values()
                          if q.ready is not None and q.ready>self.tick)
            if any(q.ready is not None and q.ready<=self.tick and not self.suspended[q.port] and not self._blocked(q) for q in self._pending.values()):
                future.append(self.tick+1)
            self.tick=min([end,*future])
            # Deadline wins ties. Timed-out commands never execute later.
            for q in sorted(tuple(self._pending.values()),key=lambda x:x.serial):
                if q.deadline<=self.tick:
                    self._finish(q,no_link('timeout'))
            # A ready command may become unblocked at the same tick.
            for q in sorted(tuple(self._pending.values()),key=lambda x:x.serial):
                if q.ready is not None and q.ready<=self.tick and not self.suspended[q.port] and not self._blocked(q):
                    result=self._execute(q) if self.connected[q.port] else no_link('disconnected')
                    self._finish(q,result)
        return self.tick

    def completions(self):
        return tuple(self._completed.values())  # actual event insertion order

    def take(self,port,tag,serial):
        bounded(port,0,1,'port');bounded(tag,0,31,'tag')
        bounded(serial,0,MAX_TICK-1,'serial')
        key=(port,tag)
        c=self._completed.get(key)
        if c is None or c.serial!=serial:
            raise QueueRejected('completion-not-found')
        del self._completed[key]
        return c

    def abort(self,port,tag,serial,*,reason='aborted'):
        bounded(port,0,1,'port');bounded(tag,0,31,'tag')
        bounded(serial,0,MAX_TICK-1,'serial')
        if not isinstance(reason,str) or not reason:
            raise ValueError('invalid abort reason')
        q=self._pending.get((port,tag))
        if q is None or q.serial!=serial:
            raise QueueRejected('pending-not-found')
        self._finish(q,no_link(reason))

    def _abort_port(self,port,reason):
        for q in sorted(tuple(self._pending.values()),key=lambda x:x.serial):
            if q.port==port:
                self._finish(q,no_link(reason))

    def reset_port(self,port):
        bounded(port,0,1,'port')
        self._abort_port(port,'port-reset')
        self.suspended[port]=False
        # Transport reset alone does not model drive power loss or cache flush.

    def reset_all(self):
        for q in sorted(tuple(self._pending.values()),key=lambda x:x.serial):
            self._finish(q,no_link('global-reset'))
        self.suspended=[False,False]

    def disconnect(self,port,*,power_loss=False):
        bounded(port,0,1,'port')
        if type(power_loss) is not bool:
            raise ValueError('invalid power-loss policy')
        self._abort_port(port,'disconnected')
        self.connected[port]=False
        self.suspended[port]=False
        if power_loss and self.ports.ports[port] is not None:
            self.ports.ports[port].media.power_loss()

    def reconnect(self,port,*,power_on=False):
        bounded(port,0,1,'port')
        if type(power_on) is not bool:
            raise ValueError('invalid power-on policy')
        device=self.ports.ports[port]
        if device is None:
            raise QueueRejected('no-device')
        if power_on:
            device.media.power_on()
        self.connected[port]=True

    def suspend(self,port):
        bounded(port,0,1,'port')
        self.suspended[port]=True

    def resume(self,port):
        bounded(port,0,1,'port')
        self.suspended[port]=False
        # Advance at least one tick to deliver ready work; deadlines keep running.

    def snapshot(self):
        return SchedulerState(self.identity,self.tick,self.serial,
            tuple(sorted(self._pending.values(),key=lambda q:q.serial)),
            self.completions(),tuple(self.connected),tuple(self.suspended),
            tuple(None if p is None else (p.media.snapshot(),p.smart_enabled) for p in self.ports.ports))

    def restore(self,state):
        # In-memory devices only: multiple independent file transactions
        # cannot provide atomic two-device rollback.
        from .media import Media
        if any(p is not None and type(p.media) is not Media for p in self.ports.ports):
            raise ValueError('scheduler restore requires in-memory media')
        if not isinstance(state,SchedulerState) or state.identity!=self.identity:
            raise ValueError('scheduler snapshot identity mismatch')
        bounded(state.tick,0,MAX_TICK,'tick')
        bounded(state.serial,0,MAX_TICK,'serial')
        for flags in (state.connected,state.suspended):
            if type(flags) is not tuple or len(flags)!=2 or any(type(f) is not bool for f in flags):
                raise ValueError('invalid port flags')
        if type(state.devices) is not tuple or len(state.devices)!=2:
            raise ValueError('invalid devices')
        for i,(p,d) in enumerate(zip(self.ports.ports,state.devices)):
            if p is None:
                if d is not None or state.connected[i]:
                    raise ValueError('absent device')
            else:
                if type(d) is not tuple or len(d)!=2 or type(d[1]) is not bool or (d[1] and not p.smart_supported):
                    raise ValueError('invalid device state')
                p.media.validate(d[0])
        pending={};completed={};seen=set()
        if type(state.pending) is not tuple or type(state.completed) is not tuple:
            raise ValueError('invalid queues')
        for q in (*state.pending,*state.completed):
            if not isinstance(q,(Queued,Completion)):
                raise ValueError('invalid queue entry')
            bounded(q.port,0,1,'port');bounded(q.tag,0,31,'tag')
            bounded(q.serial,0,state.serial-1,'serial')
            key=(q.port,q.tag)
            if key in pending or key in completed or q.serial in seen:
                raise ValueError('duplicate queue identity')
            seen.add(q.serial)
            if isinstance(q,Queued):
                if q not in state.pending or not state.connected[q.port] or not isinstance(q.request,Request):
                    raise ValueError('invalid pending command')
                bounded(q.submitted,0,state.tick,'submitted')
                bounded(q.deadline,state.tick+1,MAX_TICK,'deadline')
                if q.ready is not None:
                    bounded(q.ready,q.submitted+1,MAX_TICK,'ready')
                if type(q.ncq) is not bool or q.ncq!=(q.request.opcode in (READ_FPDMA,WRITE_FPDMA)) or type(q.fua) is not bool or (q.fua and q.request.opcode!=WRITE_FPDMA):
                    raise ValueError('invalid NCQ flags')
                pending[key]=q
            else:
                if q not in state.completed or not isinstance(q.result,Result):
                    raise ValueError('invalid completion')
                bounded(q.tick,0,state.tick,'completion tick')
                completed[key]=q
        for port in (0,1):
            if sum(k[0]==port for k in (*pending,*completed))>self.depth:
                raise ValueError('queue depth exceeded')
        for p,d in zip(self.ports.ports,state.devices):
            if p is not None:
                p.media.restore(d[0]);p.smart_enabled=d[1]
        self.tick,self.serial=state.tick,state.serial
        self._pending,self._completed=pending,completed
        self.connected,self.suspended=list(state.connected),list(state.suspended)
