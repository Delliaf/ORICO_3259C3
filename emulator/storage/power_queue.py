"""Explicit virtual HDD power-policy oracle (not original firmware semantics).

No hardware control. Uses exclusive HostQueue, per-LUN abstract idle clocks,
flush-before-standby and explicit wake latency. None disables automatic
standby in this model; this does not assert any stock timer encoding.
"""
from dataclasses import dataclass
from .host_queue import HostQueue
from .scheduler import MAX_TICK,QueueRejected,bounded
from .media import MediaError

@dataclass(frozen=True)
class PowerPolicy:
    idle_ticks:int|None=None
    wake_ticks:int=3
    def __post_init__(self):
        if self.idle_ticks is not None:bounded(self.idle_ticks,1,MAX_TICK,'idle ticks')
        bounded(self.wake_ticks,1,MAX_TICK,'wake ticks')

@dataclass(frozen=True)
class DriveState:
    phase:str='active'
    idle:int=0
    wake:int=0
    error:str=''

@dataclass(frozen=True)
class PowerState:
    identity:tuple
    host:object
    drives:tuple

class PowerQueue:
    """Exclusive wrapper; no physical RPM, power rail or timer claims.

    An outstanding host ticket (including unread completion) inhibits idle
    admission. Wake is explicit; commands are not admitted until active.
    A failed automatic flush inhibits standby until explicit retry.
    """
    def __init__(self,host,policies):
        if not isinstance(host,HostQueue) or type(policies) is not tuple or len(policies)!=2 or any(not isinstance(p,PowerPolicy) for p in policies):
            raise ValueError('explicit host and two policies required')
        s=host.dma.scheduler
        if host._tasks or s._pending or s._completed or host.dma._transfers or tuple(s.connected)!=(True,True) or any(s.suspended):
            raise ValueError('initial idle connected host required')
        self.host=host;self.policies=policies
        self.media=tuple(host.dma.scheduler.ports.ports[p].media for p in host.lun_to_port)
        if any(not m.online for m in self.media):raise ValueError('online media required')
        self.drives=[DriveState(),DriveState()]
        self.identity=(host.identity,host.dma.scheduler.identity,policies)

    def _lun(self,lun):return bounded(lun,0,1,'LUN')
    def _busy(self,lun):return any(t.lun==lun for t in self.host._tasks.values())
    def _standby(self,lun):
        if self._busy(lun):raise QueueRejected('host-tasks-outstanding')
        try:self.media[lun].flush()
        except MediaError as e:
            self.drives[lun]=DriveState('flush-failed' if self.media[lun].online else 'offline',error=e.code)
            return False
        self.drives[lun]=DriveState('standby')
        return True

    def stop(self,lun):
        lun=self._lun(lun)
        if self.drives[lun].phase not in ('active','flush-failed'):raise QueueRejected('not-active')
        return self._standby(lun)

    def wake(self,lun):
        lun=self._lun(lun)
        if self.drives[lun].phase!='standby':raise QueueRejected('not-standby')
        self.drives[lun]=DriveState('waking',wake=self.policies[lun].wake_ticks)

    def retry(self,lun):
        lun=self._lun(lun)
        if self.drives[lun].phase!='flush-failed':raise QueueRejected('no-flush-failure')
        return self._standby(lun)

    def submit(self,tag,lun,operation,**kwargs):
        lun=self._lun(lun)
        if self.drives[lun].phase!='active':raise QueueRejected('power-'+self.drives[lun].phase)
        ticket=self.host.submit(tag,lun,operation,**kwargs)
        self.drives[lun]=DriveState()
        return ticket

    def take(self,ticket):
        task=self.host._owner(ticket)
        result=self.host.take(ticket)
        # A completion that quarantines the backing store is not success.
        if self.drives[task.lun].phase!='disconnected' and not self.media[task.lun].online:self.drives[task.lun]=DriveState('offline',error=result.detail or 'offline')
        return result

    def ready(self):return self.host.ready()

    def abort(self,ticket):self.host.abort(ticket)

    def reset_lun(self,lun):
        # A transport reset is not a power cycle, cache flush or wake.
        lun=self._lun(lun)
        d=self.drives[lun]
        if d.phase in ('offline','disconnected'):raise QueueRejected('power-'+d.phase)
        self.host.reset_lun(lun)
        if d.phase=='active':self.drives[lun]=DriveState()

    def advance(self,ticks=1):
        bounded(ticks,0,min(100000,MAX_TICK-self.host.dma.scheduler.tick),'advance')
        for _ in range(ticks):
            self.host.advance()
            for lun,(d,p,m) in enumerate(zip(self.drives,self.policies,self.media)):
                if d.phase=='active':
                    if not m.online:self.drives[lun]=DriveState('offline',error='offline')
                    elif self._busy(lun):self.drives[lun]=DriveState()
                    elif p.idle_ticks is not None:
                        idle=d.idle+1
                        if idle>=p.idle_ticks:self._standby(lun)
                        else:self.drives[lun]=DriveState(idle=idle)
                elif d.phase=='waking':
                    self.drives[lun]=DriveState('waking',wake=d.wake-1) if d.wake>1 else DriveState()

    def disconnect(self,lun,*,power_loss=False):
        lun=self._lun(lun)
        self.host.disconnect(lun,power_loss=power_loss)
        self.drives[lun]=DriveState('disconnected')

    def reconnect(self,lun,*,power_on=False):
        lun=self._lun(lun)
        if self.drives[lun].phase!='disconnected':raise QueueRejected('not-disconnected')
        self.host.reconnect(lun,power_on=power_on)
        self.drives[lun]=DriveState() if self.media[lun].online else DriveState('offline',error='offline')

    def snapshot(self):
        state=PowerState(self.identity,self.host.snapshot(),tuple(self.drives))
        self._validate(state);return state

    def _validate(self,state):
        if not isinstance(state,PowerState) or state.identity!=self.identity or type(state.drives) is not tuple or len(state.drives)!=2:
            raise ValueError('power snapshot identity')
        self.host._validate(state.host)
        s=state.host.dma.scheduler
        if any(s.suspended):raise ValueError('external suspension outside policy')
        for lun,(d,p) in enumerate(zip(state.drives,self.policies)):
            if not isinstance(d,DriveState) or d.phase not in ('active','standby','waking','flush-failed','offline','disconnected') or type(d.error) is not str:
                raise ValueError('invalid drive phase')
            bounded(d.idle,0,MAX_TICK,'idle');bounded(d.wake,0,p.wake_ticks,'wake')
            port=self.host.lun_to_port[lun];m=s.devices[port][0]
            busy=any(t.lun==lun for t in state.host.tasks)
            if (d.phase=='disconnected')!= (not s.connected[port]):raise ValueError('link mismatch')
            if d.phase in ('active','standby','waking','flush-failed') and not m.online:raise ValueError('online mismatch')
            if d.phase=='offline' and m.online:raise ValueError('offline mismatch')
            if d.phase in ('standby','waking') and (busy or m.dirty):raise ValueError('unsafe standby state')
            if (d.phase=='waking')!=bool(d.wake):raise ValueError('wake mismatch')
            if (d.phase in ('flush-failed','offline'))!=bool(d.error):raise ValueError('error mismatch')
            if d.idle and (d.phase!='active' or busy or p.idle_ticks is None or d.idle>=p.idle_ticks):raise ValueError('idle mismatch')

    def restore(self,state):
        # HostQueue restores only memory-backed media atomically.
        self._validate(state)
        self.host.restore(state.host)
        self.drives=list(state.drives)

