"""Synthetic CPU / IRQ / DMA composition for source-only fault replay.

Mailbox addresses, vectors, priorities and one-tick-per-retirement rule are
laboratory fixtures, NOT JMicron registers or physical timing. The caller
owns the abstract request ingress; no original firmware is loaded here.
"""
from dataclasses import dataclass
from emulator.hardware.bus import Bus, BusFault, Region, BusState
from emulator.hardware.irq import IRQ, Interrupts, IRQState
from emulator.runner import CpuSession, Snapshot
from emulator.storage.ata import Result
from emulator.storage.dma import DmaAdapter, DmaState
from emulator.storage.scheduler import Completion, QueueRejected, MAX_TICK, bounded

BASES=(0x1000,0x1020)
NAMES=('disk0','disk1')
VECTORS=(0x20,0x50)
ACK=12
SOURCES=tuple(IRQ(v,p,NAMES[p]) for p,v in enumerate(VECTORS))


def mailbox(c):
    if c is None:
        return bytes(ACK+1)
    if not isinstance(c,Completion) or not isinstance(c.result,Result):
        raise ValueError('invalid completion mailbox')
    bounded(c.port,0,1,'port')
    bounded(c.tag,0,31,'tag')
    bounded(c.serial,0,MAX_TICK-1,'serial')
    bounded(c.tick,0,MAX_TICK,'completion tick')
    r=c.result
    if type(r.data) is not bytes or r.data!=b'' or type(r.detail) is not str:
        raise ValueError('unexpected mailbox payload')
    if r.status is None and r.error is None:
        status=error=255
    elif type(r.status) is int and type(r.error) is int and (
            (r.status==0x50 and r.error==0) or (r.status==0x51 and 1<=r.error<=255)):
        status,error=r.status,r.error
    else:
        raise ValueError('invalid abstract completion result')
    return bytes((1,status,error,c.tag))+c.serial.to_bytes(8,'little')+b'\x00'


class MailboxBus(Bus):
    def __init__(self,irq):
        self.irq=irq
        regions=[]
        for a in BASES:
            regions.extend((Region(a,a+ACK-1,'synthetic completion mailbox',write_mask=0),
                            Region(a+ACK,a+ACK,'synthetic acknowledgement')))
        super().__init__(regions)

    def write(self,address,value):
        if address in (BASES[0]+ACK,BASES[1]+ACK):
            p=BASES.index(address-ACK)
            if value!=1 or not self.values[BASES[p]] or self.irq.active[-1:]!=[NAMES[p]]:
                self.trace.append((self.tick,'write',address,value,'denied'))
                raise BusFault('mailbox acknowledgement requires active matching source')
        super().write(address,value)


@dataclass(frozen=True)
class MachineState:
    cpu:Snapshot
    dma:DmaState
    slots:tuple


class DeviceMachine:
    """Exclusive single-threaded composition; do not drive components directly."""
    def __init__(self,code,dma,pc=0):
        if not isinstance(dma,DmaAdapter):
            raise TypeError('DMA adapter required')
        s=dma.snapshot()
        if s.scheduler.tick or s.transfers:
            raise ValueError('fresh DMA timeline required')
        self.dma=dma
        self.irq=Interrupts(SOURCES)
        self.bus=MailboxBus(self.irq)
        self.cpu=CpuSession(code,pc,bus=self.bus,irq=self.irq,
                            ie_map=tuple((name,i) for i,name in enumerate(NAMES)))
        self.slots=[None,None]

    def close(self):
        self.cpu.close()

    def __enter__(self):
        return self

    def __exit__(self,*exc):
        self.close()

    def submit(self,port,tag,request,spans=(),**timing):
        bounded(port,0,1,'port');bounded(tag,0,31,'tag')
        c=self.slots[port]
        if c is not None and c.tag==tag:
            raise QueueRejected('notification-unacknowledged')
        return self.dma.submit(port,tag,request,spans,**timing)

    def write_memory(self,address,data):
        self.dma.write_memory(address,data)

    def read_memory(self,address,length):
        return self.dma.read_memory(address,length)

    def disconnect(self,port,*,power_loss=False):
        self.dma.disconnect(port,power_loss=power_loss)

    def reconnect(self,port,*,power_on=False):
        self.dma.reconnect(port,power_on=power_on)

    def _set_slot(self,p,c):
        self.bus.inject(tuple((BASES[p]+i,v) for i,v in enumerate(mailbox(c))))
        self.slots[p]=c

    def _publish(self):
        out=[]
        # Single notification per port; retain remaining completed commands
        # and their DMA reservations until the mailbox is available.
        for c in self.dma.scheduler.completions():
            p=c.port;name=NAMES[p]
            if self.slots[p] is not None or name in self.irq.pending or name in self.irq.active:
                continue
            delivered=self.dma.take(p,c.tag,c.serial)
            self._set_slot(p,delivered)
            self.irq.request(name)
            out.append(delivered)
        return tuple(out)

    def step(self):
        if self.bus.tick!=self.dma.scheduler.tick or self.bus.tick>=MAX_TICK:
            raise ValueError('machine clock mismatch or exhausted')
        published=self._publish()
        before=self.bus.tick
        r=self.cpu.step()
        acknowledged=[]
        if r['reason']=='ok' and r.get('event')!='irq-entry':
            if self.bus.tick!=before+1:
                raise RuntimeError('CPU retirement clock mismatch')
            for p,a in enumerate(BASES):
                if self.bus.values[a+ACK]:
                    if self.slots[p] is None or self.irq.active[-1:]!=[NAMES[p]]:
                        raise RuntimeError('invalid acknowledgement state')
                    acknowledged.append(self.slots[p])
                    self._set_slot(p,None)
            # If an ISR returns without acknowledging, keep the same record,
            # re-request notification (no new DMA take or data scatter).
            if r.get('event')=='irq-return':
                p=NAMES.index(r['irq'])
                if self.slots[p] is not None:
                    self.irq.request(NAMES[p])
            self.dma.advance(1)
            published+=self._publish()
        elif self.bus.tick!=before:
            raise RuntimeError('nonretiring CPU step advanced time')
        return {'cpu':r,'published':published,'acknowledged':tuple(acknowledged)}

    def _validate(self,state):
        if not isinstance(state,MachineState) or not isinstance(state.cpu,Snapshot) or not isinstance(state.dma,DmaState):
            raise ValueError('invalid machine snapshot')
        b,i=state.cpu.bus,state.cpu.irq
        if not isinstance(b,BusState) or not isinstance(i,IRQState):
            raise ValueError('missing machine bus/IRQ')
        self.bus.validate(b);self.irq.validate(i)
        self.dma._validate_state(state.dma)
        q=state.dma.scheduler
        if b.tick!=q.tick or b.pending or type(state.slots) is not tuple or len(state.slots)!=2:
            raise ValueError('machine clock/mailbox mismatch')
        expected={};serials=set()
        queue_serials={t.serial for t in state.dma.transfers}
        queue_keys={(t.port,t.tag) for t in state.dma.transfers}
        for p,c in enumerate(state.slots):
            name=NAMES[p]
            if c is None:
                if name in i.pending:
                    raise ValueError('IRQ without mailbox')
            else:
                data=mailbox(c)
                if (c.port!=p or c.tick>q.tick or not 0<=c.serial<q.serial or
                        c.serial in queue_serials or c.serial in serials or
                        (p,c.tag) in queue_keys or
                        (name in i.pending)==(name in i.active)):
                    raise ValueError('notification ownership mismatch')
                serials.add(c.serial)
            expected.update((BASES[p]+k,v) for k,v in enumerate(mailbox(c)))
        if dict(b.values)!=expected:
            raise ValueError('mailbox bytes mismatch')

    def snapshot(self):
        state=MachineState(self.cpu.snapshot(),self.dma.snapshot(),tuple(self.slots))
        self._validate(state)
        return state

    def restore(self,state):
        self._validate(state)
        before=self.snapshot()
        # In-memory devices only. On a later CPU rejection, roll back the
        # already-restored device snapshot. Never roll back actual files.
        try:
            self.dma.restore(state.dma)
            self.cpu.restore(state.cpu)
        except Exception:
            self.dma.restore(before.dma)
            self.cpu.restore(before.cpu)
            raise
        self.slots=list(state.slots)
