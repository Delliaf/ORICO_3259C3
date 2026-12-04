"""Two native CPU contexts with an explicitly synthetic request channel.

This is a laboratory transport contract, not W1/W2 or JMicron MMIO.
The client selects immutable, bounded abstract request plans; the device
context must acknowledge the real modeled completion before client delivery.
"""
from dataclasses import dataclass, replace
from emulator.hardware.bus import Bus, BusFault, Region
from emulator.hardware.device_machine import DeviceMachine, MachineState, mailbox
from emulator.runner import CpuSession, Snapshot
from emulator.storage.ata import Request, FLUSH_EXT
from emulator.storage.dma import DmaAdapter, Span, overlaps, MAX_DESCRIPTORS
from emulator.storage.scheduler import Completion, QueueRejected, MAX_TICK, bounded, READ_FPDMA, WRITE_FPDMA

CLIENT_BASES=(0x2000,0x2020)
SUBMIT=12
ACK=13

@dataclass(frozen=True)
class Plan:
    tag:int
    request:Request
    spans:tuple=()
    latency:int|None=1
    timeout:int=100
    fua:bool=False

    def __post_init__(self):
        bounded(self.tag,0,31,'tag')
        bounded(self.timeout,1,MAX_TICK,'timeout')
        if self.latency is not None:
            bounded(self.latency,1,MAX_TICK,'latency')
        if not isinstance(self.request,Request) or self.request.data or type(self.fua) is not bool:
            raise ValueError('invalid plan request')
        if type(self.spans) is not tuple or any(not isinstance(s,Span) for s in self.spans):
            raise ValueError('immutable spans required')
        if self.request.opcode==FLUSH_EXT:
            if self.spans or self.fua:
                raise ValueError('flush has no descriptors or FUA flag')
        elif self.request.opcode in (READ_FPDMA,WRITE_FPDMA):
            if (self.request.count!=1 or not 1<=len(self.spans)<=MAX_DESCRIPTORS or
                    sum(s.length for s in self.spans)!=512 or
                    self.fua and self.request.opcode!=WRITE_FPDMA):
                raise ValueError('one sector plan required')
        else:
            raise ValueError('unsupported laboratory plan')

@dataclass(frozen=True)
class Ticket:
    serial:int|None
    completion:Completion|None=None
    rejected:str|None=None

def client_bytes(plan,ticket):
    if ticket is None:
        return bytes(ACK+1)
    if not isinstance(ticket,Ticket):
        raise ValueError('invalid ticket')
    if ticket.rejected is not None:
        if (type(ticket.rejected) is not str or not ticket.rejected or
                ticket.serial is not None or ticket.completion is not None):
            raise ValueError('invalid rejected ticket')
        return bytes((3,255,255,plan.tag))+bytes(10)
    bounded(ticket.serial,0,MAX_TICK-1,'ticket serial')
    if ticket.completion is None:
        return bytes((1,0,0,plan.tag))+ticket.serial.to_bytes(8,'little')+bytes(2)
    c=ticket.completion
    data=mailbox(c)
    if c.serial!=ticket.serial or c.tag!=plan.tag:
        raise ValueError('completion identity mismatch')
    return bytes((2,))+data[1:12]+bytes(2)

class ClientBus(Bus):
    def __init__(self):
        super().__init__(tuple(r for a in CLIENT_BASES for r in (
            Region(a,a+11,'synthetic client response',write_mask=0),
            Region(a+SUBMIT,a+ACK,'synthetic client doorbells'))))

    def write(self,address,value):
        for a in CLIENT_BASES:
            if address in (a+SUBMIT,a+ACK):
                valid=(self.values[a]==0 if address==a+SUBMIT else self.values[a] in (2,3))
                if value!=1 or not valid:
                    self.trace.append((self.tick,'write',address,value,'denied'))
                    raise BusFault('invalid client transition')
        super().write(address,value)

@dataclass(frozen=True)
class DualState:
    device:MachineState
    client:Snapshot
    plans:tuple
    tickets:tuple
    turn:int
    rounds:int

class DualMachine:
    """Exclusive alternating native contexts, with separate retired clocks.

    No host submissions after construction. A client MOVX doorbell triggers
    an explicit plan; a native device ISR acknowledgement releases its
    completion to the client. A rejection is not an ATA completion.
    """
    def __init__(self,device_code,client_code,dma,plans,*,device_pc=0,client_pc=0):
        if not isinstance(dma,DmaAdapter) or type(plans) is not tuple or len(plans)!=2 or any(not isinstance(p,Plan) for p in plans):
            raise ValueError('two immutable plans and DMA required')
        reserved=[]
        for plan in plans:
            for s in plan.spans:
                dma._span(s.address,s.length)
                if any(overlaps(s,o) for o in reserved):
                    raise ValueError('plan buffers overlap')
                reserved.append(s)
        self.plans=plans
        self.tickets=[None,None]
        self.turn=self.rounds=0
        self.device=DeviceMachine(device_code,dma,device_pc)
        self.bus=ClientBus()
        try:
            self.client=CpuSession(client_code,client_pc,bus=self.bus)
        except Exception:
            self.device.close()
            raise

    def close(self):
        self.client.close()
        self.device.close()

    def __enter__(self):
        return self

    def __exit__(self,*exc):
        self.close()

    def disconnect(self,port,*,power_loss=False):
        self.device.disconnect(port,power_loss=power_loss)

    def reconnect(self,port,*,power_on=False):
        self.device.reconnect(port,power_on=power_on)

    def read_memory(self,address,length):
        return self.device.read_memory(address,length)

    def _set(self,p,t):
        data=client_bytes(self.plans[p],t)
        self.bus.inject(tuple((CLIENT_BASES[p]+i,v) for i,v in enumerate(data)))
        self.tickets[p]=t

    def step(self):
        if self.rounds>=MAX_TICK-1:
            raise ValueError('laboratory schedule exhausted')
        actor=self.turn
        issued=[];released=[];received=[];rejected=[]
        if actor==0:
            row=self.device.step()
            r=row['cpu']
            for c in row['acknowledged']:
                t=self.tickets[c.port]
                if t is None or t.serial!=c.serial or t.completion is not None or t.rejected is not None:
                    raise RuntimeError('unowned device acknowledgement')
                self._set(c.port,replace(t,completion=c))
                received.append(c)
            if r['reason']=='ok':self.turn=1
        else:
            # Prevent late timing overflow before executing any client write.
            remaining=MAX_TICK-self.device.dma.scheduler.tick
            if any(max(p.timeout,p.latency or 0)>remaining for p in self.plans):
                raise ValueError('plan clock exhausted')
            r=self.client.step()
            if r['reason']=='ok':
                for p,a in enumerate(CLIENT_BASES):
                    if self.bus.values[a+SUBMIT]:
                        plan=self.plans[p]
                        try:
                            serial=self.device.submit(p,plan.tag,plan.request,plan.spans,
                                latency=plan.latency,timeout=plan.timeout,fua=plan.fua)
                        except QueueRejected as e:
                            self._set(p,Ticket(None,rejected=e.reason))
                            rejected.append((p,e.reason))
                        else:
                            self._set(p,Ticket(serial))
                            issued.append((p,serial))
                    if self.bus.values[a+ACK]:
                        released.append((p,self.tickets[p]))
                        self._set(p,None)
                self.turn=0
                self.rounds+=1
        return {'actor':actor,'cpu':r,'issued':tuple(issued),'received':tuple(received),
                'released':tuple(released),'rejected':tuple(rejected)}

    def _validate(self,state):
        if (not isinstance(state,DualState) or state.plans!=self.plans or
                not isinstance(state.device,MachineState) or not isinstance(state.client,Snapshot)):
            raise ValueError('dual machine identity mismatch')
        bounded(state.turn,0,1,'turn')
        bounded(state.rounds,0,MAX_TICK-1,'rounds')
        self.device._validate(state.device)
        b=state.client.bus
        self.bus.validate(b)
        if b.tick!=state.rounds or b.pending or state.client.irq is not None:
            raise ValueError('client clock or IRQ mismatch')
        q=state.device.dma.scheduler
        if q.tick>state.rounds+state.turn:
            raise ValueError('device clock ahead of schedule')
        if type(state.tickets) is not tuple or len(state.tickets)!=2:
            raise ValueError('invalid tickets')
        transfers={t.serial:t for t in state.device.dma.transfers}
        slots={c.serial:c for c in state.device.slots if c is not None}
        pending={entry.serial:entry for entry in q.pending}
        live=set(transfers)|set(slots)
        seen=set();expected={}
        for p,(plan,t) in enumerate(zip(self.plans,state.tickets)):
            data=client_bytes(plan,t)
            expected.update((CLIENT_BASES[p]+i,v) for i,v in enumerate(data))
            if t is None or t.rejected is not None:continue
            if t.serial>=q.serial or t.serial in seen:
                raise ValueError('duplicate or future serial')
            seen.add(t.serial)
            if t.completion is not None:
                if t.serial in live or t.completion.port!=p or t.completion.tick>q.tick:
                    raise ValueError('invalid released completion')
                continue
            if t.serial not in live:
                raise ValueError('pending ticket without owner')
            if t.serial in transfers:
                tr=transfers[t.serial]
                if (tr.port,tr.tag,tr.spans,replace(tr.request,data=b''))!=(p,plan.tag,plan.spans,plan.request):
                    raise ValueError('transfer plan mismatch')
                entry=pending.get(t.serial)
                if entry is not None and (entry.fua!=plan.fua or
                        entry.deadline!=entry.submitted+plan.timeout or
                        entry.ready!=(None if plan.latency is None else entry.submitted+plan.latency)):
                    raise ValueError('pending timing plan mismatch')
            else:
                c=slots[t.serial]
                if (c.port,c.tag)!=(p,plan.tag):
                    raise ValueError('mailbox plan mismatch')
            live.remove(t.serial)
        if live or dict(b.values)!=expected:
            raise ValueError('unowned work or client mailbox mismatch')

    def snapshot(self):
        s=DualState(self.device.snapshot(),self.client.snapshot(),self.plans,
                    tuple(self.tickets),self.turn,self.rounds)
        self._validate(s)
        return s

    def restore(self,state):
        self._validate(state)
        before=self.snapshot()
        try:
            self.device.restore(state.device)
            self.client.restore(state.client)
        except Exception:
            self.device.restore(before.device)
            self.client.restore(before.client)
            raise
        self.tickets=list(state.tickets)
        self.turn,self.rounds=state.turn,state.rounds
