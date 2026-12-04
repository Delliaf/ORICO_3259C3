"""Explicit synthetic DMA scatter/gather adapter over the command scheduler.

Host memory is a bounded private byte buffer, NOT controller XDATA or a
physical PCI/SATA address space. Outbound data is captured at submission;
inbound data is copied before completion is delivered via take(). Descriptor
ranges remain exclusively reserved until take(), including failed commands.
This does not model real DMA timing, PRD encoding or cache coherence.
"""
from dataclasses import dataclass, replace
from .ata import (Request,READ,READ_DMA,READ_EXT,READ_DMA_EXT,WRITE,WRITE_DMA,
    WRITE_EXT,WRITE_DMA_EXT,WRITE_DMA_FUA_EXT,IDENTIFY,DSM,SMART,no_link)
from .scheduler import (Scheduler,SchedulerState,Queued,Completion,QueueRejected,
    READ_FPDMA,WRITE_FPDMA,MAX_TICK,bounded)
from .media import Media,SECTOR,MAX_TRANSFER

INBOUND=(READ,READ_DMA,READ_EXT,READ_DMA_EXT,READ_FPDMA,IDENTIFY)
OUTBOUND=(WRITE,WRITE_DMA,WRITE_EXT,WRITE_DMA_EXT,WRITE_DMA_FUA_EXT,WRITE_FPDMA,DSM)
MAX_MEMORY=MAX_TRANSFER*SECTOR
MAX_DESCRIPTORS=256

@dataclass(frozen=True)
class Span:
    address:int
    length:int
    def __post_init__(self):
        bounded(self.address,0,MAX_MEMORY-1,'DMA address')
        bounded(self.length,1,MAX_MEMORY-self.address,'DMA length')

@dataclass(frozen=True)
class Transfer:
    serial:int
    port:int
    tag:int
    spans:tuple
    inbound:bool
    request:Request

@dataclass(frozen=True)
class DmaState:
    scheduler:SchedulerState
    memory:bytes
    transfers:tuple

def overlaps(a,b):
    return a.address<b.address+b.length and b.address<a.address+a.length

class DmaAdapter:
    """Exclusive scheduler adapter; do not submit/take through scheduler directly."""
    def __init__(self,scheduler,*,memory_size=1<<20):
        if not isinstance(scheduler,Scheduler):
            raise TypeError('Scheduler required')
        if scheduler._pending or scheduler._completed:
            raise ValueError('DMA adapter requires an empty scheduler')
        self.scheduler=scheduler
        self._memory=bytearray(bounded(memory_size,1,MAX_MEMORY,'memory size'))
        self._transfers={}

    @property
    def memory_size(self):
        return len(self._memory)

    def _span(self,address,length):
        span=Span(address,length)
        if span.address+span.length>self.memory_size:
            raise ValueError('DMA span outside host buffer')
        return span

    def _reserved(self,span):
        return any(overlaps(span,s) for t in self._transfers.values() for s in t.spans)

    def read_memory(self,address,length):
        s=self._span(address,length)
        return bytes(self._memory[s.address:s.address+s.length])

    def write_memory(self,address,data):
        if type(data) is not bytes:
            raise ValueError('immutable bytes required')
        s=self._span(address,len(data))
        if self._reserved(s):
            raise QueueRejected('dma-buffer-busy')
        self._memory[s.address:s.address+s.length]=data

    def _shape(self,request):
        op=request.opcode
        if op==SMART and request.feature==0xd0:
            return True,SECTOR
        if op==IDENTIFY:
            return True,SECTOR
        if op==DSM:
            if request.count!=1:
                raise ValueError('only one DSM descriptor block supported')
            return False,SECTOR
        if op not in (*INBOUND,*OUTBOUND):
            raise ValueError('unsupported DMA command')
        small=op in (READ,READ_DMA,WRITE,WRITE_DMA)
        if small and request.count>255:
            raise ValueError('invalid 28-bit sector count')
        count=request.count or (256 if small else 65536)
        return op in INBOUND,count*SECTOR

    def submit(self,port,tag,request,spans=(),**timing):
        if not isinstance(request,Request) or request.data:
            raise ValueError('DMA request payload must come only from host memory')
        if type(spans) is not tuple or len(spans)>MAX_DESCRIPTORS:
            raise ValueError('bounded immutable descriptor tuple required')
        bounded(port,0,1,'port');bounded(tag,0,31,'tag')
        if (port,tag) in self._transfers:
            raise QueueRejected('tag-in-use')
        if not spans:
            # Non-data operations can pass the same command barrier.
            if request.opcode in (*INBOUND,*OUTBOUND) or (request.opcode==SMART and request.feature==0xd0):
                raise ValueError('DMA descriptors required')
            serial=self.scheduler.submit(port,tag,request,**timing)
            self._transfers[(port,tag)]=Transfer(serial,port,tag,(),False,request)
            return serial
        inbound,length=self._shape(request)
        checked=[]
        for s in spans:
            if not isinstance(s,Span):
                raise ValueError('invalid DMA descriptor')
            self._span(s.address,s.length)
            if any(overlaps(s,other) for other in checked) or self._reserved(s):
                raise QueueRejected('dma-buffer-busy')
            checked.append(s)
        if sum(s.length for s in checked)!=length:
            raise ValueError('DMA transfer length mismatch')
        if not inbound:
            data=b''.join(self.read_memory(s.address,s.length) for s in checked)
            request=replace(request,data=data)
        serial=self.scheduler.submit(port,tag,request,**timing)
        self._transfers[(port,tag)]=Transfer(serial,port,tag,tuple(checked),inbound,request)
        return serial

    def take(self,port,tag,serial):
        bounded(port,0,1,'port');bounded(tag,0,31,'tag')
        bounded(serial,0,MAX_TICK-1,'serial')
        t=self._transfers.get((port,tag))
        if t is None or t.serial!=serial:
            raise QueueRejected('completion-not-found')
        c=self.scheduler.take(port,tag,serial)
        del self._transfers[(port,tag)]
        if t.inbound and c.result.ok:
            if len(c.result.data)!=sum(s.length for s in t.spans):
                return replace(c,result=no_link('dma-transfer-length'))
            offset=0
            for s in t.spans:
                self._memory[s.address:s.address+s.length]=c.result.data[offset:offset+s.length]
                offset+=s.length
            return replace(c,result=replace(c.result,data=b''))
        return c

    def _memory_only(self):
        # A two-file rollback cannot be atomic; never try it via this adapter.
        if any(p is not None and type(p.media) is not Media for p in self.scheduler.ports.ports):
            raise ValueError('DMA snapshot/replay requires in-memory media')

    def _validate_state(self,state):
        self._memory_only()
        if not isinstance(state,DmaState) or not isinstance(state.scheduler,SchedulerState):
            raise ValueError('invalid DMA snapshot')
        if type(state.memory) is not bytes or len(state.memory)!=self.memory_size:
            raise ValueError('DMA buffer identity mismatch')
        if type(state.transfers) is not tuple:
            raise ValueError('immutable DMA ownership required')
        qstate=state.scheduler
        if type(qstate.pending) is not tuple or type(qstate.completed) is not tuple:
            raise ValueError('invalid scheduler queues')
        queues={}
        for entry in (*qstate.pending,*qstate.completed):
            if not isinstance(entry,(Queued,Completion)):
                raise ValueError('invalid scheduler entry')
            bounded(entry.port,0,1,'port');bounded(entry.tag,0,31,'tag')
            bounded(entry.serial,0,MAX_TICK-1,'serial')
            key=(entry.port,entry.tag)
            if key in queues:raise ValueError('duplicate scheduler owner')
            queues[key]=entry
        owners={};reserved=[]
        for t in state.transfers:
            if not isinstance(t,Transfer) or not isinstance(t.request,Request) or type(t.inbound) is not bool:
                raise ValueError('invalid DMA transfer')
            bounded(t.port,0,1,'port');bounded(t.tag,0,31,'tag')
            bounded(t.serial,0,MAX_TICK-1,'serial')
            key=(t.port,t.tag);entry=queues.get(key)
            if key in owners or entry is None or entry.serial!=t.serial:
                raise ValueError('DMA ownership mismatch')
            if type(t.spans) is not tuple or len(t.spans)>MAX_DESCRIPTORS:
                raise ValueError('invalid DMA descriptors')
            if t.spans:
                inbound,length=self._shape(t.request)
                if inbound!=t.inbound:
                    raise ValueError('DMA direction mismatch')
                for span in t.spans:
                    if not isinstance(span,Span):
                        raise ValueError('invalid DMA span')
                    self._span(span.address,span.length)
                    if any(overlaps(span,r) for r in reserved):
                        raise ValueError('overlapping DMA ownership')
                    reserved.append(span)
                if sum(x.length for x in t.spans)!=length:
                    raise ValueError('DMA length mismatch')
                captured=b''.join(state.memory[x.address:x.address+x.length] for x in t.spans)
                if t.request.data!=(b'' if inbound else captured):
                    raise ValueError('DMA captured payload mismatch')
            else:
                length=0
                op=t.request.opcode
                if t.inbound or t.request.data or op in (*INBOUND,*OUTBOUND) or (op==SMART and t.request.feature==0xd0):
                    raise ValueError('missing DMA descriptors')
            if isinstance(entry,Queued) and entry.request!=t.request:
                raise ValueError('DMA pending request mismatch')
            if isinstance(entry,Completion):
                from .ata import Result
                if not isinstance(entry.result,Result):
                    raise ValueError('invalid DMA completion')
                if entry.result.ok and len(entry.result.data)!=(length if t.inbound else 0):
                    raise ValueError('DMA completed payload length mismatch')
            owners[key]=t
        if owners.keys()!=queues.keys():
            raise ValueError('unowned scheduler entry')
        return owners

    def snapshot(self):
        self._memory_only()
        state=DmaState(self.scheduler.snapshot(),bytes(self._memory),
                       tuple(sorted(self._transfers.values(),key=lambda t:t.serial)))
        self._validate_state(state)
        return state

    def restore(self,state):
        # Validate DMA first, then scheduler validates all in-memory devices
        # and queues before mutating. No persistent media rollback is allowed.
        owners=self._validate_state(state)
        memory=bytearray(state.memory)
        self.scheduler.restore(state.scheduler)
        self._memory=memory
        self._transfers=owners

    def advance(self,ticks=1):
        return self.scheduler.advance(ticks)

    def abort(self,port,tag,serial):
        self.scheduler.abort(port,tag,serial)

    def reset_port(self,port):
        self.scheduler.reset_port(port)

    def reset_all(self):
        self.scheduler.reset_all()

    def disconnect(self,port,*,power_loss=False):
        self.scheduler.disconnect(port,power_loss=power_loss)

    def reconnect(self,port,*,power_on=False):
        self.scheduler.reconnect(port,power_on=power_on)

    def suspend(self,port):
        self.scheduler.suspend(port)

    def resume(self,port):
        self.scheduler.resume(port)
