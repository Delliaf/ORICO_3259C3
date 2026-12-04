"""Bounded command-level SCSI reference over virtual DMA/ATA.

No USB packets, firmware dispatcher, physical LUN mapping or mode-page
persistence claim. Exclusive synchronous reference: no external DMA users.
"""
from dataclasses import dataclass
from .ata import Request, FLUSH_EXT, UNC, IDNF
from .dma import DmaAdapter, DmaState, Span
from .scheduler import READ_FPDMA, WRITE_FPDMA, QueueRejected, MAX_TICK, bounded
from .media import SECTOR

GOOD=0
CHECK=2
NO_SENSE=(0,0,0)
ILLEGAL_FIELD=(5,0x24,0)
ILLEGAL_OPCODE=(5,0x20,0)
LBA_RANGE=(5,0x21,0)
MEDIUM_READ=(3,0x11,0)
ABORTED=(0x0b,0,0)


@dataclass(frozen=True)
class Response:
    status:int|None
    data:bytes
    residual:int
    sense:tuple|None=None
    detail:str=''
    serial:int|None=None


@dataclass(frozen=True)
class ScsiState:
    dma:DmaState
    lun_to_port:tuple
    sense:tuple


class PhaseMismatch(ValueError):
    """Explicit CDB/host transfer disagreement, before execution."""


class ScsiReference:
    """One bounded CDB at a time; LUN mapping is explicit, never inferred."""
    def __init__(self,dma,lun_to_port=(0,1)):
        if not isinstance(dma,DmaAdapter) or type(lun_to_port) is not tuple or len(lun_to_port)!=2:
            raise ValueError('DMA and two explicit LUN routes required')
        if any(type(p) is not int for p in lun_to_port) or set(lun_to_port)!={0,1}:
            raise ValueError('LUN routes must be distinct ports')
        if dma.scheduler.completions() or dma.scheduler._pending or dma._transfers:
            raise ValueError('exclusive idle DMA required')
        self.dma=dma
        self.lun_to_port=lun_to_port
        self.sense=[NO_SENSE,NO_SENSE]
        self.max_blocks=min(65535,dma.memory_size//SECTOR)

    def snapshot(self):
        state=self.dma.snapshot()
        if state.transfers or state.scheduler.pending or state.scheduler.completed:
            raise ValueError('SCSI snapshot requires idle DMA')
        return ScsiState(state,self.lun_to_port,tuple(self.sense))

    def restore(self,state):
        allowed=(NO_SENSE,ILLEGAL_FIELD,ILLEGAL_OPCODE,LBA_RANGE,MEDIUM_READ,ABORTED)
        if (not isinstance(state,ScsiState) or type(state.lun_to_port) is not tuple or
                any(type(p) is not int for p in state.lun_to_port) or state.lun_to_port!=self.lun_to_port or
                type(state.sense) is not tuple or len(state.sense)!=2 or
                any(type(x) is not tuple or any(type(v) is not int for v in x) or x not in allowed
                    for x in state.sense) or not isinstance(state.dma,DmaState)):
            raise ValueError('invalid SCSI snapshot')
        self.dma._validate_state(state.dma)
        if state.dma.transfers or state.dma.scheduler.pending or state.dma.scheduler.completed:
            raise ValueError('SCSI snapshot requires idle DMA')
        self.dma.restore(state.dma)
        self.sense=list(state.sense)

    def _port(self,lun):
        return self.lun_to_port[bounded(lun,0,1,'LUN')]

    def _online(self,port):
        s=self.dma.scheduler
        d=s.ports.ports[port]
        return d is not None and s.connected[port] and d.media.online

    def execute(self,lun,cdb,*,direction='none',length=0,data=b'',latency=1,timeout=100):
        port=self._port(lun)
        if type(cdb) is not bytes or not 1<=len(cdb)<=16:
            raise ValueError('immutable bounded CDB required')
        bounded(length,0,max(255,self.max_blocks*SECTOR),'host transfer length')
        if direction not in ('in','out','none') or type(data) is not bytes:
            raise ValueError('invalid host direction or payload')
        if ((direction=='none' and length) or
                (direction=='out' and len(data)!=length) or
                (direction!='out' and data)):
            raise ValueError('host payload length mismatch')
        remaining=MAX_TICK-self.dma.scheduler.tick
        bounded(timeout,1,remaining,'timeout')
        if latency is not None:bounded(latency,1,remaining,'latency')
        if self.dma.scheduler._pending or self.dma.scheduler.completions() or self.dma._transfers:
            raise ValueError('exclusive idle DMA required')

        def check(s,detail):
            self.sense[lun]=s
            return Response(CHECK,b'',length,s,detail)

        def reply(payload=b'',serial=None):
            return Response(GOOD,payload,length-len(payload) if direction=='in' else 0,serial=serial)

        def no_link(detail,serial=None):
            return Response(None,b'',length,detail=detail,serial=serial)

        def expect(d,n):
            # Zero-length commands have no data phase.
            if direction!=(d if n else 'none') or length!=n:
                raise PhaseMismatch('host transfer does not match CDB')

        op=cdb[0]
        sizes={0x00:6,0x03:6,0x12:6,0x25:10,0x28:10,0x2a:10,
               0x35:10,0x88:16,0x8a:16,0x91:16,0x9e:16}
        if op not in sizes:return check(ILLEGAL_OPCODE,'unsupported-opcode')
        if len(cdb)!=sizes[op] or cdb[-1]:
            return check(ILLEGAL_FIELD,'unsupported-cdb-shape')
        if op in (0x03,0x12):
            if any(cdb[1:4]):return check(ILLEGAL_FIELD,'unsupported-query-fields')
            allocation=cdb[4]
            expect('in',allocation)
            if op==0x03:
                k,a,q=self.sense[lun]
                payload=bytes((0x70,0,k,0,0,0,0,10,0,0,0,0,a,q,0,0,0,0))
                self.sense[lun]=NO_SENSE
            else:
                payload=bytes((0,0,5,2,31,0,0,0))+b'VIRTUAL '+b'ORICO LAB DISK  '+b'0001'
            return reply(payload[:allocation])
        if op==0:
            expect('none',0)
            if any(cdb[1:5]):return check(ILLEGAL_FIELD,'unsupported-tur-fields')
            return reply() if self._online(port) else no_link('offline')
        if op in (0x25,0x9e):
            if op==0x25:
                if any(cdb[1:9]):return check(ILLEGAL_FIELD,'unsupported-capacity-fields')
                expect('in',8)
            else:
                if cdb[1]!=0x10 or any(cdb[2:10]) or cdb[14]:
                    return check(ILLEGAL_FIELD,'unsupported-capacity-fields')
                expect('in',int.from_bytes(cdb[10:14],'big'))
            if not self._online(port):return no_link('offline')
            last=self.dma.scheduler.ports.ports[port].media.sectors-1
            if op==0x25:
                return reply(min(last,0xffffffff).to_bytes(4,'big')+SECTOR.to_bytes(4,'big'))
            return reply((last.to_bytes(8,'big')+SECTOR.to_bytes(4,'big')+bytes(20))[:length])
        if op in (0x35,0x91):
            expect('none',0)
            if any(cdb[1:-1]):return check(ILLEGAL_FIELD,'only whole-medium synchronous flush supported')
            request=Request(FLUSH_EXT);spans=();fua=False
        else:
            writing=op in (0x2a,0x8a)
            if cdb[1]&~(8 if writing else 0) or (cdb[14] if len(cdb)==16 else cdb[6]):
                return check(ILLEGAL_FIELD,'unsupported-block-flags')
            if len(cdb)==10:
                lba=int.from_bytes(cdb[2:6],'big');count=int.from_bytes(cdb[7:9],'big')
            else:
                lba=int.from_bytes(cdb[2:10],'big');count=int.from_bytes(cdb[10:14],'big')
            if count>self.max_blocks:return check(ILLEGAL_FIELD,'transfer-exceeds-model')
            expect('out' if writing else 'in',count*SECTOR)
            if not self._online(port):return no_link('offline')
            if not count:return reply()
            if lba>=(1<<48) or count>(1<<48)-lba:return check(LBA_RANGE,'address-exceeds-ata')
            fua=writing and bool(cdb[1]&8)
            request=Request(WRITE_FPDMA if writing else READ_FPDMA,lba,count)
            spans=(Span(0,count*SECTOR),)
        if not self._online(port):return no_link('offline')
        # A suspended port is a transport/admission failure, not a media error.
        if self.dma.scheduler.suspended[port]:return no_link('suspended')
        if self.dma.scheduler.serial>=MAX_TICK:return no_link('serial-exhausted')
        if direction=='out':self.dma.write_memory(0,data)
        try:
            serial=self.dma.submit(port,0,request,spans,latency=latency,timeout=timeout,fua=fua)
        except QueueRejected as e:
            return no_link(e.reason)
        self.dma.advance(timeout if latency is None else min(latency,timeout))
        c=self.dma.take(port,0,serial)
        r=c.result
        if r.ok:
            payload=self.dma.read_memory(0,length) if direction=='in' else b''
            return reply(payload,serial)
        if r.status is None:return no_link(r.detail,serial)
        sense=MEDIUM_READ if r.error==UNC and direction=='in' else LBA_RANGE if r.error==IDNF else ABORTED
        self.sense[lun]=sense
        return Response(CHECK,b'',length,sense,r.detail,serial)
