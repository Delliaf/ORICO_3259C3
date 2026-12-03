"""Offline bounded BOT reference over ScsiReference (no USB endpoint access).
USB-IF BOT rev1.0 sections 5–6; exact-phase subset, not all thirteen cases.
"""
from dataclasses import dataclass
from struct import unpack,pack
from .scsi import ScsiReference,GOOD,CHECK

class TransportError(ValueError):
    pass

@dataclass(frozen=True)
class Command:
    tag:int
    length:int
    direction:str
    lun:int
    cdb:bytes

def decode(raw,limit):
    if type(raw) is not bytes or len(raw)!=31:
        raise TransportError('invalid CBW length')
    sig,tag,length,flags,lun,n=unpack('<4sIIBBB',raw[:15])
    if sig!=b'USBC' or flags not in (0,128) or lun not in (0,1) or not 1<=n<=16 or length>limit:
        raise TransportError('unsupported CBW')
    return Command(tag,length,('in' if flags else 'out') if length else 'none',lun,raw[15:15+n])

def csw(c,residual,status):
    if not 0<=residual<=c.length or status not in (0,1,2):
        raise ValueError('invalid status')
    return pack('<4sIIB',b'USBS',c.tag,residual,status)

class BotReference:
    """Serial bounded transactions; reset never rewinds committed media.
    Entire OUT payload buffered before SCSI execution; no async ATA events.
    Invalid framing or no-link requires explicit recovery. Endpoint packet
    sizes, toggles, stalls, and the complete disagreement matrix are excluded.
    """
    def __init__(self,scsi):
        if not isinstance(scsi,ScsiReference):raise TypeError('SCSI required')
        self.scsi=scsi
        self.limit=max(255,scsi.max_blocks*512)
        self._clear()

    def _clear(self):
        self.phase='idle'
        self.command=None
        self.payload=b''
        self.status=b''
        self.detail=''

    def _fault(self,reason):
        self.phase='recovery'
        self.command=None
        self.payload=self.status=b''
        self.detail=reason
        raise TransportError(reason)

    def reset(self):
        # Abstract class reset, followed by ordered halt clearing below.
        self._clear()
        self.phase='clear-in'

    def clear_halt(self,endpoint):
        if (self.phase,endpoint)==('clear-in','in'):
            self.phase='clear-out'
        elif (self.phase,endpoint)==('clear-out','out'):
            self._clear()
        else:raise TransportError('recovery order')

    def begin(self,raw,*,latency=1,timeout=100):
        if self.phase!='idle':raise TransportError('previous transaction not retired')
        try:c=decode(raw,self.limit)
        except TransportError as e:self._fault(str(e))
        self.command=c
        self.timing=(latency,timeout)
        self.phase='out' if c.direction=='out' else 'execute'
        if self.phase=='execute':self._execute()

    def write(self,data):
        if self.phase!='out':raise TransportError('not data-out phase')
        if type(data) is not bytes or not data or len(data)>self.command.length-len(self.payload):
            self._fault('invalid data-out segment')
        self.payload+=data
        if len(self.payload)==self.command.length:self._execute()

    def _execute(self):
        c=self.command
        try:
            r=self.scsi.execute(c.lun,c.cdb,direction=c.direction,length=c.length,
                                data=self.payload,latency=self.timing[0],timeout=self.timing[1])
        except ValueError:
            # SCSI preflight rejected the bounded host phase. This laboratory
            # policy reports phase error, not a complete BOT matrix model.
            self.payload=b''
            self.status=csw(c,c.length,2)
            self.phase='phase-error'
            return
        self.detail=r.detail
        if r.status is None:self._fault(r.detail)
        if r.status not in (GOOD,CHECK):self._fault('unknown SCSI result')
        self.payload=r.data
        self.status=csw(c,r.residual,int(r.status==CHECK))
        self.phase='in' if self.payload else 'status'

    def read(self,n):
        if self.phase!='in':raise TransportError('not data-in phase')
        if type(n) is not int or n<=0:raise ValueError('invalid read size')
        data,self.payload=self.payload[:n],self.payload[n:]
        if not self.payload:self.phase='status'
        return data

    def finish(self):
        if self.phase not in ('status','phase-error'):
            raise TransportError('status unavailable')
        result=self.status
        error=self.phase=='phase-error'
        self._clear()
        if error:self.phase='recovery'
        return result
