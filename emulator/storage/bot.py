"""Offline bounded BOT reference over ScsiReference (no USB endpoint access).
USB-IF BOT rev1.0 sections 5–6; exact-phase subset, not all thirteen cases.
"""
from dataclasses import dataclass
from struct import unpack,pack
from .scsi import ScsiReference,ScsiState,PhaseMismatch,GOOD,CHECK
from .scheduler import MAX_TICK,bounded,SchedulerState
from .dma import DmaState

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

@dataclass(frozen=True)
class BotState:
    scsi:ScsiState
    phase:str
    command:Command|None
    payload:bytes
    status:bytes
    detail:str
    timing:tuple|None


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
        self.timing=None

    def _fault(self,reason):
        self.phase='recovery'
        self.command=None
        self.payload=self.status=b''
        self.detail=reason
        self.timing=None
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
        self._timing((latency,timeout),self.scsi.dma.scheduler.tick)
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
        except PhaseMismatch:
            # SCSI preflight rejected the bounded host phase. This laboratory
            # policy reports phase error, not a complete BOT matrix model.
            self.payload=b''
            self.status=csw(c,c.length,2)
            self.phase='phase-error'
            return
        except Exception:
            self.phase='recovery'
            self.command=None
            self.payload=self.status=b''
            self.timing=None
            self.detail='backend-error'
            raise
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
        if error:self.phase='recovery';self.detail='phase-error'
        return result


    @staticmethod
    def _timing(t,tick,*,check_remaining=True):
        if type(t) is not tuple or len(t)!=2:
            raise ValueError('invalid timing')
        limit=MAX_TICK-tick if check_remaining else MAX_TICK
        bounded(t[1],1,limit,'timeout')
        if t[0] is not None:bounded(t[0],1,limit,'latency')

    def snapshot(self):
        state=BotState(self.scsi.snapshot(),self.phase,self.command,self.payload,
                       self.status,self.detail,self.timing)
        self._validate(state)
        return state

    def _validate(self,state):
        if not isinstance(state,BotState) or not isinstance(state.scsi,ScsiState):
            raise ValueError('invalid BOT snapshot')
        if type(state.payload) is not bytes or type(state.status) is not bytes or type(state.detail) is not str:
            raise ValueError('invalid BOT payload/status')
        if state.phase in ('idle','recovery','clear-in','clear-out'):
            if state.command is not None or state.payload or state.status or state.timing is not None:
                raise ValueError('inactive transport has pending data')
            if state.phase!='recovery' and state.detail:
                raise ValueError('unexpected transport error')
            return
        c=state.command
        if not isinstance(c,Command):
            raise ValueError('missing command')
        bounded(c.tag,0,0xffffffff,'tag')
        bounded(c.lun,0,1,'LUN')
        bounded(c.length,0,self.limit,'length')
        if (type(c.cdb) is not bytes or not 1<=len(c.cdb)<=16 or
                c.direction not in (('in','out') if c.length else ('none',))):
            raise ValueError('invalid command')
        self._timing(state.timing,0,check_remaining=False)
        if state.phase=='out':
            d=state.scsi.dma
            if not isinstance(d,DmaState) or not isinstance(d.scheduler,SchedulerState):
                raise ValueError('invalid staged write DMA')
            self._timing(state.timing,bounded(d.scheduler.tick,0,MAX_TICK,'device tick'))
            if c.direction!='out' or not len(state.payload)<c.length or state.status or state.detail:
                raise ValueError('invalid staged write')
            return
        if state.phase not in ('in','status','phase-error') or len(state.status)!=13:
            raise ValueError('invalid BOT phase')
        sig,tag,residual,code=unpack('<4sIIB',state.status)
        if sig!=b'USBS' or tag!=c.tag or residual>c.length or code not in (0,1,2):
            raise ValueError('invalid CSW')
        if state.phase=='phase-error':
            if code!=2 or state.payload or residual!=c.length:
                raise ValueError('invalid phase error')
        elif code==2:
            raise ValueError('unexpected phase error')
        elif state.phase=='in':
            if c.direction!='in' or code!=0 or not 0<len(state.payload)<=c.length-residual:
                raise ValueError('invalid pending read')
        elif state.payload:
            raise ValueError('status retains data')

    def restore(self,state):
        self._validate(state)
        self.scsi.restore(state.scsi)
        self.phase,self.command,self.payload,self.status,self.detail,self.timing=(
            state.phase,state.command,state.payload,state.status,state.detail,state.timing)
