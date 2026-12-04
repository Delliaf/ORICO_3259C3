"""Bounded experimental W2 A22A SPI-PIO model (Phase21 evidence).
Busy duration is measured in polling reads, NOT device time. No flash write,
SPI command decoding, 716D semantics, watchdog or physical device access.
"""
from dataclasses import dataclass
import hashlib
import json
from .bus import Bus,Region,BusState,BusFault,integer

FIFO=0x7140
INDEX=0x7141
CONTROL=0x714c
REPLY=0x7150

@dataclass(frozen=True)
class PioState(BusState):
    fifo:tuple
    indices:tuple
    phase:str
    remaining:int|None
    packet:tuple

class SpiPioBus(Bus):
    def __init__(self,*,busy_reads,reply):
        if busy_reads is not None:
            integer(busy_reads,1000000)
        if type(reply) is not bytes or len(reply)!=4:
            raise ValueError('explicit four-byte response required')
        super().__init__((
            Region(0x3478,0x347d,'W2 A22A local scratch candidate'),
            Region(FIFO,INDEX,'Phase21 candidate FIFO and index queue',readable=False),
            Region(CONTROL,CONTROL,'Phase21 candidate start/poll'),
            Region(REPLY,REPLY+3,'Phase21 candidate reply registers',write_mask=0),
        ))
        self.busy_reads=busy_reads
        self.reply=reply
        self.profile=hashlib.sha256(json.dumps([self.profile,busy_reads,reply.hex(),'pio-v1']).encode()).hexdigest()
        self.fifo=[]
        self.indices=[]
        self.phase='idle'
        self.remaining=0
        self.packet=()

    def _deny(self,operation,address,value,reason):
        self.trace.append((self.tick,operation,address,value,'denied'))
        raise BusFault(reason)

    def write(self,address,value):
        integer(address,65535);integer(value,255)
        if address in (FIFO,INDEX,CONTROL):
            if self.phase=='running':
                self._deny('write',address,value,'SPI transaction already busy')
            if address==FIFO:
                if len(self.fifo)>=4:
                    self._deny('write',address,value,'SPI FIFO shape unresolved')
                super().write(address,value)
                self.fifo.append(value)
                return
            if address==INDEX:
                if len(self.indices)>=4 or value!=len(self.indices):
                    self._deny('write',address,value,'SPI index shape unresolved')
                super().write(address,value)
                self.indices.append(value)
                return
            if value!=1 or len(self.fifo)!=4 or self.indices!=[0,1,2,3]:
                self._deny('write',address,value,'SPI start shape unresolved')
            super().write(address,value)
            self.packet=tuple(self.fifo)
            self.fifo.clear();self.indices.clear()
            self.phase='running';self.remaining=self.busy_reads
            return
        return super().write(address,value)

    def read(self,address):
        integer(address,65535)
        if address==CONTROL:
            if self.phase=='idle':
                self._deny('read',address,None,'SPI poll before start unresolved')
            if self.phase=='running':
                if self.remaining is None:
                    self.values[CONTROL]=1
                elif self.remaining>0:
                    self.values[CONTROL]=1
                    self.remaining-=1
                else:
                    self.values[CONTROL]=0
                    self.phase='ready'
                    for i,v in enumerate(self.reply):self.values[REPLY+i]=v
            return super().read(address)
        if REPLY<=address<REPLY+4 and self.phase!='ready':
            self._deny('read',address,None,'SPI readback before completion')
        return super().read(address)

    def schedule(self,*args,**kwargs):
        # No external events may overwrite the PIO state machine's registers.
        raise ValueError('SPI PIO external event semantics unresolved')

    def snapshot(self):
        s=super().snapshot()
        return PioState(s.profile,s.tick,s.values,s.pending,s.serial,s.trace,
                        tuple(self.fifo),tuple(self.indices),self.phase,self.remaining,self.packet)

    def validate(self,state):
        super().validate(state)
        if not isinstance(state,PioState) or state.pending or state.phase not in ('idle','running','ready'):
            raise ValueError('invalid PIO state')
        for seq in (state.fifo,state.indices,state.packet):
            if type(seq) is not tuple or len(seq)>4:
                raise ValueError('invalid PIO queue')
            for v in seq:integer(v,255)
        if state.indices!=tuple(range(len(state.indices))):
            raise ValueError('invalid PIO indices')
        if state.phase=='idle':
            if state.packet or state.remaining!=0:
                raise ValueError('invalid idle state')
        elif len(state.packet)!=4:
            raise ValueError('missing SPI packet')
        if state.phase=='running':
            if state.fifo or state.indices:
                raise ValueError('invalid running queues')
            if self.busy_reads is None:
                if state.remaining is not None:raise ValueError('invalid permanent busy state')
            else:integer(state.remaining,self.busy_reads)
        elif state.remaining!=0:
            raise ValueError('invalid completed poll count')

    def restore(self,state):
        super().restore(state)
        self.fifo=list(state.fifo);self.indices=list(state.indices)
        self.phase,self.remaining,self.packet=state.phase,state.remaining,state.packet
