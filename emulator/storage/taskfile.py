"""Bounded original W1 taskfile capture and explicit virtual ATA decoding.

Only the observed service-copy prefixes are accepted. AA/BA retirement is a
candidate write-only opcode latch, NOT a proven physical SATA trigger.
The interleaved field layout and destination-to-port selection are explicit
hypotheses. A caller supplies outbound bytes; firmware DMA is not modeled.
"""
from dataclasses import dataclass
from ..hardware.bus import Bus,integer
from .ata import (Request,READ,READ_DMA,WRITE,WRITE_DMA,READ_EXT,READ_DMA_EXT,
                  WRITE_EXT,WRITE_DMA_EXT,WRITE_DMA_FUA_EXT,IDENTIFY,SMART,
                  FLUSH,FLUSH_EXT,SET_FEATURES,DSM)
from .scheduler import Scheduler
from .media import SECTOR,MAX_TRANSFER

@dataclass(frozen=True)
class CopyRoute:
    entry:int
    latch_pc:int
    end:int
    xdata:int
    sfr:int

F7=CopyRoute(0x6f61,0x6fed,0x6fef,0xf762,0xba)
FD=CopyRoute(0x74ef,0x757b,0x757d,0xfd22,0xaa)

@dataclass(frozen=True)
class CapturedTaskfile:
    route:CopyRoute
    fields:bytes
    opcode:int
    steps:int
    def __post_init__(self):
        if self.route not in (F7,FD) or type(self.fields) is not bytes or len(self.fields)!=11:
            raise ValueError('invalid taskfile capture')
        integer(self.opcode,255)
        integer(self.steps,512)

def capture(cpu,route,base):
    """Execute the actual prefix and require exact ordered accesses.
    No device operation is performed here. Unknown effects remain traps.
    """
    if route not in (F7,FD) or base not in (0xd200,0xd400):
        raise ValueError('unknown bounded copy route')
    if cpu.pc!=route.entry or cpu.profile!='flat' or type(cpu.bus) is not Bus or cpu.irq is not None or cpu.taskfile_latch!=route.sfr:
        raise ValueError('explicit bounded CPU configuration required')
    if cpu.bus.pending or cpu.state()['iram'][0x1a:0x1c]!=base.to_bytes(2,'big'):
        raise ValueError('unexpected packet pointer or pending event')
    start=len(cpu.bus.trace)
    for steps in range(1,513):
        r=cpu.step()
        if r['reason']!='ok':
            raise RuntimeError(f'copy stopped: {r}')
        if 'taskfile_write' in r:
            e=r['taskfile_write']
            if (r['pc'],r['next_pc'],r['opcode'],e['address'])!=(route.latch_pc,route.end,0xf5,route.sfr):
                raise RuntimeError('unexpected opcode latch access')
            trace=cpu.bus.trace[start:]
            if any(t[4]!='ok' or t[1] not in ('read','write') for t in trace):
                raise RuntimeError('unexpected bus event in copy')
            reads=[t for t in trace if t[1]=='read']
            writes=[t for t in trace if t[1]=='write']
            if [t[2] for t in reads]!=list(range(base+0x12,base+0x1d))+[base+0x1e]:
                raise RuntimeError('unexpected packet read sequence')
            if [t[2] for t in writes]!=list(range(route.xdata,route.xdata+11)):
                raise RuntimeError('unexpected taskfile write sequence')
            fields=bytes(t[3] for t in writes)
            if fields!=bytes(t[3] for t in reads[:-1]) or e['value']!=reads[-1][3]:
                raise RuntimeError('copy values disagree')
            if fields!=bytes(cpu.bus.values[route.xdata+i] for i in range(11)):
                raise RuntimeError('latched values disagree')
            return CapturedTaskfile(route,fields,e['value'],steps)
        if cpu.pc==route.end:
            raise RuntimeError('copy reached endpoint without latch')
    raise RuntimeError('copy instruction budget exhausted')

SMALL_READ=(READ,READ_DMA)
SMALL_WRITE=(WRITE,WRITE_DMA)
LARGE_READ=(READ_EXT,READ_DMA_EXT)
LARGE_WRITE=(WRITE_EXT,WRITE_DMA_EXT,WRITE_DMA_FUA_EXT)

def decode(task,*,data=b''):
    """Only explicit interleaved candidate layout, bounded supported subset.
    Rejected shapes are diagnostics, not ATA status fabricated by the bridge.
    """
    if not isinstance(task,CapturedTaskfile) or type(data) is not bytes:
        raise ValueError('capture and immutable payload required')
    f=task.fields;op=task.opcode;feature=f[0]|f[1]<<8
    count=f[2]|f[3]<<8
    lba=f[4]|f[6]<<8|f[8]<<16|f[5]<<24|f[7]<<32|f[9]<<40
    device=f[10]
    if op in (*SMALL_READ,*SMALL_WRITE):
        if device&0xf0!=0xe0 or feature or f[3] or f[5] or f[7] or f[9]:
            raise ValueError('unsupported LBA28 candidate shape')
        lba=(lba&0xffffff)|((device&15)<<24)
        n=count or 256
    elif op in (*LARGE_READ,*LARGE_WRITE):
        if device!=0x40 or feature:
            raise ValueError('unsupported LBA48 candidate shape')
        n=count or 65536
    elif op in (IDENTIFY,FLUSH,FLUSH_EXT):
        if feature or lba or count not in (0,1) or device not in (0x40,0xe0):
            raise ValueError('unsupported non-addressed candidate shape')
        n=0
    elif op==SMART:
        if feature!=0xd0 or lba!=0xc24f00 or count!=1 or device not in (0x40,0xe0):
            raise ValueError('only SMART READ DATA candidate supported')
        n=0
    elif op==SET_FEATURES:
        if feature not in (2,0x82) or lba or count not in (0,1) or device not in (0x40,0xe0):
            raise ValueError('unsupported cache feature shape')
        n=0
    elif op==DSM:
        if feature!=1 or lba or count!=1 or device!=0x40:
            raise ValueError('unsupported DSM candidate shape')
        n=1
    else:
        raise ValueError('unmodeled ATA opcode')
    if n>MAX_TRANSFER:
        raise ValueError('transfer exceeds model bound')
    if op in (*SMALL_WRITE,*LARGE_WRITE,DSM):
        if len(data)!=n*SECTOR:
            raise ValueError('explicit outbound payload required')
    elif data:
        raise ValueError('unexpected outbound payload')
    return Request(op,lba,count,feature,data)

def submit(scheduler,task,port,tag,*,data=b'',**timing):
    if not isinstance(scheduler,Scheduler):
        raise TypeError('Scheduler required')
    # The explicit port is deliberately not inferred from F7/FD or Device.
    return scheduler.submit(port,tag,decode(task,data=data),**timing)
