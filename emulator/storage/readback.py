"""Bounded original service response and experimental descriptor application.

No inferred completion token producer, hardware DMA trigger, interrupt ack or
queue teardown. A successful virtual ATA Result may be staged by the harness
only after the original readback prefix has produced a validated descriptor.
"""
from dataclasses import dataclass
from ..hardware.bus import Bus,integer
from .ata import Result
from .taskfile import F7,FD

@dataclass(frozen=True)
class ReadbackRoute:
    entry:int
    end:int
    status:int
    fields:int
    final_sfr:int
    mode:int
    staging:int

F7_RESPONSE=ReadbackRoute(0x7431,0x74d5,0xf761,0xf764,0xbb,0xeb29,0xd600)
FD_RESPONSE=ReadbackRoute(0x76d4,0x7778,0xfd21,0xfd24,0xab,0xec83,0xd800)

@dataclass(frozen=True)
class Descriptor:
    source:int
    destination:int
    length:int
    def __post_init__(self):
        for v in (self.source,self.destination,self.length):integer(v,65535)

def descriptor(cpu):
    s=cpu.state()['sfr']
    return Descriptor(s[0x7c]|s[0x7d]<<8,s[0x7e]|s[0x7f]<<8,
                      cpu.bus.values[0xfc84]|cpu.bus.values[0xfc85]<<8)

def readback(cpu,route,base):
    """Run the original prefix, validate the observed packet writes and stop
    before original queue cleanup. Status contents are explicit fixture inputs.
    """
    if route not in (F7_RESPONSE,FD_RESPONSE) or base not in (0xd200,0xd400):
        raise ValueError('unsupported explicit response route')
    if cpu.pc!=route.entry or cpu.profile!='flat' or type(cpu.bus) is not Bus or cpu.irq is not None or cpu.service_readback!=route.final_sfr:
        raise ValueError('explicit bounded response CPU required')
    if cpu.bus.pending or cpu.state()['iram'][0x1a:0x1c]!=base.to_bytes(2,'big'):
        raise ValueError('unexpected packet pointer or pending event')
    bus=cpu.bus
    packet=bytes(bus.values[base+i] for i in range(512))
    expected=bytearray(packet)
    expected[0x11]=bus.values[route.status]
    expected[0x14:0x1d]=bytes(bus.values[route.fields+i] for i in range(9))
    expected[0x1f]=cpu.state()['sfr'][route.final_sfr-128]
    mode=bus.values[route.mode]
    start=len(bus.trace)
    r=cpu.run(512,breakpoints=(route.end,))
    if r['stop']!='breakpoint' or cpu.pc!=route.end:
        raise RuntimeError(f'readback stopped: {r["last"]}')
    d=None
    writes=[(t[2],t[3]) for t in bus.trace[start:] if t[1]=='write' and t[4]=='ok']
    want=[(base+i,expected[i]) for i in (0x11,*range(0x14,0x1d),0x1f)]
    if mode==2:
        d=descriptor(cpu)
        if d!=Descriptor(route.staging+2*packet[14],base+32,2*packet[15]):
            raise RuntimeError('descriptor disagrees with original setup')
        want.extend(((0xfc84,d.length&255),(0xfc85,d.length>>8)))
    if writes!=want or bytes(bus.values[base+i] for i in range(512))!=expected:
        raise RuntimeError('original response mismatch')
    return d,r['steps']

def apply_payload(cpu,route,base,d,result):
    """Explicit experimental copy, not controller DMA. Refuse all failed ATA
    results and out-of-bounds descriptors before any byte is changed.
    """
    if route not in (F7_RESPONSE,FD_RESPONSE) or base not in (0xd200,0xd400):
        raise ValueError('unknown response route')
    if not isinstance(result,Result) or not result.ok or len(result.data)!=512:
        raise ValueError('successful single-sector ATA result required')
    if cpu.pc!=route.end or cpu.service_readback!=route.final_sfr or type(cpu.bus) is not Bus or cpu.irq is not None:
        raise ValueError('original response endpoint required')
    bus=cpu.bus
    if not isinstance(d,Descriptor) or bus.values[route.mode]!=2 or descriptor(cpu)!=d:
        raise ValueError('stale or absent original descriptor')
    if d.destination!=base+32 or d.length%2 or d.source%2 or not route.staging<=d.source<=route.staging+512:
        raise ValueError('unsupported descriptor shape')
    if cpu.state()['iram'][0x1a:0x1c]!=base.to_bytes(2,'big') or bus.values[route.status]!=result.status:
        raise ValueError('response context or ATA status mismatch')
    if d!=Descriptor(route.staging+2*bus.values[base+14],base+32,2*bus.values[base+15]):
        raise ValueError('descriptor no longer matches packet')
    offset=d.source-route.staging
    if d.length>512-offset or d.length>480:
        raise ValueError('descriptor crosses source or packet bounds')
    # Both staging and destination must be explicitly present, disjoint,
    # writable ordinary memory. No event may overwrite a register implicitly.
    addresses=tuple(range(route.staging,route.staging+512))+tuple(range(d.destination,d.destination+d.length))
    if len(set(addresses))!=len(addresses) or any(a not in bus.rules or bus.rules[a].write_mask!=255 for a in addresses):
        raise ValueError('payload buffers must be disjoint mapped writable bytes')
    changes=tuple((route.staging+i,v) for i,v in enumerate(result.data))+tuple((d.destination+i,v) for i,v in enumerate(result.data[offset:offset+d.length]))
    bus.inject(changes)
    return d.length
