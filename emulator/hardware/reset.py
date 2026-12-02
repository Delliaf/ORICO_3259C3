"""Explicit experimental reset policies, not physical JMicron reset semantics."""
from dataclasses import dataclass, replace
from .bus import integer,BusState

@dataclass(frozen=True)
class ResetPolicy:
    name: str
    pc: int = 0
    preserve_iram: bool = False
    preserve_xdata: bool = False
    sfr_values: tuple = ()
    def __post_init__(self):
        if not isinstance(self.name,str) or not self.name:
            raise ValueError('reset policy name required')
        integer(self.pc,65535)
        if type(self.preserve_iram) is not bool or type(self.preserve_xdata) is not bool:
            raise ValueError('invalid retention policy')
        if type(self.sfr_values) is not tuple:
            raise ValueError('SFR values must be immutable')
        seen=set()
        for addr,value in self.sfr_values:
            integer(addr,255);integer(value,255)
            if addr<128 or addr in seen:
                raise ValueError('invalid reset SFR address')
            seen.add(addr)

COLD = ResetPolicy('synthetic-cold')
WARM = ResetPolicy('synthetic-warm',preserve_iram=True,preserve_xdata=True)

def reset_snapshot(cpu, policy):
    if not isinstance(policy,ResetPolicy):
        raise ValueError('explicit reset policy required')
    old=cpu.snapshot()
    regs=bytearray(128);regs[1]=7
    for a,v in policy.sfr_values:
        regs[a-128]=v
    # Match the CPU parity invariant.
    regs[0x50]=(regs[0x50]&0xfe)|(regs[0x60].bit_count()&1)
    bus=old.bus
    if bus is not None:
        if type(bus) is not BusState:
            raise ValueError('stateful peripheral reset policy unresolved')
        if not policy.preserve_xdata:
            values=tuple((a,cpu.bus.rules[a].reset) for a,_ in bus.values)
        else:
            values=bus.values
        bus=replace(bus,values=values,pending=(),trace=bus.trace+((bus.tick,'reset',None,None,policy.name),))
    irq=old.irq
    if irq is not None:
        irq=replace(irq,enabled=False,masked=(),pending=(),active=())
    return replace(old,pc=policy.pc,iram=old.iram if policy.preserve_iram else bytes(256),sfr=bytes(regs),bus=bus,irq=irq)
