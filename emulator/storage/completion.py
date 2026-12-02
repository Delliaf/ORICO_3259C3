"""Bounded W1 completion producer, discriminator and response prefix.

Only explicit observed branch conditions. No physical flag semantics, source
routing or hardware CRC calculation. The external result remains authoritative.
"""
from dataclasses import dataclass
from .service_queue import enter,RETURN
from .ata import Result
from ..hardware.bus import Bus

@dataclass(frozen=True)
class CompletionRoute:
    producer:int
    dispatcher:int
    token_offset:int
    pending:int
    success:int
    failure:int
    success_pc:int
    failure_pc:int
    registers:tuple
    selector:int

F7_COMPLETION=CompletionRoute(0xa7aa,0x73f4,0x54,0x89c3,0xada8,0xada9,0x7431,0x740a,
                              (0xf7cb,0xf7c3,0xf7ca),0x9b)
FD_COMPLETION=CompletionRoute(0xa430,0x76a6,0x41,0xabe1,0xadab,0xad99,0x76d4,0x76bc,
                              (0xfd38,0xfdcb,0xfdc3,0xfdca),0x96)

def token(cpu,route):
    return int.from_bytes(cpu.state()['iram'][route.token_offset:route.token_offset+2],'big')

def produce(cpu,route):
    if route not in (F7_COMPLETION,FD_COMPLETION) or type(cpu.bus) is not Bus or cpu.irq is not None or cpu.profile!='flat' or cpu.bus.pending:
        raise ValueError('explicit isolated completion fixture required')
    if token(cpu,route)!=route.pending:
        raise ValueError('completion producer requires pending marker')
    vals=tuple(cpu.bus.values[a] for a in route.registers)
    if route==FD_COMPLETION:
        early,cb,c3,ca=vals
    else:
        early=0;cb,c3,ca=vals
    expected=route.failure if early else route.pending if cb else route.success if c3 and not ca else route.failure
    n=len(cpu.bus.trace)
    enter(cpu,route.producer)
    r=cpu.run(128,breakpoints=(RETURN,))
    if r['stop']!='breakpoint' or r['last']['opcode']!=0x22 or token(cpu,route)!=expected:
        raise RuntimeError(f'completion producer mismatch: {r["last"]}')
    expected_reads=route.registers[:1] if early else route.registers[:(1 if route==F7_COMPLETION else 2)] if cb else route.registers[:-1] if not c3 else route.registers
    if tuple(t[2] for t in cpu.bus.trace[n:] if t[1]=='read')!=expected_reads or any(t[1]!='read' for t in cpu.bus.trace[n:]):
        raise RuntimeError('unexpected completion producer bus effect')
    return expected,r['steps']

def dispatch(cpu,route,base,result):
    """Run original discriminator. Do not select the branch by writing PC.
    A pending marker may return without completion even for a successful
    result. A conflicting marker/result must stop before any cleanup.
    """
    if route not in (F7_COMPLETION,FD_COMPLETION) or base not in (0xd200,0xd400) or not cpu.service_dispatch or cpu.irq is not None or type(cpu.bus) is not Bus or cpu.bus.pending:
        raise ValueError('explicit isolated dispatch profile required')
    t=token(cpu,route)
    if result is None:
        if t in (route.success,route.failure):
            raise ValueError('terminal marker requires an ATA result')
    elif not isinstance(result,Result):
        raise ValueError('actual virtual ATA result required')
    if result is not None and ((t==route.success and not result.ok) or (t==route.failure and result.ok)):
        raise ValueError('completion token contradicts ATA result')
    target=route.success_pc if t==route.success else route.failure_pc if t==route.failure else RETURN
    n=len(cpu.bus.trace)
    enter(cpu,route.dispatcher,packet=base)
    r=cpu.run(128,breakpoints=(route.success_pc,route.failure_pc,RETURN))
    if r['stop']!='breakpoint' or cpu.pc!=target or (target==RETURN and r['last']['opcode']!=0x22):
        raise RuntimeError(f'completion discriminator mismatch: {r["last"]}')
    if cpu.state()['sfr'][route.selector-128]!=cpu.bus.values[base+12]:
        raise RuntimeError('context latch mismatch')
    if any(t[1]!='read' for t in cpu.bus.trace[n:]):
        raise RuntimeError('unexpected dispatcher bus mutation')
    return target,r['steps']

def response_prefix(cpu,base):
    """Execute common 8272 up to strict SFR8F trap. No CRC generated."""
    if base not in (0xd200,0xd400) or cpu.pc!=0x8272 or cpu.service_readback not in (0xab,0xbb) or type(cpu.bus) is not Bus or cpu.bus.pending:
        raise ValueError('explicit response prefix required')
    b=cpu.bus
    expected=bytes(b.values[a] for a in range(0xe788,0xe792))+bytes((b.values[0xe79b],b.values[0xe79a]))
    before=bytes(b.values[base+i] for i in range(512))
    n=len(b.trace)
    r=cpu.run(512)
    f=r['last']
    if (r['stop'],r['steps'],f['pc'],f['address'],f['write'],f['reason'])!=('trap',368,0x82b9,0x8f,True,'unmodeled-sfr'):
        raise RuntimeError(f'unexpected response prefix boundary: {f}')
    if bytes(b.values[base+i] for i in range(512))!=before[:496]+expected+before[508:]:
        raise RuntimeError('response trailer mismatch')
    writes=[(t[2],t[3]) for t in b.trace[n:] if t[1]=='write']
    if writes!=[(base+496+i,v) for i,v in enumerate(expected)]+[(0xfc84,252),(0xfc85,1)]:
        raise RuntimeError('unexpected response prefix writes')
    if cpu.state()['sfr'][0x7c:0x7e]!=bytes((3,base>>8)):
        raise RuntimeError('response pointer mismatch')
    return r
