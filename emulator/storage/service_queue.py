"""Bounded original W1b0 circular-list operations.

Addresses and layout are observed for these two helpers. No physical queue
initialization, asynchronous access or command-completion source inferred.
The caller explicitly supplies the allowed node pool and a persistent cursor.
"""
from dataclasses import replace
from .taskfile import F7,FD
from ..hardware.bus import Bus,integer

INSERT=0x97d7
REMOVE=0x9483
RETURN=0xe000
NODES=(0xea91,0xec20)

def word(bus,a):
    return bus.values[a]<<8|bus.values[a+1]

def cursor(cpu):
    return int.from_bytes(cpu.state()['iram'][0x2c:0x2e],'big')

def ring(cpu,pool):
    """Validate a nonempty ring and reciprocal links without CPU bus effects."""
    if type(cpu.bus) is not Bus or type(pool) is not tuple or not pool:
        raise ValueError('explicit node pool required')
    addresses=[]
    for n in pool:
        integer(n,65530);addresses.extend(range(n,n+6))
    if len(set(addresses))!=len(addresses) or any(a not in cpu.bus.rules or
            not cpu.bus.rules[a].readable or cpu.bus.rules[a].write_mask!=255 for a in addresses):
        raise ValueError('node pool must be disjoint mapped writable bytes')
    start=cursor(cpu);nodes=[];n=start
    while n not in nodes:
        if n not in pool:raise ValueError('link outside node pool')
        nodes.append(n);n=word(cpu.bus,n+4)
    if n!=start:raise ValueError('cycle excludes cursor')
    for i,n in enumerate(nodes):
        if word(cpu.bus,n+2)!=nodes[i-1]:
            raise ValueError('nonreciprocal list links')
    return tuple(nodes)

def enter(cpu,pc,*,node=None,packet=None,token=None):
    """Synthetic caller frame; does not execute or assert a physical call."""
    s=cpu.snapshot()
    ram=bytearray(s.iram);regs=bytearray(s.sfr)
    # Isolated fixture uses a reserved stack slot. Preserve other IRAM/SFR.
    ram[8:10]=RETURN.to_bytes(2,'little');regs[1]=9
    if node is not None:
        off=0x4c if pc==INSERT else 0x48
        ram[off:off+2]=node.to_bytes(2,'big')
    if packet is not None:ram[0x1a:0x1c]=packet.to_bytes(2,'big')
    if token is not None:
        off,value=token;ram[off:off+2]=value.to_bytes(2,'big')
    cpu.restore(replace(s,pc=pc,iram=bytes(ram),sfr=bytes(regs)))

def mutate(cpu,pool,node,insert):
    """Execute original helper and verify independent ordered-ring oracle.
    Reject duplicate insert, absent remove and last-node removal before CPU
    mutation; the last-node policy is a lab guard, not silicon behavior.
    """
    if type(insert) is not bool or type(cpu.bus) is not Bus or cpu.profile!='flat' or cpu.irq is not None or cpu.bus.pending:
        raise ValueError('isolated flat queue session required')
    before=ring(cpu,pool)
    if node not in pool or (node in before)==insert or (not insert and len(before)==1):
        raise ValueError('invalid queue mutation')
    if insert:expected=before[:1]+(node,)+before[1:]
    else:expected=tuple(n for n in before if n!=node)
    snap=cpu.snapshot()
    enter(cpu,INSERT if insert else REMOVE,node=node)
    r=cpu.run(512,breakpoints=(RETURN,))
    if r['stop']!='breakpoint' or r['last']['opcode']!=0x22 or ring(cpu,pool)!=expected:
        raise RuntimeError(f'original queue mutation mismatch: {r["last"]}')
    if cpu.state()['sfr'][1]!=7:
        raise RuntimeError('caller stack not restored')
    allowed=set()
    if insert:
        allowed.update(range(node+2,node+6))
        allowed.update(range(before[0]+4,before[0]+6))
        nxt=before[1%len(before)]
        allowed.update(range(nxt+2,nxt+4))
    else:
        i=before.index(node);prev=before[i-1];nxt=before[(i+1)%len(before)]
        allowed.update(range(prev+4,prev+6));allowed.update(range(nxt+2,nxt+4))
    writes=[t for t in cpu.bus.trace[len(snap.bus.trace):] if t[1]=='write']
    if any(t[2] not in allowed or t[4]!='ok' for t in writes):
        raise RuntimeError('unexpected queue write')
    if any(cpu.bus.values[a]!=v for a,v in snap.bus.values if a not in allowed):
        raise RuntimeError('queue mutation modified unrelated bytes')
    return r['steps']
