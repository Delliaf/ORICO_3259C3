"""Bounded original W1b0 main-loop execution.

Only the original root and node initializer prefixes are used. The main
loop selects the predecessor of IRAM2C:2D, loads its callback and pushes
its own return address. No callback address or stack frame is supplied by
the host at a loop turn. Unknown callbacks are diagnostic boundaries.
"""
from dataclasses import replace
from .service_queue import enter,RETURN,ring,word,cursor

LOOP=0x93c3
ROOT=0xe7d9
SERVICE=0xe792
ROOT_CALLBACK=0xada0
SERVICE_CALLBACK=0xabf1
TASK_NODES={0xea91:0xa747,0xec20:0xa4f5}

def initialize(cpu,task_node=None):
    """Run original root and service pointer initialization, then start loop.

    Not a cold boot: surrounding initialization and peripheral state are
    still explicit. The optional task node initializer is a bounded prefix.
    """
    if task_node not in (None,*TASK_NODES) or cpu.irq is not None or cpu.bus.pending or cpu.profile!='flat':
        raise ValueError('explicit isolated W1 loop fixture required')
    b=cpu.bus
    required=tuple(range(ROOT,ROOT+6))+tuple(range(SERVICE,SERVICE+6))
    if task_node is not None:required+=tuple(range(task_node,task_node+6))
    if any(a not in b.rules or not b.rules[a].readable or b.rules[a].write_mask!=255 for a in required):
        raise ValueError('complete explicit writable node map required')
    for start,steps in ((0xa5d4,23),(0xacd0,7)):
        enter(cpu,start)
        r=cpu.run(128,breakpoints=(RETURN,))
        if r['stop']!='breakpoint' or r['steps']!=steps or r['last']['opcode']!=0x22:
            raise RuntimeError(f'initializer stopped: {r}')
    if ring(cpu,(ROOT,SERVICE))!=(ROOT,) or word(b,ROOT)!=ROOT_CALLBACK or word(b,SERVICE)!=SERVICE_CALLBACK:
        raise RuntimeError('original root/node initialization mismatch')
    if task_node is not None:
        start=0x94d6 if task_node==0xea91 else 0x6c49
        end=start+10
        enter(cpu,start)
        r=cpu.run(16,breakpoints=(end,))
        if r['stop']!='breakpoint' or word(b,task_node)!=TASK_NODES[task_node]:
            raise RuntimeError(f'task node initializer prefix stopped: {r}')
    s=cpu.snapshot()
    regs=bytearray(s.sfr);regs[1]=7
    cpu.restore(replace(s,pc=LOOP,sfr=bytes(regs)))

def select(cpu,pool,*,stack_base=7):
    """Execute 25 original instructions to the selected node callback.

    The caller may inspect the computed target before executing any of its
    instructions. A target outside a known callback set is not guessed.
    """
    if type(stack_base) is not int or not 1<=stack_base<=253 or cpu.pc!=LOOP or cpu.state()['sfr'][1]!=stack_base or cpu.bus.pending:
        raise ValueError('original loop boundary required')
    before=ring(cpu,pool)
    b=cpu.bus
    old=before[0];node=before[-1];target=word(b,node)
    start=len(b.trace)
    r=cpu.step()
    if r['reason']!='ok':raise RuntimeError(f'loop start stopped: {r}')
    r=cpu.run(32,breakpoints=(target,))
    st=cpu.state()
    if r['stop']!='breakpoint' or r['steps']!=24 or r['last']['pc']!=0x93eb or r['last']['opcode']!=0x73 or cpu.pc!=target:
        raise RuntimeError(f'original loop selection stopped: {r}')
    if cursor(cpu)!=node or st['sfr'][1]!=stack_base+2 or st['iram'][stack_base+1:stack_base+3]!=LOOP.to_bytes(2,'little') or ring(cpu,pool)!=(node,)+before[:-1]:
        raise RuntimeError('original loop stack or cursor mismatch')
    reads=[t[2] for t in b.trace[start:] if t[1]=='read' and t[4]=='ok']
    if reads!=[old+2,old+3,node,node+1] or len(b.trace[start:])!=4:
        raise RuntimeError('original loop access sequence mismatch')
    return node,target

def return_to_loop(cpu,budget=512,*,stack_base=7):
    r=cpu.run(budget,breakpoints=(LOOP,))
    if r['stop']!='breakpoint' or r['last']['opcode']!=0x22 or cpu.state()['sfr'][1]!=stack_base:
        raise RuntimeError(f'original callback did not return: {r}')
    return r['steps']
