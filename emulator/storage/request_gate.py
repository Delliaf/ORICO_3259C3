"""Bounded original W1b0 request integrity gate, not a physical CRC engine.

The supplied FCF8/FCFC/FE observations remain authoritative. Host CRC is an
optional independent preflight policy, not proof of target authentication.
"""
from ..hardware.bus import Bus
from .integrity import host_crc_candidate

ENTRY=0x6dc7
ACCEPT=0x6e0a
REJECT=0x6e1e
PUBLISHED=0x6e10
BASE=0xd400
CONFIG=0xe8d4

def host_packet_valid(packet):
    if type(packet) is not bytes or len(packet)!=512:
        raise ValueError('exact immutable 512-byte packet required')
    return host_crc_candidate(packet[:508])==packet[508:]

def gate(cpu,*,require_host_crc=False):
    """Observe actual eight retired SFR writes and original branch.
    Stop after E799 publication on accept, before unknown reject handling.
    No automatic ATA request or USB transfer.
    """
    if type(require_host_crc) is not bool or not cpu.service_gate or cpu.profile!='flat' or cpu.pc!=ENTRY or cpu.irq is not None or type(cpu.bus) is not Bus or cpu.bus.pending:
        raise ValueError('explicit isolated request gate fixture required')
    b=cpu.bus;st=cpu.state()
    if st['iram'][0x18:0x1a]!=CONFIG.to_bytes(2,'big'):
        raise ValueError('explicit config pointer required')
    required=tuple(range(BASE,BASE+512))+tuple(range(CONFIG,CONFIG+4))+(0xfc84,0xfc85,0xfcf7,0xfcf8,0xfcfc,0xe799)
    if any(a not in b.rules or not b.rules[a].readable for a in required):
        raise ValueError('incomplete gate map')
    if any(b.rules[a].write_mask!=255 for a in (0xfc84,0xfc85,0xfcf7,0xe799)) or b.values[0xe799]:
        raise ValueError('writable idle gate required')
    packet=bytes(b.values[BASE+i] for i in range(512))
    config=bytes(b.values[CONFIG+i] for i in range(4))
    if require_host_crc and not host_packet_valid(packet):
        return {'kind':'host-crc-rejected','steps':0,'hardware_validated':False}
    a,c,f=b.values[0xfcf8],b.values[0xfcfc],st['sfr'][0x7e]
    expected=not a and not c and bool(f)
    n=len(b.trace);f2=[];f3=[];mode=0
    for steps in range(128):
        if cpu.pc in (ACCEPT,REJECT):break
        r=cpu.step()
        if r['reason']!='ok':raise RuntimeError(f'gate stopped: {r}')
        if r['pc']==0x1f7a:
            assert r['opcode']==0xf5
            f2.append(cpu.state()['sfr'][0x72])
        elif r['pc'] in (0x1e06,0x1c0f):
            assert r['opcode']==0xf5
            f3.append(cpu.state()['sfr'][0x73])
        elif r['pc']==0x6dd0:
            assert r['opcode']==0x75
            mode+=1
    else:raise RuntimeError('gate budget exhausted')
    if cpu.pc!=(ACCEPT if expected else REJECT) or bytes(f2)!=packet[:4] or bytes(f3)!=config:
        raise RuntimeError('original gate stream or predicate mismatch')
    # Mode write is checked by final latch value and exact sequence of known
    # instruction PCs; no inference from the repeated F2/F3 last value alone.
    if mode!=1 or cpu.state()['sfr'][0x0f]!=3 or cpu.state()['sfr'][0x7c:0x7e]!=b'\x03\xd4':
        raise RuntimeError('gate pointer/mode mismatch')
    want=[(0xfc84,0),(0xfc85,2),(0xfcf7,0x40)]
    reads=list(range(BASE,BASE+4))+list(range(CONFIG,CONFIG+4))+[0xfcf8]+([] if a else [0xfcfc])
    if expected:
        r=cpu.run(4,breakpoints=(PUBLISHED,))
        if r['stop']!='breakpoint' or r['steps']!=3 or b.values[0xe799]!=1:
            raise RuntimeError('gate publication mismatch')
        steps+=3;want.append((0xe799,1))
    elif b.values[0xe799]!=0:
        raise RuntimeError('rejected request published')
    trace=b.trace[n:]
    if [t[2] for t in trace if t[1]=='read']!=reads or [(t[2],t[3]) for t in trace if t[1]=='write']!=want:
        raise RuntimeError('gate ordered bus accesses mismatch')
    if bytes(b.values[BASE+i] for i in range(512))!=packet:
        raise RuntimeError('gate changed packet')
    return {'kind':'accepted' if expected else 'rejected','steps':steps,'pc':cpu.pc,
            'f2':bytes(f2).hex(),'f3':bytes(f3).hex(),'hardware_validated':False}
