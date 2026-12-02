"""Original response finalization with explicit FB stream, or host CRC hypothesis.

This is NOT an implementation of physical integrity MMIO. The native profile
exposes only the 8F=10 write latch and the FB read latch. The bounded adapter
feeds one byte at each observed original read PC; no unbounded FIFO or fake
success on a hardware request. Host CRC is a separately named hypothesis.
"""
from dataclasses import replace
from ..memory.codec import inner_checksum
from ..hardware.bus import Bus
from .service_queue import RETURN

START=0x8272
MODE=0x82b9
READ=0x82ca
END=0x8310

def host_crc_candidate(payload):
    """W01 Phase21 ARM request CRC; not proven W1 FB output."""
    if type(payload) is not bytes or len(payload)!=508:
        raise ValueError('exact 508-byte candidate payload required')
    return inner_checksum(payload).to_bytes(4,'little')

def finalize(cpu,base,*,stream=None,crc_hypothesis=False,return_pc=RETURN,stack_pointer=9):
    """Run original finalizer to its real RET. No host transport follows.

    Requires explicit synthetic caller frame and aligned packet. Unknown
    operations remain traps. Partial diagnostic state retained on divergence.
    """
    if type(crc_hypothesis) is not bool or (crc_hypothesis and stream is not None) or (not crc_hypothesis and (type(stream) is not bytes or len(stream)!=4)):
        raise ValueError('select exactly one explicit four-byte stream or CRC hypothesis')
    if base not in (0xd200,0xd400) or cpu.pc!=START or cpu.profile!='flat' or not cpu.service_integrity or cpu.irq is not None or type(cpu.bus) is not Bus or cpu.bus.pending:
        raise ValueError('explicit isolated integrity fixture required')
    if type(return_pc) is not int or not 0<=return_pc<=65535 or type(stack_pointer) is not int or not 2<=stack_pointer<=255:
        raise ValueError('invalid explicit caller frame')
    st=cpu.state()
    if st['iram'][0x1a:0x1c]!=base.to_bytes(2,'big') or st['sfr'][1]!=stack_pointer or st['iram'][stack_pointer-1:stack_pointer+1]!=return_pc.to_bytes(2,'little'):
        raise ValueError('explicit caller frame required')
    b=cpu.bus
    required=tuple(range(base,base+512))+tuple(range(0xe787,0xe792))+(0xe798,0xe799,0xe79a,0xe79b,0xe79d,0xfc84,0xfc85)
    if any(a not in b.rules or not b.rules[a].readable for a in required):
        raise ValueError('incomplete response map')
    possible_writes=tuple(range(base+496,base+512))+(0xe787,0xe798,0xe799,0xfc84,0xfc85)
    if any(b.rules[a].write_mask!=255 for a in possible_writes):
        raise ValueError('explicit writable response fields required')
    before=bytes(b.values[base+i] for i in range(512))
    state=b.values[0xe79d]
    e798,e799=b.values[0xe798],b.values[0xe799]
    trailer=bytes(b.values[a] for a in range(0xe788,0xe792))+bytes((b.values[0xe79b],b.values[0xe79a]))
    n=len(b.trace)
    r=cpu.run(512,breakpoints=(MODE,))
    if (r['stop'],r['steps'],cpu.pc)!=('breakpoint',368,MODE):
        raise RuntimeError(f'unexpected original prefix: {r["last"]}')
    prefix=before[:496]+trailer
    if bytes(b.values[base+i] for i in range(508))!=prefix or cpu.state()['sfr'][0x7c:0x7e]!=bytes((3,base>>8)) or (b.values[0xfc84],b.values[0xfc85])!=(252,1):
        raise RuntimeError('original prefix or pointer mismatch')
    if crc_hypothesis:stream=host_crc_candidate(prefix)
    r=cpu.step()
    if (r['reason'],r['opcode'],r['next_pc'],cpu.state()['sfr'][0x0f])!=('ok',0x75,0x82bc,0x10):
        raise RuntimeError(f'unexpected integrity mode write: {r}')
    used=0;steps=369
    for _ in range(128):
        if cpu.pc==return_pc:break
        if cpu.pc==READ:
            if used>=4:raise RuntimeError('FB stream exhausted')
            s=cpu.snapshot()
            regs=bytearray(s.sfr);regs[0x7b]=stream[used]
            cpu.restore(replace(s,sfr=bytes(regs)))
            used+=1
        pc=cpu.pc;r=cpu.step();steps+=1
        if r['reason']!='ok':raise RuntimeError(f'finalizer stopped: {r}')
        if pc==READ and (r['opcode'],r['next_pc'],cpu.state()['sfr'][0x60])!=(0xe5,0x82cc,stream[used-1]):
            raise RuntimeError('unexpected FB read')
    else:raise RuntimeError('response instruction budget exhausted')
    if used!=4 or cpu.pc!=return_pc or r['pc']!=END or r['opcode']!=0x22:
        raise RuntimeError('original finalizer did not return')
    final=cpu.state()
    if final['sfr'][1]!=stack_pointer-2 or final['iram'][0x14:0x16]!=b'\x99\xa2' or b.values[0xe787]!=0 or b.values[0xe798]!=(0 if state==2 else e798) or b.values[0xe799]!=(0 if state==1 else e799):
        raise RuntimeError('response lifecycle mismatch')
    if state==1:
        if final['sfr'][0x7c:0x80]!=bytes((0,base>>8,0,base>>8)) or (b.values[0xfc84],b.values[0xfc85])!=(3,2):
            raise RuntimeError('state1 pointer mismatch')
    elif final['sfr'][0x7c:0x7e]!=bytes((3,base>>8)) or final['sfr'][0x7e:0x80]!=st['sfr'][0x7e:0x80] or (b.values[0xfc84],b.values[0xfc85])!=(252,1):
        raise RuntimeError('other state pointer mismatch')
    if bytes(b.values[base+i] for i in range(512))!=prefix+stream:
        raise RuntimeError('final response mismatch')
    expected=[(base+496+i,v) for i,v in enumerate(trailer)]+[(0xfc84,252),(0xfc85,1)]
    expected.extend((base+508+i,v) for i,v in enumerate(stream))
    if state==1:expected.extend(((0xfc84,3),(0xfc85,2),(0xe799,0)))
    elif state==2:expected.append((0xe798,0))
    expected.append((0xe787,0))
    writes=[(t[2],t[3]) for t in b.trace[n:] if t[1]=='write' and t[4]=='ok']
    if writes!=expected:raise RuntimeError('original write sequence mismatch')
    return {'steps':steps,'state':state,'fb':stream.hex(),'writes':writes,
            'mode':'host-crc-hypothesis' if crc_hypothesis else 'explicit-fb-stream',
            'hardware_validated':False,'transport_complete':False}
