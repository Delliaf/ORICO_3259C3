"""Conditional vector-43 producer composed with original W2 foreground loop.
Synthetic B575 entry and explicit IRQ admission hypothesis; EA is required.
No physical delivery/enable mapping or hardware register semantics claimed.
"""
import argparse,ctypes as ct,itertools,json,subprocess,tempfile
from collections import Counter
from pathlib import Path
from emulator.tools.w2_loop_reference import load_inputs,INITIAL_ZERO,SITES,BASELINE,ARCHIVE,digest

EXTRA=frozenset((int(p,16),o,int(a,16)) for line in '''
7220 r 35b3
724b r 35b3
7288 r 7e26
72a1 r 346c
72a7 r 0002
7f66 r 7cff
7f70 r 7cfd
7f73 w 7cfd
7f7b w 7034
7faa r 346c
8675 r 7cfd
8678 w 7cfd
868c r 7cfd
868f w 7cfd
872c r 7ce0
872f r 7ce0
8735 w 7ce0
8739 r 7cd0
873d w 35b8
873e r 35b8
8745 w 35b2
874b r 7ce0
877d w 7ce0
8781 r 7cfc
91fb r 7054
91fe w 7054
9204 w 7c04
9208 r 4ac1
920d r 4ac2
9213 r 7058
9221 w 4ac1
aafb w 3f9e
aafb w 3f9f
aafb w 3fa0
c432 w 7ce1
c438 w 7e26
c43c r 7cdc
cd45 r 0017
cd48 w 0017
cd4f r 0017
cd52 w 0017
d111 r 6348
d114 w 6348
d54e w 346c
d5e5 w 7cdc
de71 w 701a
de73 w 701b
dec7 w 7018
'''.splitlines() if line for p,o,a in (line.split(),))
TURNS=16

def run(env,bank,psw,status,gate,payload,delay,admission,diag=True,omit=None):
    CPU,R,W,dll,codes=env
    c=CPU();c.pc=0xb575;c.code=codes[bank];c.code_size=len(codes[bank]);c.put(0x81,0x6f);c.push_pc(0x7c5c)
    c.put(0xd0,psw*8);c.put(0xa8,4);c.put(0x98,0x52)
    mem=dict.fromkeys(INITIAL_ZERO,0)
    mem.update({2:0,0x7054:0xfb,0x7058:0x54 if diag else 0,0x7cff:status,0x4ff9:0,
                0x7ce0:gate,0x7cd0:payload,0x7cfc:0,0x346c:0,0x6348:0,0x7cfd:0})
    if omit is not None:del mem[omit]
    trace=[];fault=[];site=0;steps=0;roots=[];calls=[];returns=[];pending=None;irq=None;irq_result='not-attempted';irq_trace=[];irq_count=0;changes=[];producer=[];clears=[];events=[];entered=False;skip_root=False
    @R
    def read(_,a,p):
        if (site,'r',a) not in SITES|EXTRA or a not in mem:fault.append((site,'r',a));return 1
        v=mem[a];trace.append((site,'r',a,v));p[0]=v;return 0
    @W
    def write(_,a,v):
        if (site,'w',a) not in SITES|EXTRA:fault.append((site,'w',a));return 1
        trace.append((site,'w',a,v));mem[a]=v
        if a==0x35b2 and v:producer.append((site,v))
        return 0
    c.xread=read;c.xwrite=write
    for _ in range(12000):
        if c.pc==0x7c5c and not entered:
            assert c.get(0x81)==0x6f;entered=True
        if c.pc==0x7c6f and not skip_root:
            assert entered and c.get(0x81)==0x6f and c.get(0x86)==0 and irq is None
            pair=(c.get(0x68)*256+c.get(0x69),c.get(0x6c)*256+c.get(0x6d))
            roots.append((*pair,c.get(0xa8),c.get(0x22)&1))
            n=len(roots)
            if n==TURNS+1:stop='turns';break
            if n==4:
                a=0x7e27 if diag else 0x7e10;old=10 if diag else 12
                assert mem[a]==old;mem[a]=0;events.append((n,a,old,0))
            if n==6:
                assert mem[0x35b2]==0 and pair==(0xd53f if diag else 0x4a29,0x7f5d)
                if not admission:irq_result='withheld'
                elif not c.get(0xa8)&0x80:irq_result='EA-denied'
                else:
                    assert c.get(0xa8)==0x84 and diag
                    # Explicit conditional vector admission, not physical enable proof.
                    # No data/callback/IRAM mutation except architectural frame push.
                    irq=(bytes(c.iram),bytes(c.sfr),len(trace));c.push_pc(c.pc);c.pc=0x43;irq_result='entered'
        skip_root=False
        if pending is not None and steps>=pending:
            assert c.get(0x98)==0x50;c.put(0x98,0x52);pending=None
        site=c.pc;oldbit=c.get(0x22)&1;rc=dll.w2_step(ct.byref(c))
        if rc==-6:
            assert irq is not None and site==0x87a3 and c.pc==0x7c6f and c.get(0x81)==0x6f
            ir,sr,n=irq;assert bytes(c.sfr)==sr
            assert bytes(c.iram[:0x70])==ir[:0x70] and bytes(c.iram[0x76:])==ir[0x76:]
            irq_trace=trace[n:];irq=None;irq_count+=1;irq_result='returned';skip_root=True
        elif rc:
            assert rc==-3 and fault and c.pc==site;stop='missing';break
        steps+=1
        if site in (0xdce1,0xdcf7):
            assert pending is None and c.get(0x98)==0x50;pending=steps+delay
        if oldbit and not(c.get(0x22)&1):clears.append(site)
        if site==0x5aeb:
            sp=c.get(0x81);ret=c.iram[sp]*256+c.iram[sp-1]
            assert sp==0x71 and ret in (0x7cdd,0x7ced)
            calls.append((ret,c.pc))
        if c.pc in (0x7cdd,0x7ced) and calls and len(calls)>len(returns):
            assert c.pc==calls[len(returns)][0] and c.get(0x81)==0x6f
            returns.append((site,c.pc))
    else:raise AssertionError('budget exhausted')
    positive=diag and admission and bool(gate&1) and payload==0
    if omit is None:
        assert stop=='turns' and len(calls)==len(returns)
        assert irq_count==int(diag and admission)
        if positive:
            assert producer==[(0x8745,1)] and clears==[0xde37]
            assert [r[:2] for r in roots[5:10]]==[(0xd53f,0x7f5d),(0xd53f,0xd883),(0xd53f,0xdf5c),(0xc428,0xdf5c),(0x721d,0xdf5c)]
            assert all(r[:2]==(0x721d,0xdf5c) for r in roots[9:]) and len(calls)==23
            assert mem[0x35b2]==0 and mem[0x346c]==0 and not(c.get(0x22)&1)
            assert (0x8745,'w',0x35b2,1) in irq_trace and (0xdd26,'w',0x35b2,0) in trace
        else:
            assert not producer and not clears and len(calls)==32
            assert roots[-1][:2]==(0xd53f if diag else 0x4a29,0x7f5d)
    else:assert stop=='missing' and fault==[(site,'r',omit)],(omit,stop,fault)
    if irq_count:
        expected=[(0x872c,'r',0x7ce0,gate)]
        if gate:
            expected.append((0x872f,'r',0x7ce0,gate))
            if gate&1:
                expected.extend(((0x8735,'w',0x7ce0,1),(0x8739,'r',0x7cd0,payload),(0x873d,'w',0x35b8,payload),(0x873e,'r',0x35b8,payload)))
                if not payload:expected.append((0x8745,'w',0x35b2,1))
            else:expected.append((0x874b,'r',0x7ce0,gate))
            expected.append((0x877d,'w',0x7ce0,0))
        expected.append((0x8781,'r',0x7cfc,0));assert irq_trace==expected
    return {'stop':stop,'pc':c.pc,'steps':steps,'turns':len(roots)-1,'calls':len(calls),'returns':len(returns),'irq':irq_result,'positive':positive and stop=='turns','producer':producer,'bit_clears':clears,'fault':fault,'roots':roots,'trace_sha256':digest(trace),'irq_sha256':digest(irq_trace),'state_sha256':digest([list(c.iram),list(c.sfr),sorted(mem.items()),c.pc,pending])},trace

def execute(backup,archive,root):
    env=load_inputs(backup,archive,root)
    cases=[(0,0x17,1,p,2,True,True,None) for p in range(256)]
    cases+=list(itertools.product(range(4),(0x15,0x16,0x17),(0,1,2,3),(0,1),(2,9),(True,False),(True,),(None,)))
    cases += [(b,0x17,1,0,2,True,False,None) for b in range(4)]
    controls=(0,0x17,1,0,2,True,True,None)
    cases += [controls[:-1]+(a,) for a in (0x7ce0,0x7cd0,0x7cfc,0x346c,0x6348)]
    rows=[]
    for bank in (0,1):
        good,tr=run(env,bank,*controls);group=[]
        for case in cases:
            row,trace=run(env,bank,*case)
            if case[-1] is not None:assert trace==tr[:len(trace)] and tr[len(trace)][:3]==tuple(row['fault'][0])
            group.append(row)
        rows.append(group)
    assert rows[0]==rows[1];flat=rows[0]+rows[1]
    return {'baseline_sha256':BASELINE,'reference_archive_sha256':ARCHIVE,'cases':len(flat),'outcomes':dict(Counter(r['stop'] for r in flat)),'irq_outcomes':dict(Counter(r['irq'] for r in flat)),'positive_sessions':sum(r['positive'] for r in flat),'complete_turns':sum(r['turns'] for r in flat if r['stop']=='turns'),'callback_returns_complete':sum(r['returns'] for r in flat if r['stop']=='turns'),'steps':sum(r['steps'] for r in flat),'matrix_sha256':digest(rows),'allowed_sites':len(SITES|EXTRA),'compiler':subprocess.check_output(['gcc','--version'],text=True).splitlines()[0],'hardware_validated':False,'scope':'conditional vector43 delivery into synthetic B575-origin foreground; original 35B2 producer and DE37 bit clear; no physical admission or native reset proof'}

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('backup',type=Path);p.add_argument('archive',type=Path);p.add_argument('--out',required=True,type=Path);a=p.parse_args()
    with tempfile.TemporaryDirectory() as td:r=execute(a.backup,a.archive,Path(td))
    with a.out.open('x') as f:json.dump(r,f,sort_keys=True,indent=2);f.write('\n')
    print(r)
if __name__=='__main__':main()
