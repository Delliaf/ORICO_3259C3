"""Owner-local vector43/721D event-priority reference, synthetic entry only."""
import argparse, ctypes as ct, hashlib, itertools, json, subprocess, sys, tempfile, zipfile
from collections import Counter
from pathlib import Path
BASELINE='6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f'
ARCHIVE='1858c9636a20f107a8313d41a0ef2d89d6679f7aa39408e93c6211ecd02a3998'
FILES={'phase14/test_lift.py':'728d10983f925b9c2837cb33913d16796aedf42ff96604da47a4b0c1bbddad8d','phase14/w1_cpu.h':'658e1a8059d9a7d5f606248d734b44b5dcd719d5da7b54a36e37176d7e87aba2','phase15/w2_cpu.h':'1e4930d18b25b744143d3e84ba2f3fe4d2bcc65aabd3e416227ad300e9186e55','phase15/out/w2_lift_LOCAL.c':'449ae6201bf410cf23d4a6ededb790dd42b226457834a3faf4ad3f478364a463'}
def sha(x):return hashlib.sha256(x).hexdigest()
def digest(x):return sha(json.dumps(x,sort_keys=True,separators=(',',':')).encode())
def load(backup,archive,root):
    with zipfile.ZipFile(backup) as z:
        raw=[z.read(n) for n in z.namelist() if n.endswith(('orico_spi_1.bin','orico_spi_2.bin'))]
    if len(raw)!=2 or raw[0]!=raw[1] or len(raw[0])!=524288 or sha(raw[0])!=BASELINE:raise ValueError('baseline mismatch')
    if sha(archive.read_bytes())!=ARCHIVE:raise ValueError('archive mismatch')
    with zipfile.ZipFile(archive) as z:
        for p,h in FILES.items():
            b=z.read(p)
            if sha(b)!=h:raise ValueError('member mismatch')
            f=root/p;f.parent.mkdir(parents=True,exist_ok=True);f.write_bytes(b)
    sys.path.insert(0,str(root/'phase14'));from test_lift import CPU,R,W
    lib=root/'w2.so'
    subprocess.run(['gcc','-std=c11','-O0','-Wall','-Wextra','-Werror','-pedantic','-fPIC','-shared','-I'+str(root/'phase14'),'-I'+str(root/'phase15'),str(root/'phase15/out/w2_lift_LOCAL.c'),'-o',str(lib)],check=True)
    dll=ct.CDLL(str(lib));dll.w2_step.argtypes=[ct.POINTER(CPU)];dll.w2_step.restype=ct.c_int
    codes=[(ct.c_uint8*0xdf65).from_buffer_copy(raw[0][off:off+0xdf65]) for off in (0x10000,0x30000)]
    return CPU,R,W,dll,codes

def irq_oracle(gate,payload,pending,p2):
    r=lambda pc,a,v:(pc,'r',a,v)
    w=lambda pc,a,v:(pc,'w',a,v)
    out=[r(0x872c,0x7ce0,gate)]
    if gate:
        out.append(r(0x872f,0x7ce0,gate))
        if gate&1:
            out.extend((w(0x8735,0x7ce0,1),r(0x8739,0x7cd0,payload),w(0x873d,0x35b8,payload),r(0x873e,0x35b8,payload)))
            if payload==0:out.append(w(0x8745,0x35b2,1));p2=1
        else:
            out.append(r(0x874b,0x7ce0,gate))
            if gate&16:
                out.extend((w(0x8751,0x7ce0,16),r(0x8755,0x7cd4,payload),w(0x8759,0x35bc,payload),r(0x875a,0x35bc,payload)))
                flag=2 if payload&1 else 1
                out.append(r(0x8767 if flag==2 else 0x8761,0x35b3,pending));pending|=flag
                out.append(w(0x876a if flag==2 else 0x8764,0x35b3,pending))
                out.append(r(0x876e,0x35bc,payload))
                if not payload&2:out.append(r(0x8775,0x35b3,pending));pending|=4;out.append(w(0x8778,0x35b3,pending))
        out.append(w(0x877d,0x7ce0,0))
    out.append(r(0x8781,0x7cfc,0))
    return out,pending,p2

def consumer_oracle(pending):
    out=[(0x7220,'r',0x35b3,pending)]
    if not pending&1:out.append((0x724b,'r',0x35b3,pending))
    if pending&3:
        out.extend(((0xdd26,'w',0x35b2,0),(0xdd2a,'w',0x35b3,0)))
        if pending&1:out.append((0x7240,'w',0x7034,0));target=0xaa01
        else:out.append((0x726a,'r',0x346c,0));target=0x917e
    else:
        out.extend(((0x7288,'r',0x7e26,1),(0x72a1,'r',0x346c,0),(0x72a7,'r',2,0)));target=0x721d
    return out,target

def run(env,view,psw,ie,initial,events,delay,omit=None):
    CPU,R,W,dll,codes=env;c=CPU();c.pc=0x721d;c.code=codes[view];c.code_size=len(codes[view]);c.put(0x81,0x6f);c.push_pc(0x7cdd)
    c.put(0xd0,psw*8);c.put(0xa8,ie);c.put(0x98,0x52);c.put(0x68,0x72);c.put(0x69,0x1d)
    mem={0x35b2:0xa5,0x35b3:initial,0x7cfc:0,0x346c:0,0x7e26:1,2:0}
    trace=[];expected=[];fault=[];site=0;steps=0;tx=0;due=None;admitted=0;completed=0;denied=0;pending=initial;p2=0xa5
    @R
    def read(_,a,p):
        if a not in mem or a==omit or len(trace)>=len(expected) or expected[len(trace)]!=(site,'r',a,mem[a]):fault.append((site,a));return 1
        p[0]=mem[a];trace.append(expected[len(trace)]);return 0
    @W
    def write(_,a,v):
        if len(trace)>=len(expected) or expected[len(trace)]!=(site,'w',a,v):fault.append((site,a));return 1
        mem[a]=v;trace.append(expected[len(trace)]);return 0
    c.xread=read;c.xwrite=write
    def execute(stop,irq=False):
        nonlocal steps,site,tx,due
        for _ in range(512):
            if not irq and c.pc==stop:return 'return'
            if due is not None and steps>=due:c.put(0x98,0x52);due=None
            site=c.pc;rc=dll.w2_step(ct.byref(c))
            if rc==-6:
                assert irq and site==0x87a3 and c.pc==stop;steps+=1;return 'reti'
            if rc:
                assert rc==-3 and fault==[(site,omit)] and c.pc==site
                assert trace==expected[:len(trace)] and expected[len(trace)][:3]==(site,'r',omit)
                return 'missing'
            steps+=1
            if site==0xdce1:
                assert c.get(0x98)==0x50 and due is None;tx+=1;due=steps+delay if delay is not None else None
        assert not irq and delay is None and c.pc in (0xdcd9,0xdcdb);return 'wait'
    def row(outcome,target=None):
        return {'outcome':outcome,'target':target,'steps':steps,'admitted':admitted,'completed':completed,'denied':denied,'pending':pending,'tx':tx,'fault':fault,'trace':digest(trace),'state':digest([list(c.iram),list(c.sfr),sorted(mem.items()),c.pc])}
    for gate,payload in events:
        if not c.get(0xa8)&0x80:denied+=1;continue
        mem.update({0x7ce0:gate,0x7cd0:payload,0x7cd4:payload})
        expected_irq,pending,p2=irq_oracle(gate,payload,pending,p2);expected.extend(expected_irq)
        ir,sr=bytes(c.iram),bytes(c.sfr);c.push_pc(c.pc);c.pc=0x43;admitted+=1
        result=execute(0x721d,True)
        if result=='missing':return row(result)
        assert result=='reti' and c.get(0x81)==0x71 and bytes(c.sfr)==sr
        assert bytes(c.iram[:0x72])==ir[:0x72] and bytes(c.iram[0x78:])==ir[0x78:]
        assert trace==expected and mem[0x35b3]==pending and mem[0x35b2]==p2
        completed+=1
    tail,target=consumer_oracle(pending);expected.extend(tail)
    result=execute(0x7cdd)
    if result=='missing':return row(result)
    if result=='wait':
        assert trace==expected[:len(trace)]
        assert pending&3 and tx==1 and not any(t[0]==0xdd2a for t in trace);return row(result)
    assert result=='return' and trace==expected and c.get(0x81)==0x6f and c.get(0x86)==0
    assert c.get(0x68)*256+c.get(0x69)==target
    assert c.get(0xa8)==(ie&0x7f if pending&3 else ie)
    assert mem[0x35b3]==(0 if pending&3 else pending) and mem[0x35b2]==(0 if pending&3 else p2)
    assert tx==(3 if pending&3 else 0)
    return row(result,target)

def execute(backup,archive,root):
    env=load(backup,archive,root)
    cases=[(p%4,0x84,m,((16,p),),2,None) for p,m in itertools.product(range(256),range(8))]
    cases += [(g%4,0x84,m,((g,p),),9,None) for g,p,m in itertools.product(range(256),range(4),(0,3,4))]
    cases += [(b,ie,m,ev,2,None) for b,ie,m,ev in itertools.product(range(4),(4,0x84),range(8),((),((16,0),(16,1)),((16,1),(16,0)),((1,0),(16,3))))]
    cases += [(b,0x84,0,((16,0),),None,None) for b in range(4)]
    cases += [(0,0x84,0,((16,0),),2,a) for a in (0x7ce0,0x7cd4,0x35bc,0x35b3,0x7cfc)]
    cases += [(0,0x84,0,((16,1),),2,0x346c),(0,0x84,4,(),2,0x7e26),(0,0x84,4,(),2,2)]
    rows=[[run(env,v,*case) for case in cases] for v in (0,1)];assert rows[0]==rows[1];flat=rows[0]+rows[1]
    return {'baseline_sha256':BASELINE,'archive_sha256':ARCHIVE,'cases':len(flat),'outcomes':dict(Counter(r['outcome'] for r in flat)),'targets':dict(Counter('%04X'%r['target'] for r in flat if r['target'] is not None)),'irq_admissions':sum(r['admitted'] for r in flat),'irq_returns':sum(r['completed'] for r in flat),'EA_denials':sum(r['denied'] for r in flat),'combined_pending_returns':sum(r['outcome']=='return' and r['pending']&3==3 for r in flat),'steps':sum(r['steps'] for r in flat),'matrix_sha256':digest(rows),'compiler':subprocess.check_output(['gcc','--version'],text=True).splitlines()[0],'hardware_validated':False,'scope':'synthetic 721D callback and conditional vector43; ordinary byte storage; no native reset or physical event loss proof'}
def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('backup',type=Path);p.add_argument('archive',type=Path);p.add_argument('--out',required=True,type=Path);a=p.parse_args()
    with tempfile.TemporaryDirectory() as td:r=execute(a.backup,a.archive,Path(td))
    with a.out.open('x') as f:json.dump(r,f,sort_keys=True,indent=2);f.write('\n')
    print(r)
if __name__=='__main__':main()
