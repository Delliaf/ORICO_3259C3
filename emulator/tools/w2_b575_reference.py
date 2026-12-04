"""Owner-local independent Phase16 C reference B575 matrix; synthetic entry.
No device access; only sanitized counts and hashes are emitted.
"""
import argparse,ctypes as ct,hashlib,itertools,json,subprocess,tempfile,zipfile,sys
from pathlib import Path
BASELINE='6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f'
ARCHIVE='1858c9636a20f107a8313d41a0ef2d89d6679f7aa39408e93c6211ecd02a3998'
FILES={'phase14/test_lift.py':'728d10983f925b9c2837cb33913d16796aedf42ff96604da47a4b0c1bbddad8d','phase14/w1_cpu.h':'658e1a8059d9a7d5f606248d734b44b5dcd719d5da7b54a36e37176d7e87aba2','phase15/w2_cpu.h':'1e4930d18b25b744143d3e84ba2f3fe4d2bcc65aabd3e416227ad300e9186e55','phase15/out/w2_lift_LOCAL.c':'449ae6201bf410cf23d4a6ededb790dd42b226457834a3faf4ad3f478364a463'}
def sha(x):return hashlib.sha256(x).hexdigest()
def digest(x):return sha(json.dumps(x,sort_keys=True,separators=(',',':')).encode())
def execute(backup,archive,root):
    with zipfile.ZipFile(backup) as z:
        raws=[z.read(n) for n in z.namelist() if n.endswith(('orico_spi_1.bin','orico_spi_2.bin'))]
        if len(raws)!=2 or raws[0]!=raws[1] or len(raws[0])!=524288 or sha(raws[0])!=BASELINE:raise ValueError('baseline mismatch')
    if sha(archive.read_bytes())!=ARCHIVE:raise ValueError('reference archive mismatch')
    with zipfile.ZipFile(archive) as z:
        for p,h in FILES.items():
            b=z.read(p)
            if sha(b)!=h:raise ValueError('reference member mismatch')
            dest=root/p;dest.parent.mkdir(parents=True,exist_ok=True);dest.write_bytes(b)
    sys.path.insert(0,str(root/'phase14'));from test_lift import CPU,R,W
    lib=root/'w2.so'
    subprocess.run(['gcc','-std=c11','-O0','-Wall','-Wextra','-Werror','-pedantic','-fPIC','-shared','-I'+str(root/'phase14'),'-I'+str(root/'phase15'),str(root/'phase15/out/w2_lift_LOCAL.c'),'-o',str(lib)],check=True)
    dll=ct.CDLL(str(lib));dll.w2_step.argtypes=[ct.POINTER(CPU)];dll.w2_step.restype=ct.c_int
    codes=[(ct.c_uint8*0xdf65).from_buffer_copy(raws[0][off:off+0xdf65]) for off in (0x10000,0x30000)]
    def run(bank,status,psw_bank,delay,entry_ti,initial):
        c=CPU();c.pc=0xb575;c.code=codes[bank];c.code_size=len(codes[bank]);c.put(0x81,0x6f);c.push_pc(0x7c5c)
        c.put(0xd0,psw_bank*8);c.put(0x98,0x50|(2 if entry_ti else 0));c.put(0xa8,4)
        mem={0x3515:initial};trace=[];tx=[];completions=[];pending=None;steps=0;returns=[]
        if status is not None:mem[0x7cff]=status
        @R
        def read(_,a,p):
            if a!=0x7cff or a not in mem:trace.append(('denied-read',a));return 1
            trace.append(('read',a,mem[a]));p[0]=mem[a];return 0
        @W
        def write(_,a,v):
            if (a,v)!=(0x3515,1):trace.append(('denied-write',a,v));return 1
            trace.append(('write',a,v));mem[a]=v;return 0
        c.xread=read;c.xwrite=write
        for _ in range(512):
            if c.pc==0x7c5c:stop='return';break
            if pending is not None and steps>=pending:
                assert c.get(0x98)==0x50;c.put(0x98,0x52);completions.append(steps);pending=None
            pc=c.pc;rc=dll.w2_step(ct.byref(c))
            if rc:
                assert rc==-3 and pc==c.pc==0xb582 and status is None;stop='missing-status';break
            steps+=1
            if pc in (0xdcf7,0xdce1):
                assert c.get(0x98)==0x50 and pending is None
                tx.append((pc,steps,c.get(0x99)))
                if delay is not None:pending=steps+delay
            if pc in (0xdcf9,0xdce3,0xb5af,0xb5a9):returns.append((pc,c.pc))
        else:stop='wait'
        if not entry_ti:
            assert stop=='wait' and not tx and not trace and c.pc in (0xdcef,0xdcf1)
        elif delay is None:
            assert stop=='wait' and len(tx)==1 and not trace and c.pc in (0xdcd9,0xdcdb)
        elif status is None:
            assert stop=='missing-status' and len(tx)==2 and trace==[('denied-read',0x7cff)]
        else:
            k=status&3;assert stop=='return' and c.get(0x81)==0x6f and c.get(0x86)==0 and c.get(0xa8)==4
            assert [v for _,_,v in tx]==[0x35,0x36,(0x33,0x31,0x32,0x35)[k]]
            assert trace==[('read',0x7cff,status)]+([('write',0x3515,1)] if k==3 else [])
            assert mem[0x3515]==(1 if k==3 else initial)
            assert returns[-1]==(0xb5a9 if k==3 else 0xb5af,0x7c5c)
        return (status,psw_bank,delay,entry_ti,initial,stop,c.pc,steps,len(tx),len(completions),mem[0x3515],digest([trace,tx,returns]))
    # All status bytes, four PSW register banks, two initial RAM values,
    # two instruction delays; two logical W2 views must agree.
    positive=list(itertools.product(range(256),range(4),(2,9),(True,),(0,0xA5)))
    controls=[(None,b,2,True,0) for b in range(4)]+[(s,b,None,True,0) for s in range(4) for b in range(4)]+[(s,b,2,False,0) for s in range(4) for b in range(4)]
    cases=positive+controls;rows=[]
    for bank in (0,1):rows.append([run(bank,*case) for case in cases])
    assert rows[0]==rows[1]
    from collections import Counter
    counts=Counter(r[5] for row in rows for r in row)
    return {'baseline_sha256':BASELINE,'reference_archive_sha256':ARCHIVE,'reference_source_sha256':FILES['phase15/out/w2_lift_LOCAL.c'],'cases':2*len(cases),'outcomes':dict(counts),'steps':sum(r[7] for row in rows for r in row),'matrix_sha256':digest(rows),'compiler':subprocess.check_output(['gcc','--version'],text=True).splitlines()[0],'hardware_validated':False,'scope':'independent Phase16 lifted C B575 synthetic caller, explicit 7CFF and UART TI; no reset-origin native or physical proof'}
def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('backup',type=Path);p.add_argument('archive',type=Path);p.add_argument('--out',required=True,type=Path);a=p.parse_args()
    with tempfile.TemporaryDirectory() as td:r=execute(a.backup,a.archive,Path(td))
    with a.out.open('x') as f:json.dump(r,f,sort_keys=True,indent=2);f.write('\n')
    print(json.dumps(r,sort_keys=True))
if __name__=='__main__':main()
