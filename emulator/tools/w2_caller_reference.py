"""Independent owner-local Phase16 caller-prefix reference; synthetic entry.
Stops at first actual computed callback or explicit missing observation.
"""
import argparse,ctypes as ct,hashlib,itertools,json,subprocess,tempfile,zipfile,sys
from pathlib import Path
from emulator.tools.w2_b575_reference import BASELINE,ARCHIVE,FILES,sha,digest

PREFIX=tuple((0xd69b+2*i,'w',0x3424+i,0) for i in range(6))+((0xad5a,'w',0x3513,0),(0xad5e,'w',0x3450,0),(0xad62,'w',0x34a0,0))+tuple(t for i in range(3) for t in ((0xad71,'w',0x3510+i,0),(0xad7e,'w',0x350d+i,0)))+((0xad8a,'w',0x7cdd,0),(0xdd46,'w',0x3422,0),(0xdd48,'w',0x3423,0),(0x7c66,'w',0x4ac1,0),(0x7c68,'w',0x4ac2,0),(0x7c6e,'w',0x7e25,20))

def contract(readback,x2,x54,x58,seen,delay):
    out=list(PREFIX)
    if not readback:return out,(0x7c72,0x7e25),None
    out.append((0x7c72,'r',0x7e25,20))
    if x2 is None:return out,(0x7c7e,2),None
    out.append((0x7c7e,'r',2,x2))
    if x2&16:return out,None,0xc6ac
    if x54 is None:return out,(0x7c85,0x7054),None
    out.extend(((0x7c85,'r',0x7054,x54),(0x7c88,'w',0x7054,x54|16),(0x7c8e,'w',0x7c04,68)))
    if x58 is None:return out,(0x7c92,0x7058),None
    out.append((0x7c92,'r',0x7058,x58))
    if not (x58&16) or seen:return out,None,0xc6ac
    if delay is None:return out,None,None
    out.extend(((0xdd46,'w',0x3422,0),(0xdd48,'w',0x3423,0),(0xdca8,'w',0x3422,0xc6),(0xdcab,'w',0x3423,0xac)))
    return out,None,0xdb06

def execute(backup,archive,root):
    with zipfile.ZipFile(backup) as z:
        raws=[z.read(n) for n in z.namelist() if n.endswith(('orico_spi_1.bin','orico_spi_2.bin'))]
        if len(raws)!=2 or raws[0]!=raws[1] or len(raws[0])!=524288 or sha(raws[0])!=BASELINE:raise ValueError('baseline mismatch')
    if sha(archive.read_bytes())!=ARCHIVE:raise ValueError('archive mismatch')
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
    def run(bank,psw,readback,x2,x54,x58,seen,delay):
        wanted,missing,target=contract(readback,x2,x54,x58,seen,delay)
        c=CPU();c.pc=0x7c5c;c.code=codes[bank];c.code_size=len(codes[bank]);c.put(0x81,0x6f);c.put(0xd0,psw*8)
        c.put(0xa8,4);c.put(0x98,0x52);c.put(0x20,128 if seen else 0);c.put(0x22,32);c.put(0x2f,255)
        for a in (0x34,0x45,0x68,0x69,0x6c,0x6d):c.put(a,0xa5)
        mem={a:0xa5 for _,op,a,_ in PREFIX if op=='w'}
        for a,v in ((2,x2),(0x7054,x54),(0x7058,x58)):
            if v is not None:mem[a]=v
        trace=[];fault=[];site=0;steps=0;pending=None;tx=0;root_seen=False
        @R
        def read(_,a,p):
            if len(trace)>=len(wanted) or wanted[len(trace)][:3]!=(site,'r',a) or a not in mem or mem[a]!=wanted[len(trace)][3]:
                fault.append((site,a));return 1
            v=mem[a];p[0]=v;trace.append((site,'r',a,v));return 0
        @W
        def write(_,a,v):
            t=(site,'w',a,v)
            if len(trace)>=len(wanted) or t!=wanted[len(trace)]:fault.append((site,a));return 1
            trace.append(t);mem[a]=v;return 0
        c.xread=read;c.xwrite=write
        for _ in range(512):
            if c.pc==0x7c6f and not root_seen:
                root_seen=True
                assert steps==119 and trace==list(PREFIX) and c.get(0x81)==0x6f
                assert (c.get(0x68),c.get(0x69),c.get(0x6c),c.get(0x6d))==(0xc6,0xac,0x86,0x18)
                assert c.get(0x34)==c.get(0x45)==0 and c.get(0x22)==1 and c.get(0x2f)==0x60
            if pending is not None and steps>=pending:
                assert c.get(0x98)==0x50;c.put(0x98,0x52);pending=None
            site=c.pc;rc=dll.w2_step(ct.byref(c))
            if rc:
                assert rc==-3 and fault==[missing] and c.pc==missing[0];stop='missing';break
            steps+=1
            if site==0xdce1:
                assert c.get(0x98)==0x50 and pending is None;tx+=1
                if delay is not None:pending=steps+delay
            if site==0x5aeb:
                assert c.pc==target and c.get(0x81)==0x71 and c.iram[0x70]==0xdd and c.iram[0x71]==0x7c
                assert c.get(0x86)==0 and c.get(0xa8)==4;stop='callback';break
        else:stop='wait'
        assert root_seen and trace==wanted
        if missing is not None:assert stop=='missing'
        elif target is None:assert stop=='wait' and tx==1 and c.pc in (0xdcd9,0xdcdb)
        else:
            assert stop=='callback' and tx==(7 if target==0xdb06 else 0), (psw,x2,x54,x58,seen,delay,stop,tx,target)
            assert (c.get(0x68)*256+c.get(0x69))==target
            assert (c.get(0x6c)*256+c.get(0x6d))==0x8618
        return (psw,readback,x2,x54,x58,seen,delay,stop,c.pc,steps,tx,digest(trace))
    cases=[(psw,True,x2,0xfb,x58,seen,2) for psw,x2,x58,seen in itertools.product(range(4),range(256),(0,16),(False,True))]
    for psw in range(4):
        cases.extend(((psw,False,None,None,None,False,2),(psw,True,None,None,None,False,2),
                      (psw,True,0,None,None,False,2),(psw,True,0,0xfb,None,False,2),
                      (psw,True,0,0xfb,16,False,None),(psw,True,0,0,16,False,9),
                      (psw,True,0,255,255,True,2)))
    rows=[[run(b,*case) for case in cases] for b in (0,1)];assert rows[0]==rows[1]
    from collections import Counter
    counts=Counter(r[7] for row in rows for r in row);targets=Counter(f'{r[8]:04X}' for row in rows for r in row if r[7]=='callback')
    return {'baseline_sha256':BASELINE,'reference_archive_sha256':ARCHIVE,'cases':2*len(cases),'outcomes':dict(counts),'callback_targets':dict(targets),'steps':sum(r[9] for row in rows for r in row),'matrix_sha256':digest(rows),'compiler':subprocess.check_output(['gcc','--version'],text=True).splitlines()[0],'hardware_validated':False,'scope':'independent synthetic caller 7C5C to first actual computed callback; no full loop/native reset proof'}
def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('backup',type=Path);p.add_argument('archive',type=Path);p.add_argument('--out',required=True,type=Path);a=p.parse_args()
    with tempfile.TemporaryDirectory() as td:r=execute(a.backup,a.archive,Path(td))
    with a.out.open('x') as f:json.dump(r,f,sort_keys=True,indent=2);f.write('\n')
    print(json.dumps(r,sort_keys=True))
if __name__=='__main__':main()
