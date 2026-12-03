#!/usr/bin/env python3
"""Bounded original W2 admission and timeout tests; owner-local only.
Phase16 C lift and Phase10 opcode VM, not native or physical execution.
"""
import argparse, ctypes as C, hashlib, itertools, json, pathlib, subprocess, sys, tempfile, zipfile
BASE='6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f'
ZIP='81c287b77dfb050ee8c3ea184bc5c863466ef1245a30c0f3fc4c08531e87c311'
LIFT='449ae6201bf410cf23d4a6ededb790dd42b226457834a3faf4ad3f478364a463'
VMHASH='814ff9bf97790a4d59a6b0d961480fb1e86f9b7c89acb8a20df93ce772f94c3e'
def req(ok,msg):
    if not ok: raise AssertionError(msg)
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('backup',type=pathlib.Path);p.add_argument('root',type=pathlib.Path);a=p.parse_args()
    root=a.root.resolve();req(sha(a.backup)==ZIP,'backup ZIP')
    with zipfile.ZipFile(a.backup) as z:
        raw=[z.read(n) for n in z.namelist() if n.endswith(('orico_spi_1.bin','orico_spi_2.bin'))]
    req(len(raw)==2 and raw[0]==raw[1] and hashlib.sha256(raw[0]).hexdigest()==BASE,'SPI baseline')
    code=[raw[0][i:i+0xdf65] for i in (0x10000,0x30000)];req(code[0]==code[1],'W2')
    lift=root/'phase15/out/w2_lift_LOCAL.c';req(sha(lift)==LIFT,'lift');req(sha(root/'phase10/vm_w1.py')==VMHASH,'VM')
    for sub in ('phase10','phase14'):sys.path.insert(0,str(root/sub))
    from vm_w1 import VM
    from test_lift import CPU,R,W,TraceList
    counts={};steps=reads=writes=0
    with tempfile.TemporaryDirectory(prefix='w05-admission-') as td:
        lib=pathlib.Path(td)/'ref.so';subprocess.run(['gcc','-std=c11','-O0','-Wall','-Wextra','-Werror','-fPIC','-shared','-I'+str(root/'phase14'),'-I'+str(root/'phase15'),str(lift),'-o',str(lib)],check=True)
        ref=C.CDLL(str(lib));ref.w2_step.argtypes=[C.POINTER(CPU)];ref.w2_step.restype=C.c_int
        def pair(bank,rb,ctx,bits,mem,regs=None):
            c=CPU();buf=(C.c_uint8*len(code[bank])).from_buffer_copy(code[bank]);c.code=buf;c.code_size=len(buf);c.put(0x81,0x6f);c.put(0xd0,rb*8)
            d={0xd0:rb*8,0x40:ctx,0x43:ctx,0x41:5,0x42:0,0x45:1,0x54:0x7b,0x55:0x0d,0x6c:0xb9,0x6d:0x07,0x48:0x40,0x49:0,**(regs or {})}
            for k,v in d.items():c.put(k,v)
            for bit,val in bits.items():
                k=0x20+bit//8;c.put(k,(c.get(k)&~(1<<(bit%8)))|(val<<(bit%8)))
            m=dict(mem);tr=[];vt=[];bad=[];allowed=set(mem)
            @R
            def rd(_,addr,out):
                if addr not in allowed:bad.append(('r',addr));return 1
                out[0]=m[addr];tr.append(('R',addr));return 0
            @W
            def wr(_,addr,val):
                if addr not in allowed:bad.append(('w',addr));return 1
                m[addr]=val;tr.append(('W',(addr,val)));return 0
            c.xread=rd;c.xwrite=wr
            v=VM(code[bank],mem,d,bits);v.reads=TraceList('R',vt);v.writes=TraceList('W',vt)
            def run(entry,stop=None):
                nonlocal steps,reads,writes
                sp=c.get(0x81);c.pc=entry;c.push_pc(0xffff);end=0xffff if stop is None else stop
                tr.clear();vt.clear()
                for _ in range(4000):
                    if c.pc==end:break
                    pc=c.pc;rc=ref.w2_step(C.byref(c));req(rc==0,('lift',hex(pc),rc,bad));steps+=1
                else:raise AssertionError(('budget',hex(c.pc)))
                r=v.run(entry,stop=stop);req(r[0]==('ret' if stop is None else 'stop'),r)
                req(tr==vt and m==v.x and not bad,('bus mismatch',hex(entry),tr,vt,bad));reads+=sum(x[0]=='R' for x in tr);writes+=sum(x[0]=='W' for x in tr)
                if stop is None:req(c.get(0x81)==sp,'SP')
                for k in (0x40,0x41,0x42,0x43,0x45,0x46,0x54,0x55,0x6c,0x6d):req(c.get(k)==v.get(k),('direct',k))
                for k in (0x02,0x0f,0x10,0x14,0x16,0x18,0x19):req(((c.get(0x20+k//8)>>(k%8))&1)==v.bit(k),('bit',k))
            def observe(addr,value):m[addr]=v.x[addr]=value
            return c,m,run,observe,tr
        def count(k):counts[k]=counts.get(k,0)+1
        for bank,rb,ctx,first,mode,cdb,timer,aux in itertools.product(range(2),range(4),range(2),(0,1),(0x40,0x80),(0x28,0x2a),(0,1),(0,1)):
            mem={0x35df:cdb,0x35e0:0,0x7e21:0xa5,0x3488:0,0x3489:0,0x348a:0x55,0x3424:0x5c,0x3425:0xcb,0x342a:0x12,0x342b:0x34,0x3513:ctx^1,0x6387:1,0x3456:0,0x3508:0}
            c,m,run,observe,tr=pair(bank,rb,ctx,{0x0f:first,0x10:1,0x18:1,0x16:aux},mem,{0x48:mode})
            run(0x7b0d);req((c.get(0x54),c.get(0x55))==(0x9e,0x11),'waiting continuation');req(m[0x7e21]==(0x64 if first else 0x50),'initial deadline');req((c.get(0x6c),c.get(0x6d))==(0xb9,7),'admin callback')
            req([e for e in tr if e[0]=='W']==[('W',(0x7e21,0x64 if first else 0x50))],'admission writes')
            observe(0x7e21,timer);run(0x9e11)
            req((c.get(0x6c),c.get(0x6d))==(0xb9,7) and c.get(0x45)==1 and (m[0x3424],m[0x3425])==(0x5c,0xcb) and m[0x3513]==ctx^1 and m[0x6387]==1,'admin retained')
            if timer:
                req((c.get(0x54),c.get(0x55))==(0x9e,0x11) and tr==[('R',0x7e21)] and not c.get(0x42),'wait');count('busy_wait')
            else:
                req((c.get(0x54),c.get(0x55))==(0xdf,0x45) and c.get(0x42)==1 and m[0x3488+ctx]==0x0b and m[0x3488+(ctx^1)]==0,'timeout error')
                req((m[0x342a],m[0x342b])==((0,0) if aux else (0x12,0x34)),'aux callback')
                run(0xdf45);req(c.get(0x42)==1 and m[0x3488+ctx]==0x0b and m[0x348a]==0x55 and (c.get(0x54),c.get(0x55))==(0xdf,0x5e),'error retained')
                req(c.get(0x45)==1 and (c.get(0x6c),c.get(0x6d))==(0xb9,7) and (m[0x3424],m[0x3425])==(0x5c,0xcb),'admin after error retirement');count('busy_timeout_local_error')
        for bank,rb,ctx,first in itertools.product(range(2),range(4),range(2),(0,1)):
            mem={0x35df:0x28,0x35e0:0,0x7e21:0xa5}
            c,m,run,observe,tr=pair(bank,rb,ctx,{0x0f:first,0x10:0,0x18:1},mem)
            run(0x7b0d,0x7b2b if first else 0x7b6e);req(m[0x7e21]==0xa5 and not any(e[0]=='W' for e in tr),'idle boundary');count('idle_admission_prefix')
        # A separate, already-scheduled lower-level callback has a different
        # local readiness gate. Stop before any command preparation.
        for bank,rb,ctx,mode,busy,ready in itertools.product(range(2),range(4),range(2),(0,1),(0,1),(0,1)):
            mem={0x50e5:ready,0x6b:ready<<7}
            c,m,run,observe,tr=pair(bank,rb,ctx,{0x00:mode,0x10:busy},mem)
            run(0x7ff5,0x7ffd if ready else 0x8089);req(tr==[('R',0x50e5 if mode else 0x6b)],'lower readiness gate');count('lower_gate_ready' if ready else 'lower_gate_wait')
    print(json.dumps({'baseline_sha256':BASE,'cases':counts,'total_cases':sum(counts.values()),'lift_steps':steps,'ordered_reads':reads,'ordered_writes':writes,'scope':'bounded original dual engine local entries, explicit events; no native, ingress, hardware or host delivery proof','new_firmware_edits':0,'hardware_validated':False,'release_approved':False},indent=2,sort_keys=True))
if __name__=='__main__':main()
