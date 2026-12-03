#!/usr/bin/env python3
"""Build and check isolated SDCC planner plus host transfer contract.
No vendor MMIO, no target firmware output. All generated executables temporary."""
import argparse,ctypes as ct,hashlib,itertools,json,pathlib,re,subprocess,tempfile
def run(args,cwd,stdin=None,timeout=60):
    r=subprocess.run(args,cwd=cwd,input=stdin,text=True,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,timeout=timeout)
    if r.returncode:raise RuntimeError(r.stdout)
    return r.stdout
def main(out):
    here=pathlib.Path(__file__).resolve().parent
    with tempfile.TemporaryDirectory() as td:
        d=pathlib.Path(td)
        flags=['sdcc','-mmcs51','--model-small','--std-c11','-I'+str(here)]
        logs=[run(flags+['-c',str(here/n),'-o',n.replace('.c','.rel')],td) for n in ('jm_pointer.c','pointer_probe.c')]
        run(['sdcc','-mmcs51','--model-small','--code-loc','0','--code-size','0x1000','--iram-size','0x100','-o','pointer_probe.ihx','pointer_probe.rel','jm_pointer.rel'],td)
        m=(d/'pointer_probe.map').read_text();mem=(d/'pointer_probe.mem').read_text()
        def sym(name):return int(re.search(r'^\s*(?:C:\s*)?([0-9A-Fa-f]+)\s+'+re.escape(name)+r'\s',m,re.M)[1],16)
        done,marker,cases=[sym(n) for n in ('_jm_done','_jm_marker','_jm_cases')]
        assert cases==marker+1
        sim=run(['ucsim_51','-t','C52','-c','-','pointer_probe.ihx'],td,f'break 0x{done:04x}\nrun\ndump iram 0x{marker:02x} 0x{cases+3:02x}\nquit\n')
        assert f'Stop at 0x{done:06x}' in sim and re.search(rf'^0x{marker:02x}\s+a5 00 10 00 00\b',sim,re.M),sim
        run(['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-pedantic','-shared','-fPIC',str(here/'jm_pointer.c'),'-o','libpointer.so'],td)
        lib=ct.CDLL(str(d/'libpointer.so'))
        R=ct.CFUNCTYPE(ct.c_int,ct.c_void_p,ct.c_uint8,ct.c_uint16,ct.POINTER(ct.c_uint8))
        W=ct.CFUNCTYPE(ct.c_int,ct.c_void_p,ct.c_uint8,ct.c_uint16,ct.c_uint8)
        fn=lib.jm_pointer_transfer
        fn.argtypes=[ct.c_uint8,ct.c_uint16,ct.c_uint16,ct.c_uint8,ct.POINTER(ct.c_uint8),ct.c_void_p,R,W];fn.restype=ct.c_uint8
        trace=[];failure=False
        @R
        def rd(_,space,addr,p):
            trace.append(('R',space,addr));p[0]=0x55;return int(failure)
        @W
        def wr(_,space,addr,v):
            trace.append(('W',space,addr,v));return int(failure)
        count=0
        for kind,writing,off,base in itertools.product(range(256),(0,1),(0,0x10,0x100,0xffff),(0x59f9,0xfff9)):
            trace.clear();v=ct.c_uint8(0x6a)
            rc=fn(kind,base,off,writing,ct.byref(v),None,rd,wr)
            a=(base+(off if writing else 0))&65535
            if kind==254:assert rc==1 and not trace and v.value==0x6a
            elif writing and kind not in (0,1):assert rc==2 and not trace and v.value==0x6a
            else:
                s=kind if kind<2 else 2
                if kind==0:a&=255
                assert rc==0 and trace==([('W',s,a,0x6a)] if writing else [('R',s,a)])
                assert v.value==(0x6a if writing else 0x55)
            count+=1
        neg=0;failure=True
        for kind,writing in ((0,0),(0,1),(1,0),(1,1),(255,0),(254,0),(254,1),(255,1)):
            trace.clear();v=ct.c_uint8(0x6a);rc=fn(kind,0xfff9,0x10,writing,ct.byref(v),None,rd,wr)
            assert v.value==0x6a
            if kind==254:assert rc==1 and not trace
            elif kind==255 and writing:assert rc==2 and not trace
            else:assert rc==4 and len(trace)==1
            neg+=1
        trace.clear();assert fn(1,0,0,0,None,None,rd,wr)==3 and not trace;neg+=1
        result={'native_cases':4096,'native_negative_cases':1,'native_marker':165,'host_cases':count,'host_negative_cases':neg,'native_code_bytes':int(re.search(r'ROM/EPROM/FLASH\s+0x[0-9a-f]+\s+0x[0-9a-f]+\s+(\d+)',mem,re.I)[1]),'stack_start':int(re.search(r'Stack starts at: 0x([0-9a-f]+)',mem,re.I)[1],16),'compiler':run(['sdcc','--version'],td).splitlines()[0],'warnings':sum(len(re.findall(r'warning\s+\d+',x)) for x in logs),'scope':'native pure planner, host callback transfer; no MMIO or original CPU ABI equivalence'}
    out.write_text(json.dumps(result,indent=2,sort_keys=True)+'\n');print(result)
if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('out',type=pathlib.Path);a=p.parse_args();main(a.out)
