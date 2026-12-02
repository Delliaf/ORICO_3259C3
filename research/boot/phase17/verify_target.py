#!/usr/bin/env python3
"""Isolated target compiler ABI probe; no vendor hardware or firmware output."""
import argparse, json, pathlib, re, subprocess, tempfile
def run(args,cwd,stdin=None):
    p=subprocess.run(args,cwd=cwd,input=stdin,text=True,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,timeout=60)
    if p.returncode: raise RuntimeError(p.stdout)
    return p.stdout
def main(root,out):
    root=root.resolve();out=out.resolve();out.mkdir(parents=True,exist_ok=True)
    p=root/'phase15/project';q=root/'phase16/project'
    with tempfile.TemporaryDirectory() as td:
        common=['sdcc','-mmcs51','--model-small','--std-c11','-DJM_TARGET_COMPILE_ONLY=1','-I'+str(p/'include')]
        version=run(['sdcc','--version'],td).splitlines()[0]
        logs={}
        for src, name, extra in [(p/'src/jm_models.c','jm_models',[]),(q/'src/jm_transport.c','jm_transport',['-I'+str(q/'include')]),(p/'target/abi_probe.c','abi_probe',[])]:
            logs[name]=run(common+extra+['-c',str(src),'-o',name+'.rel'],td)
        run(['sdas8051','-plosgff','abi_probe_asm.rel',str(p/'target/abi_probe.asm')],td)
        run(['sdcc','-mmcs51','--model-small','--code-loc','0x0000','--code-size','0x0800','--iram-size','0x100','-o','abi_probe.ihx','abi_probe.rel','abi_probe_asm.rel'],td)
        d=pathlib.Path(td)
        m=(d/'abi_probe.map').read_text()
        mem=(d/'abi_probe.mem').read_text()
        def symbol(name):
            return int(re.search(r'^\s*(?:C:\s*)?([0-9A-Fa-f]+)\s+'+re.escape(name)+r'\s',m,re.M)[1],16)
        mainpc=symbol('_main'); result=symbol('_jm_probe_result')
        # Pinned compiler: MOV DPTR,#12ff; LCALL; MOV direct,DPL; MOV direct,DPH; SJMP self.
        pc=mainpc+12
        asm=(d/'abi_probe.asm').read_text()
        assert re.search(r'mov\s+dptr,#0x12ff\s+lcall\s+_jm_probe_plus_one\s+mov\s+_jm_probe_result,dpl\s+mov\s+\(_jm_probe_result \+ 1\),dph',asm)
        sim=run(['ucsim_51','-t','C52','-c','-','abi_probe.ihx'],td,f'break 0x{pc:04x}\nrun\ndump iram 0x{result:02x} 0x{result+1:02x}\nquit\n')
        assert f'Stop at 0x{pc:06x}' in sim
        assert re.search(rf'^0x{result:02x}\s+00 13\b',sim,re.M),sim
        size=int(re.search(r'ROM/EPROM/FLASH\s+0x[0-9a-f]+\s+0x[0-9a-f]+\s+(\d+)',mem,re.I)[1])
        report={'compiler':version,'abi':'uint16_t first argument and return in DPTR, observed for this probe only','probe_code_bytes':size,'result_iram':result,'result_le':'0013','stop_pc':pc,'compiled_modules':['jm_models','jm_transport'],'warnings':{k:len(re.findall(r'warning\s+\d+',v)) for k,v in logs.items()},'scope':'isolated probe only; modules compiled but not linked; compile-only MOVX always returns success; no hardware'}
        (out/'target_probe.json').write_text(json.dumps(report,indent=2,sort_keys=True)+'\n')
        print(json.dumps(report,indent=2))
if __name__=='__main__':
    a=argparse.ArgumentParser();a.add_argument('root',type=pathlib.Path);a.add_argument('out',type=pathlib.Path);x=a.parse_args();main(x.root,x.out)
