#!/usr/bin/env python3
"""Native SDCC/uCsim test for the independent pure SATA status mapper.
Optional Ghidra disassembly/decompilation of own synthetic fixture only.
No physical MMIO, no proprietary image, no output of target firmware.
"""
import argparse,json,pathlib,re,subprocess,tempfile
def run(args,cwd,stdin=None,timeout=90):
    p=subprocess.run(args,cwd=cwd,input=stdin,text=True,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,timeout=timeout)
    if p.returncode:raise RuntimeError(p.stdout)
    return p.stdout
def main(root,out,ghidra):
    root=root.resolve();out=out.resolve();out.mkdir(parents=True,exist_ok=True)
    p=root/'phase15/project';q=root/'phase16/project';r=root/'phase17/project'
    with tempfile.TemporaryDirectory() as td:
        d=pathlib.Path(td)
        flags=['sdcc','-mmcs51','--model-small','--std-c11','-DJM_TARGET_COMPILE_ONLY=1']+['-I'+str(z/'include') for z in (p,q,r)]
        logs={}
        for src,name in [(r/'src/jm_status_code.c','jm_status_code'),(r/'target/status_probe.c','status_probe'),(r/'src/jm_lifecycle.c','jm_lifecycle')]:
            logs[name]=run(flags+['-c',str(src),'-o',name+'.rel'],td)
        run(['sdcc','-mmcs51','--model-small','--code-loc','0x0000','--code-size','0x0800','--iram-size','0x100','-o','status_probe.ihx','status_probe.rel','jm_status_code.rel'],td)
        m=(d/'status_probe.map').read_text();mem=(d/'status_probe.mem').read_text()
        def sym(name):
            return int(re.search(r'^\s*(?:C:\s*)?([0-9A-Fa-f]+)\s+'+re.escape(name)+r'\s',m,re.M)[1],16)
        done,marker,cases,entry,p2,p3=[sym(n) for n in ('_jm_probe_done','_jm_probe_marker','_jm_probe_cases','_jm_w2_status_code','_jm_w2_status_code_PARM_2','_jm_w2_status_code_PARM_3')]
        assert cases==marker+1
        sim=run(['ucsim_51','-t','C52','-c','-','status_probe.ihx'],td,f'break 0x{done:04x}\nrun\ndump iram 0x{marker:02x} 0x{cases+3:02x}\nquit\n')
        assert f'Stop at 0x{done:06x}' in sim
        assert re.search(rf'^0x{marker:02x}\s+a5 00 00 02 00\b',sim,re.M),sim
        asm=(d/'jm_status_code.asm').read_text().split('_jm_w2_status_code:',1)[1]
        assert re.search(r'mov\s+a,dpl',asm) and re.search(r'mov\s+a,_jm_w2_status_code_PARM_2',asm) and re.search(r'mov\s+a,_jm_w2_status_code_PARM_3',asm) and re.search(r'mov\s+dpl,',asm)
        report={'compiler':run(['sdcc','--version'],td).splitlines()[0],'target_cases':131072,'marker':165,'function_pc':entry,'stop_pc':done,'parameter_2_iram':p2,'parameter_3_iram':p3,'stack_start':int(re.search(r'Stack starts at: 0x([0-9a-f]+)',mem,re.I)[1],16),'probe_code_bytes':int(re.search(r'ROM/EPROM/FLASH\s+0x[0-9a-f]+\s+0x[0-9a-f]+\s+(\d+)',mem,re.I)[1]),'warnings':{k:len(re.findall(r'warning\s+\d+',v)) for k,v in logs.items()},'abi':'first byte argument and return DPL, subsequent args static IRAM in model-small; not original ABI','ghidra':'NOT RUN','scope':'pure mapper only executed, lifecycle compile only; no physical MMIO or durability'}
        if ghidra:
            run(['objcopy','-I','ihex','-O','binary','status_probe.ihx','status_probe_SYNTHETIC.bin'],td)
            (d/'ghidra-project').mkdir()
            g=run([str(ghidra.resolve()),str(d/'ghidra-project'),'W01Probe','-import',str(d/'status_probe_SYNTHETIC.bin'),'-loader','BinaryLoader','-processor','8051:BE:16:default','-scriptPath',str(root/'phase17'),'-postScript','W01TargetProbe.java',f'{entry:04X}','-deleteProject'],td,timeout=120)
            count=int(re.search(r'W01_GHIDRA_PASS instructions=(\d+)',g)[1])
            report['ghidra']={'instruction_count':count,'default_signature_void_single_byte':bool(re.search(r'void\s+\w+\(byte\s+param_1\)',g)),'scope':'synthetic SDCC fixture; default Ghidra signature is not authoritative'}
        (out/'native_status_tests.json').write_text(json.dumps(report,indent=2,sort_keys=True)+'\n')
        print(json.dumps(report,indent=2,sort_keys=True))
if __name__=='__main__':
    a=argparse.ArgumentParser();a.add_argument('root',type=pathlib.Path);a.add_argument('out',type=pathlib.Path);a.add_argument('--ghidra',type=pathlib.Path);x=a.parse_args();main(x.root,x.out,x.ghidra)
