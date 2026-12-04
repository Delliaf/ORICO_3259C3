#!/usr/bin/env python3
"""Compare static allocation and execution of the existing synthetic C52 fixture.

No original input, image output or claim of placement in a device.
"""
import argparse, json, os, re, subprocess, tempfile
from pathlib import Path
import w2_connected_fixture as f
import build as base

def execute(sources,toolroot):
    toolroot=toolroot.resolve()
    sdcc=toolroot/'bin/sdcc'
    lib=toolroot/'share/sdcc'
    env={**os.environ,'PATH':str(toolroot/'bin')+os.pathsep+os.environ.get('PATH',''),'SDCC_HOME':str(toolroot)}
    def run(args,cwd):
        return subprocess.run([str(x) for x in args],cwd=cwd,env=env,capture_output=True,text=True,timeout=60)
    with tempfile.TemporaryDirectory(prefix='w08-c52-allocation-') as name:
        root=Path(name)
        rows={}
        for model in ('small','large'):
            work=root/model;work.mkdir()
            names=['fixture.c',*f.PINS]
            (work/'fixture.c').write_bytes(f.FIXTURE.read_bytes())
            for n,pin in f.PINS.items():
                data=(sources/n).read_bytes()
                f.require(f.blob(data)==pin,'source pin mismatch')
                (work/n).write_bytes(data)
            flags=['-mmcs51','--model-'+model,'--std-c11','--opt-code-size','--nostdinc',
                   '-I'+str(lib/'include/mcs51'),'-I'+str(lib/'include')]
            for n in names:
                r=run([sdcc,*flags,'-c',n],work)
                f.require(r.returncode==0,'individual compile failed: '+n)
            r=run([sdcc,*flags,'--nostdlib','-L'+str(lib/('lib/'+model)),
                   '-lmcs51','-llibsdcc','-llibint','-lliblong','--code-loc','0x0100','--code-size','0x6000',
                   '--iram-size','0x100','--xram-loc','0xe100','--xram-size','0x1f00',
                   '-o','fixture.ihx',*[Path(n).with_suffix('.rel') for n in names]],work)
            row={'individual_compile_count':len(names),'link_exit_code':r.returncode,'stack_auto':False,
                 'executed':False}
            if r.returncode==0:
                mem=base.parse_ihx((work/'fixture.ihx').read_text())
                row.update(code_bytes=len(mem),code_span=max(mem)-min(mem)+1,
                           link_map_summary=[l.strip() for l in (work/'fixture.mem').read_text().splitlines()
                                             if 'Stack starts' in l or 'ROM/EPROM' in l or 'EXTERNAL RAM' in l])
                # Same synthetic fixture and already observed independent host trace.
                sim=toolroot/'bin/ucsim_51'
                done=base.symbol((work/'fixture.map').read_text(),'_probe_done')
                commands=f'break 0x{done:04x}\nrun\ndump xram 0xe000 0xe003\ndump xram 0x8000 0x9dff\nstate\nquit\n'
                p=subprocess.run([str(sim),'-t','C52','-R','1','-b','-q','-c','-',str(work/'fixture.ihx')],
                                 cwd=work,env=env,input=commands,capture_output=True,text=True,timeout=240)
                f.require(p.returncode==0 and f'Stop at 0x{done:06x}' in p.stdout,'simulation did not finish')
                result=f.dump(p.stdout,0xe000,4)
                size=result[2]|(result[3]<<8)
                f.require(result[:2]==bytes((0xa5,8)) and size==1920*4,'static fixture result mismatch')
                trace=f.dump(p.stdout,0x8000,size)
                digest=f.sha(trace)
                f.require(digest=='d4a9034c67e7a4645782b06a5baeb23ea30fdbc96acab01355ff506b99020392',
                          'static trace differs from recorded host reference')
                row.update(executed=True,cases=8,ordered_events=1920,trace_sha256=digest)

            else:
                row['link_diagnostic']=[l.strip() for l in (r.stdout+'\n'+r.stderr).splitlines()
                                        if re.search(r'error|could not|insufficient|unable',l,re.I)]
                f.require(bool(row['link_diagnostic']),'unclassified link failure')
            rows[model]=row
        return {'schema':1,'kind':'synthetic-static-allocation-comparison','source_blobs':f.PINS,
                'fixture_sha256':f.sha(f.FIXTURE.read_bytes()),'models':rows,
                'scope':'static allocation compile/link and synthetic C52 execution; not a target memory map',
                'original_input_used':False,'target_placement_proven':False,'hardware_validated':False,
                'image_exported':False,'release_approved':False}
if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('sources',type=Path);p.add_argument('toolroot',type=Path);a=p.parse_args()
    print(json.dumps(execute(a.sources,a.toolroot),sort_keys=True,indent=2))
