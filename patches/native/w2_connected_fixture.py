#!/usr/bin/env python3
"""Joint semantic C fixture: exact W01 source pins, host and standard C52 only."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import build as base

PINS={
    'jm_w2_foreground24.c':'09b62c06a119bda9b7c3682829680be9ea329016',
    'jm_w2_status24.c':'67da625465dc6a0dc9e539abe9a8b4d6479dde99',
    'jm_w2_status_wait24.c':'2d55b1cae3e5213444875fbfd4375f56089e1dad',
}
FIXTURE=Path(__file__).with_name('w2_connected_fixture.c')
def require(ok,msg):
    if not ok: raise ValueError(msg)
def blob(data):
    return hashlib.sha1(b'blob '+str(len(data)).encode()+b'\0'+data).hexdigest()
def sha(data):
    return hashlib.sha256(data).hexdigest()
def dump(log,start,size):
    data={}
    for line in log.splitlines():
        m=re.match(r'^0x([0-9a-fA-F]+)\s+(.*)',line)
        if not m:continue
        pos=int(m[1],16)
        if not start<=pos<start+size:continue
        for word in m[2].split():
            if not re.fullmatch(r'[0-9a-fA-F]{2}',word) or pos>=start+size:break
            data[pos]=int(word,16);pos+=1
    require(set(data)==set(range(start,start+size)),'incomplete simulator dump')
    return bytes(data[i] for i in range(start,start+size))
def execute(sources,toolroot):
    sources=sources.resolve();toolroot=toolroot.resolve()
    rows={}
    for name,pin in PINS.items():
        p=sources/name
        require(p.is_file() and p.stat().st_size<=65536,'missing or oversized source')
        d=p.read_bytes()
        require(blob(d)==pin,'W01 source pin mismatch: '+name);rows[name]=d
    fixture=FIXTURE.read_bytes()
    sdcc=toolroot/'bin/sdcc';sim=toolroot/'bin/ucsim_51';lib=toolroot/'share/sdcc'
    env={**os.environ,'PATH':str(toolroot/'bin')+os.pathsep+os.environ.get('PATH',''),'SDCC_HOME':str(toolroot)}
    def run(args,cwd,stdin=None,expect=0):
        c=subprocess.run([str(x) for x in args],cwd=cwd,env=env,input=stdin,capture_output=True,timeout=240)
        require(c.returncode==expect,Path(str(args[0])).name+' exit '+str(c.returncode)+' '+c.stderr.decode(errors='replace')[-1000:])
        return c
    with tempfile.TemporaryDirectory(prefix='w08-w2-connected-') as name:
        td=Path(name)
        for n,d in rows.items():(td/n).write_bytes(d)
        (td/'fixture.c').write_bytes(fixture)
        names=['fixture.c',*PINS]
        cc=run([sdcc,'--version'],td).stdout.decode().splitlines()[0]
        ver=run([sim,'-v'],td).stdout.decode().strip()
        require('4.5.0 #15242' in cc and '0.8.15' in ver,'wrong target tools')
        host_version=run(['gcc','--version'],td).stdout.decode().splitlines()[0]
        host=[]
        for opt in ('-O0','-O2'):
            run(['gcc','-std=c11',opt,'-Wall','-Wextra','-Werror','-fsanitize=undefined','-fno-sanitize-recover=all',*names,'-o','host'],td)
            r=run([td/'host'],td)
            require(not r.stderr and 0<len(r.stdout)<=0x6000 and len(r.stdout)%4==0,'host fixture trace')
            host.append(r.stdout)
        require(host[0]==host[1],'host compiler traces differ')
        reference=host[0]
        events=[(reference[i],reference[i+1]|(reference[i+2]<<8),reference[i+3]) for i in range(0,len(reference),4)]
        require([(a,b) for k,a,b in events if k==3]==[(n,s) for n in range(8) for s in range(8)],'incomplete cases/stages')
        def target(model,negative=False):
            work=td/(model+('-negative' if negative else ''));work.mkdir()
            for n in names:shutil.copyfile(td/n,work/n)
            flags=['-mmcs51','--model-'+model,'--stack-auto','--std-c11','--opt-code-size','--nostdinc',
                   '-I'+str(lib/'include/mcs51'),'-I'+str(lib/'include')]
            for n in names:
                run([sdcc,*flags,*(['-DNEGATIVE_EXPECT=1'] if negative and n=='fixture.c' else []),'-c',n],work)
            link=[sdcc,*flags,'--nostdlib','-L'+str(lib/('lib/'+model+'-stack-auto')),
                  '-lmcs51','-llibsdcc','-llibint','-lliblong','--code-loc','0x0100','--code-size','0x6000',
                  '--iram-size','0x100','--xram-loc','0xe100','--xram-size','0x1f00',
                  '-o','fixture.ihx',*[Path(n).with_suffix('.rel') for n in names]]
            run(link,work)
            mem=base.parse_ihx((work/'fixture.ihx').read_text())
            require(min(mem)>=0x100 and max(mem)<0x6100,'fixture code extent')
            mt=(work/'fixture.map').read_text()
            done=base.symbol(mt,'_probe_done')
            commands=f'break 0x{done:04x}\nrun\ndump xram 0xe000 0xe003\n'
            if not negative:commands+=f'dump xram 0x8000 0x{0x8000+len(reference)-1:04x}\n'
            commands+='state\nquit\n'
            log=run([sim,'-t','C52','-R','1','-b','-q','-c','-',work/'fixture.ihx'],work,commands.encode()).stdout.decode(errors='replace')
            require(f'Stop at 0x{done:06x}' in log,'missing terminal breakpoint')
            result=dump(log,0xe000,4);length=result[2]|(result[3]<<8)
            if negative:
                require(result[0]==0xe5 and result[1]==0,'negative expectation escaped')
                return {'marker':result[0],'completed_cases':result[1]}
            require(result[:2]==bytes((0xa5,8)) and length==len(reference),'target result mismatch: '+result.hex())
            trace=dump(log,0x8000,length)
            require(trace==reference,'host/target ordered trace mismatch')
            return {'cases':8,'trace_sha256':sha(trace),'fixture_code_bytes':len(mem),
                    'fixture_code_span':max(mem)-min(mem)+1,
                    'link_map_summary': [l.strip() for l in (work/'fixture.mem').read_text().splitlines() if 'Stack starts' in l or 'ROM/EPROM' in l or 'EXTERNAL RAM' in l],
                    'simulator_stack_summary':[l.strip() for l in log.splitlines() if re.search(r'(?:max|maximum|avg|average).*sp|stack.*(?:max|avg)',l,re.I)]}
        models={m:target(m) for m in ('small','large')}
        negative=target('small',True)
        return {'schema':1,'kind':'connected-w2-semantic-source-fixture','compiler':cc,'simulator':ver,'host_compiler':host_version,
                'fixture_sha256':sha(fixture),'source_blobs':PINS,'cases':8,'ordered_events':len(events),
                'trace_sha256':sha(reference),'reads':sum(k==0 for k,_,_ in events),'writes':sum(k==1 for k,_,_ in events),
                'synthetic_code_reads':sum(k==2 for k,_,_ in events),'stage_markers':64,
                'host_O0_O2_ubsan_match':True,'models':models,'negative_expectation':negative,
                'scope':'same three semantic C sources; synthetic stable logical memory; host and C52, IRQ off, stack-auto; stop at logical follow-up selection, no settlement',
                'original_input_used':False,'original_equivalence_proven':False,'target_placement_proven':False,
                'physical_delivery_proven':False,'hardware_validated':False,'release_approved':False,'image_exported':False}
if __name__=='__main__':
    ap=argparse.ArgumentParser(description=__doc__);ap.add_argument('sources',type=Path);ap.add_argument('toolroot',type=Path);a=ap.parse_args()
    print(json.dumps(execute(a.sources,a.toolroot),sort_keys=True,indent=2))
