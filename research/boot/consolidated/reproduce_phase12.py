#!/usr/bin/env python3
"""Run archived offline analysis into a separate directory; no firmware writes."""
import argparse, csv, hashlib, os, pathlib, subprocess, sys
p=argparse.ArgumentParser();p.add_argument('inputs',type=pathlib.Path);p.add_argument('output',type=pathlib.Path);a=p.parse_args();root=pathlib.Path(__file__).resolve().parents[1];i=a.inputs.resolve();out=a.output.resolve();out.mkdir(parents=True,exist_ok=True)
if any(out.iterdir()):p.error('output directory must be empty')
b=str(i/'input/binaries_only.zip');v=str(i/'FwUpdateTool_v1_19_17_6.zip');m=str(i/'JMMassProd2_v1_16_14_1.exe');d=str(i/'JMS56x-main/firmware');extra=str(i/'jms561-fw-update/jms561b_v8.1.3.6.bin');audit='phase2/audit.py';paths=['phase10','phase9','phase8','phase7','phase6','phase5/completion','phase5','phase4','phase3','phase2','research/tools'];env=dict(os.environ,PYTHONPATH=os.pathsep.join(str(root/x) for x in paths),PYTHONDONTWRITEBYTECODE='1',ORICO_BASELINE=b,W01_AUDIT=audit,W01_PHASE2_OUT=str(out/'phase2'))
rows=[];comparisons=[]
def run(phase,label,args):
 dest=out/phase;dest.mkdir(parents=True,exist_ok=True);cmd=[sys.executable,*map(str,args)];log=dest/(label+'.log');r=subprocess.run(cmd,cwd=root,env=env,stdout=subprocess.PIPE,stderr=subprocess.STDOUT);log.write_bytes(r.stdout);rows.append([phase,label,r.returncode,' '.join(cmd)]);print(phase,label,r.returncode,flush=True)
run('phase1','tests',['research/tests/test_window1.py','-v'])
run('phase2','flow',['phase2/w1_flow.py',audit,'local_only/decoded_bank0.bin','local_only/decoded_bank1.bin',out/'phase2'])
run('phase2','maps',['phase2/supplemental_maps.py',audit,'local_only/decoded_bank0.bin','local_only/decoded_bank1.bin',out/'phase2'])
run('phase2','vendor',['phase2/vendor_compare.py',b,v,m,d,audit,out/'phase2','--extra-donor',extra])
run('phase2','tests',['phase2/test_phase2.py'])
run('phase3','analysis',['phase3/phase3.py',audit,b,v,m,out/'phase3']);run('phase3','tests',['phase3/phase3_checks.py',audit,b,out/'phase3'])
run('phase4','analysis',['phase4/register_compare.py',audit,b,v,m,d,extra,out/'phase4']);run('phase4','tests',['phase4/fragment_checks.py',b,out/'phase4'])
for phase,script in [('phase5','gpio_trace.py'),('phase5/completion','complete_gpio.py'),('phase6','interrupts.py'),('phase7','transport.py'),('phase8','lifecycle.py'),('phase9','queue_boundary.py'),('phase10','event_context.py')]:run(phase,'analysis',[phase+'/'+script,b,audit,out/phase])
if (root/'phase11/reset_context.py').is_file():run('phase11','analysis',['phase11/reset_context.py',b,audit,out/'phase11'])
if (root/'phase12/graph_closure.py').is_file():run('phase12','analysis',['phase12/graph_closure.py',b,audit,out/'phase12'])
for phase in ['phase2','phase3','phase4','phase5','phase5/completion','phase6','phase7','phase8','phase9','phase10','phase11','phase12']:
 for f in sorted((out/phase).glob('*')):
  old=root/phase/'out'/f.name
  if not old.is_file() or f.name.endswith('.log'):continue
  aa=f.read_bytes();bb=old.read_bytes();status='EXACT' if aa==bb else 'EOL_ONLY' if aa.replace(b'\r\n',b'\n')==bb.replace(b'\r\n',b'\n') else 'DIFFERENT';comparisons.append([phase,f.name,status,hashlib.sha256(aa).hexdigest(),hashlib.sha256(bb).hexdigest()])
for name,header,data in [('runs.csv',['phase','step','exit','command'],rows),('output_comparison.csv',['phase','file','status','actual_sha256','archived_sha256'],comparisons)]:
 with (out/name).open('w',newline='') as f:w=csv.writer(f);w.writerow(header);w.writerows(data)
from collections import Counter
print('runs',Counter(x[2] for x in rows),'comparison',Counter(x[2] for x in comparisons),flush=True)
sys.exit(any(x[2] for x in rows))
