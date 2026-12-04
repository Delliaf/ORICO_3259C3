#!/usr/bin/env python3
"""Extended F05 v2 scheduler failure matrix; explicit synthetic observations only."""
import argparse, hashlib, json, pathlib
from flush_guard_v2 import overlay
from flush_guard_prototype import HARNESS_SHA

def run(backup,root,harness):
    raw=harness.read_bytes();assert hashlib.sha256(raw).hexdigest()==HARNESS_SHA
    s=raw.decode()
    def edit(a,b):
        nonlocal s
        assert s.count(a)==1,a
        s=s.replace(a,b)
    edit("lib=pathlib.Path(td)/'ref.so';subprocess.run", "lib=pathlib.Path(td)/'ref.so';trial=pathlib.Path(td)/'trial.c';patched,n,labels=overlay(root,code[0],lift,trial);code=[patched,patched];subprocess.run")
    edit("str(lift),'-o'", "str(trial),'-o'")
    edit("scenario,prior in itertools.product(range(2),range(4),range(2),(0x35,0x91),('ok','error','timeout','wait','wrong_owner'),(0,1))", "scenario,prior,old_slot in itertools.product(range(2),range(4),range(2),(0x35,0x91),('error','timeout','wrong_owner','selector_changed'),(0,1,2,255),(0,0x23,255))")
    edit('0x3488+ctx:0x23 if prior else 0','0x3488+ctx:old_slot')
    edit('            trace=[];failure=[]', '            mem.update({a:0 for a in range(0x3a00,0x3a80)})\n            mem.update({a:0 for a in range(0x4b20,0x4b50)})\n            mem.update({a:0 for a in range(0x1480,0x14c0)})\n            mem.update({a:0 for a in range(0x4c0b,0x4c13)})\n            mem.update({0x341c:0,0x341d:0})\n            trace=[];failure=[]')
    edit("if scenario in ('ok','error','wrong_owner'):","if scenario in ('error','wrong_owner','selector_changed'):")
    edit("if scenario=='wrong_owner':mem[0x6312]=ctx^1", "if scenario=='wrong_owner':mem[0x6312]=ctx^1\n                if scenario=='selector_changed':mem[0x3513]=ctx^1")
    edit("if scenario in ('ok','wrong_owner'):\n                assert cb()", "if scenario=='ok':\n                assert cb()")
    edit("assert cb()==0xcbad and c.get(0x42)==prior and mem[0x3414]==0", "assert cb()==0xcbad and c.get(0x42)==1 and mem[0x3414]==0")
    edit("mask=0x40 if scenario=='error' else 0x20", "mask=0x20 if scenario=='timeout' else 0x40")
    edit("loop();assert fg()==0xdf5e and c.get(0x42)==prior and c.get(0x46)==0", "slot=old_slot if prior and 1<=old_slot<=64 else 0x26\n            loop();assert fg()==0xdf5e and c.get(0x42)==1 and c.get(0x46)==0")
    edit('mem[0x3488+ctx]==(0x23 if prior else 0)','mem[0x3488+ctx]==slot')
    edit('if stage_iu and not prior:', 'if stage_iu:')
    edit('                exec_to(0x7c6f,0xa5cd,False)', '''                # Separate BOT prefix witness, then scheduler-selected UASP staging.
                exec_to(0x9dd4,0x9de6,False);assert mem[0x35fc]==1
                exec_to(0x7c6f,0xa5cd,False)''')
    edit('assert mem[0x0068]==16 and mem[0x006b]==0','assert mem[0x0068]==34 and mem[0x006b]==0')
    edit('range(0x1480,0x1490)]==[mem[a] for a in range(0x4b10,0x4b20)]','range(0x1480,0x14a2)]==[mem[a] for a in range(0x4b10,0x4b32)]')
    edit('assert mem[0x1480]==3 and mem[0x1486]==0','assert mem[0x1480]==3 and mem[0x1486]==2\n                assert (mem[0x1492],mem[0x149c],mem[0x149d])==((7,0x27,0) if slot==0x23 else (4,0x44,0))')
    edit("inc(scenario+('_prior_error_preserved' if prior else '_no_local_error'))", "inc(scenario);inc('actual_iu_stage_prior_preserved' if slot==0x23 else 'actual_iu_stage_fallback')")
    edit("'scope':'original C lift, seeded foreground, actual scheduler loop, explicit descriptor events and SFR byte latches; no hardware completion or host status delivery'", "'scope':'detached v2, explicit changed selector and inconsistent flag/slot fixtures; separate BOT prefix and scheduler-selected UASP staging, no physical delivery', 'helper_bytes':n, 'hook_bytes':6")
    ns={'overlay':overlay,'__name__':'v2_lifecycle'};exec(compile(s,str(harness),'exec'),ns)
    return ns['run'](backup,root,True)
if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for arg in ('backup','root','harness'):p.add_argument(arg,type=pathlib.Path)
    a=p.parse_args();print(json.dumps(run(a.backup,a.root,a.harness),indent=2,sort_keys=True))
