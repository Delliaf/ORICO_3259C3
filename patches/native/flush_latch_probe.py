#!/usr/bin/env python3
"""Hypothetical F05 error-latch state experiment, not a firmware patch.
Reuse W05 scheduler fixture and W08 packed overlays. Explicit host-side intervention
only at actual B8FF diagnostic write. No claim about physical owner/freshness.
"""
import argparse
import ctypes as C
import json
from pathlib import Path
import subprocess
import tempfile
import flush_packed_gate as g

p = g.p
GATE_BLOB = 'faf3592c786174ca1c4d038d7d32ed80517cff02'
LATCH_CODE = 0x26  # existing local sense entry 04/44/00; experimental choice only
PROFILES = ('original-reference', 'joint-exp05', 'classic-e2')


def replace(source, old, new):
    g.require(source.count(old)==1, 'latch fixture adaptation mismatch: '+old[:60])
    return source.replace(old,new)


def fixture(data, intervention):
    s=data.decode('utf-8')
    changes = (
        ('def run(backup,root,stage_iu=False):', 'def run(backup,root,stage_iu=False, *, candidate, library):'),
        ('code=[raw[0][i:i+0xdf65] for i in (0x10000,0x30000)]', 'code=[candidate[i:i+0xdf65] for i in (0x10000,0x30000)]'),
        ("lib=pathlib.Path(td)/'ref.so';subprocess.run(['gcc','-std=c11','-O0','-Wall','-Wextra','-Werror','-fPIC','-shared','-I'+str(root/'phase14'),'-I'+str(root/'phase15'),str(lift),'-o',str(lib)],check=True)", 'lib=library'),
        ('            trace=[];failure=[]', '''            # Explicit sense/response scratch and ordinary byte-latch fixtures.
            mem.update({a:0 for a in range(0x3a00,0x3a80)})
            mem.update({a:0xa5 for a in range(0x4b20,0x4b50)})
            mem.update({a:0xa5 for a in range(0x1490,0x14b0)})
            mem.update({a:0 for a in range(0x4c0b,0x4c13)})
            mem.update({0x341c:0,0x341d:0})
            expected_prior=prior
            expected_code=0x23 if prior else 0
            trace=[];failure=[]'''),
        ('                nonlocal steps,tx', '                nonlocal steps,tx,expected_prior,expected_code'),
        ('                if pc==0xdce1:tx+=1;assert not c.get(0x98)&2', '''                if pc==0xdce1:tx+=1;assert not c.get(0x98)&2
                # Hypothetical state update, NOT executed target instructions.
                if pc==0xb8ff and scenario in ('error','timeout'):
                    assert cb()==0xb8d0 and c.get(0x46)==11 and c.get(0x40)==ctx and mem[0x3513]==ctx
                    assert mem[0x3414]==(0x40 if scenario=='error' else 0x20)
                    if scenario=='error':assert mem[0x343c]==ctx
                    if INTERVENTION and not prior:
                        c.put(0x42,1);mem[0x3488+ctx]=LATCH_CODE
                        expected_prior=1;expected_code=LATCH_CODE;inc('injected_latch_'+scenario)
                    else:inc('preserved_at_failure_'+scenario)'''),
        ('assert cb()==0xcbad and c.get(0x42)==prior and mem[0x3414]==0', 'assert cb()==0xcbad and c.get(0x42)==expected_prior and mem[0x3414]==0'),
        ('assert fg()==0xdf5e and c.get(0x42)==prior and c.get(0x46)==0', 'assert fg()==0xdf5e and c.get(0x42)==expected_prior and c.get(0x46)==0'),
        ('assert mem[0x3488+(ctx^1)]==0x55 and mem[0x3488+ctx]==(0x23 if prior else 0)', 'assert mem[0x3488+(ctx^1)]==0x55 and mem[0x3488+ctx]==expected_code'),
        ('            if stage_iu and not prior:', '            if stage_iu:'),
        ('''                assert mem[0x0068]==16 and mem[0x006b]==0
                assert [mem[a] for a in range(0x1480,0x1490)]==[mem[a] for a in range(0x4b10,0x4b20)]
                assert mem[0x1480]==3 and mem[0x1486]==0
                inc('actual_iu_stage_'+scenario)''', '''                length=34 if expected_code else 16
                rounded=(length+3)&~3
                assert mem[0x0068]==length and mem[0x006b]==0
                assert [mem[a] for a in range(0x1480,0x1480+rounded)]==[mem[a] for a in range(0x4b10,0x4b10+rounded)]
                assert mem[0x1480]==3 and mem[0x1486]==(2 if expected_prior else 0)
                assert mem[0x3488+(ctx^1)]==0x55
                if expected_code:
                    sense=code[bank][0x5beb+3*expected_code:0x5bee+3*expected_code]
                    assert (mem[0x1492],mem[0x149c],mem[0x149d])==tuple(sense)
                    assert mem[0x1490]==0x70 and mem[0x1497]==10
                    if expected_code==LATCH_CODE:assert sense==bytes((4,0x44,0))
                    if expected_code==0x23:assert sense==bytes((7,0x27,0))
                inc('actual_iu_stage_'+scenario+('_check_condition' if expected_prior else '_good'))'''),
        ("inc(scenario+('_prior_error_preserved' if prior else '_no_local_error'))", "inc(scenario+('_prior_error_preserved' if prior else '_new_latch' if expected_prior else '_no_local_error'))"),
        ("sum(v for k,v in counts.items() if not k.startswith('actual_iu_stage_'))", "sum(v for k,v in counts.items() if not k.startswith(('actual_iu_stage_','injected_latch_','preserved_at_failure_')))"),
    )
    for old,new in changes:s=replace(s,old,new)
    ns={'__name__':'latch_fixture','INTERVENTION':intervention,'LATCH_CODE':LATCH_CODE}
    exec(compile(s,'pinned_w05_latch_fixture.py','exec'),ns)
    return ns['run']


def evaluate(backup,archive,source,e2_path,profiles=PROFILES):
    g.require(p.blob(Path(g.__file__).read_bytes())==GATE_BLOB,'overlay source pin')
    raw=p.recovery.load(backup)
    original=g.pinned(source,g.W05_BLOB)
    e2=json.loads(g.pinned(e2_path,g.E2_BLOB))
    results={}
    with tempfile.TemporaryDirectory(prefix='w08-latch-') as td:
        root=Path(td);lift=g.unpack(archive,root)
        inc=['-I'+str(root/'phase14'),'-I'+str(root/'phase15')];obj=root/'original.o'
        subprocess.run(['gcc','-std=c11','-O0','-Wall','-Wextra','-Werror','-fPIC',*inc,'-Dw2_step=original_w2_step','-c',str(lift),'-o',str(obj)],check=True,timeout=180)
        for profile in profiles:
            img,spans=g.make_profile(raw,profile,e2)
            view=img[0x10000:0x10000+g.SIZE]
            g.require(view==img[0x30000:0x30000+g.SIZE],'W2 copies')
            csrc=root/(profile+'.c');lib=root/(profile+'.so')
            g.overlay(root,lift,raw[0x10000:0x10000+g.SIZE],view,spans,csrc)
            subprocess.run(['gcc','-std=c11','-O0','-Wall','-Wextra','-Werror','-fPIC','-shared',*inc,str(csrc),str(obj),'-o',str(lib)],check=True,timeout=60)
            scenarios={}
            for mode in ('control','latch'):
                report=fixture(original,mode=='latch')(backup,root,True,candidate=img,library=lib)
                cases=report['cases']
                g.require(report['total_cases']==320 and cases['pending_wait']==64,'case counts')
                for name in ('error','timeout'):
                    g.require(cases.get('actual_iu_stage_'+name+'_good',0)==(32 if mode=='control' else 0),'false-success count')
                    g.require(cases['actual_iu_stage_'+name+'_check_condition']==(32 if mode=='control' else 64),'check condition count')
                    g.require(cases.get('injected_latch_'+name,0)==(32 if mode=='latch' else 0),'latch intervention count')
                for name in ('ok','wrong_owner'):
                    g.require(cases['actual_iu_stage_'+name+'_good']==32 and cases['actual_iu_stage_'+name+'_check_condition']==32,'unchanged controls')
                scenarios[mode]=report
            results[profile]={'image_sha256':p.legacy.sha(img),'scenarios':scenarios}
    return {'schema':1,'baseline_sha256':p.legacy.SHA,'w05_fixture_blob':g.W05_BLOB,'overlay_blob':GATE_BLOB,'profiles':results,
            'latch_code':LATCH_CODE,'scope':'host-side state injection at B8FF in synthetic already-dispatched FLUSH sessions; exact packed W2 overlays; stage through A5CD',
            'new_target_code':False,'actual_owner_generation_proven':False,'physical_host_delivery_proven':False,
            'hardware_validated':False,'release_approved':False,'image_exported':False}


if __name__=='__main__':
    ap=argparse.ArgumentParser(description=__doc__)
    for name in ('backup','phase16','w05_fixture','e2_manifest'):ap.add_argument(name,type=Path)
    ap.add_argument('--profile',choices=PROFILES);a=ap.parse_args()
    print(json.dumps(evaluate(a.backup,a.phase16,a.w05_fixture,a.e2_manifest,(a.profile,) if a.profile else PROFILES),sort_keys=True,indent=2))
