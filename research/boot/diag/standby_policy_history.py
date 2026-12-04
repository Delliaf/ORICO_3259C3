"""Bounded owner-local original standby policy history, using DIAG.8g witness.
Synthetic policy inputs only; no physical access or scheduling beyond expiry.
"""
import argparse
import hashlib
import json
from pathlib import Path
from standby_sequence_witness import BASE, Timer, require


def inspect(image):
    require(isinstance(image, bytes) and len(image)==524288 and hashlib.sha256(image).hexdigest()==BASE,'exact baseline required')
    results=[]
    for base in (0x10000,0x30000):
        code=image[base:base+65536]
        histories={}
        def scenario(name, threshold, count, actions):
            t=Timer(code,threshold,count=count)
            log=[]
            for action,value,expected in actions:
                before=t.count
                if action=='threshold_observation':
                    t.x.update(zip(range(0x4c6e,0x4c72),value.to_bytes(4,'big')))
                    outcome='synthetic_observation'
                elif action=='enable_observation':
                    t.bits[0x1a]=value;outcome='synthetic_observation'
                elif action=='busy_observation':
                    t.bits[0x10]=value;outcome='synthetic_observation'
                elif action=='tick':
                    if value:t.x[0x7e24]=0
                    outcome=t.tick()
                elif action=='rearm':outcome=t.run(0xd912)
                elif action=='disarm':outcome=t.run(0xd921)
                else:raise ValueError('unsupported scenario action')
                observed=(outcome,t.count,bool(t.bits[0x1b]))
                require(observed==expected,f'{name}: unexpected transition {action}')
                log.append({'action':action,'before_count':before,'after_count':t.count,'armed':bool(t.bits[0x1b]),'outcome':outcome})
                if outcome=='expiry_boundary':
                    require(len(log)==len(actions),'no execution after expiry boundary')
            histories[name]={'transitions':log,'modeled_instructions':t.steps}
        O='synthetic_observation';C='common_tail';E='expiry_boundary';R='returned'
        scenario('threshold_increase',4,2,[('tick',True,(C,3,True)),('threshold_observation',6,(O,3,True)),('tick',True,(C,4,True)),('tick',True,(C,5,True)),('tick',True,(E,6,True))])
        scenario('threshold_decrease',8,3,[('tick',True,(C,4,True)),('threshold_observation',3,(O,4,True)),('tick',False,(C,4,True)),('tick',True,(E,5,True))])
        scenario('pause_preserves_elapsed',6,2,[('tick',True,(C,3,True)),('enable_observation',False,(O,3,True)),('tick',True,(C,3,True)),('tick',True,(C,3,True)),('enable_observation',True,(O,3,True)),('tick',True,(C,4,True)),('tick',True,(C,5,True)),('tick',True,(E,6,True))])
        scenario('disarm_rearm',4,2,[('tick',True,(C,3,True)),('disarm',None,(R,0,False)),('tick',True,(C,0,False)),('rearm',None,(R,0,True)),('tick',True,(C,1,True)),('tick',True,(C,2,True)),('tick',True,(C,3,True)),('tick',True,(E,4,True))])
        scenario('threshold_change_while_busy',8,3,[('busy_observation',True,(O,3,True)),('tick',True,(C,4,True)),('threshold_observation',3,(O,4,True)),('tick',True,(C,4,True)),('tick',True,(C,4,True)),('busy_observation',False,(O,4,True)),('tick',True,(E,5,True))])
        scenario('helper_during_disabled_interval',6,2,[('tick',True,(C,3,True)),('enable_observation',False,(O,3,True)),('disarm',None,(R,3,True)),('rearm',None,(R,3,True)),('tick',True,(C,3,True)),('enable_observation',True,(O,3,True)),('tick',True,(C,4,True)),('tick',True,(C,5,True)),('tick',True,(E,6,True))])
        scenario('disarmed_policy_change',4,2,[('disarm',None,(R,0,False)),('enable_observation',False,(O,0,False)),('threshold_observation',2,(O,0,False)),('rearm',None,(R,0,False)),('tick',True,(C,0,False)),('enable_observation',True,(O,0,False)),('tick',True,(C,0,False)),('rearm',None,(R,0,True)),('tick',True,(C,1,True)),('tick',True,(E,2,True))])
        results.append(histories)
    require(results[0]==results[1],'logical views disagree')
    return {'baseline_sha256':BASE,'views':2,'histories_per_view':results[0],
            'scope':'explicit synthetic state observations, retained original timer prefix, stop at expiry boundary',
            'actual_setter_invocation_proven':False,'actual_timer_admission_proven':False,
            'physical_effect_proven':False,'live_authorized':False}

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('baseline',type=Path);a=p.parse_args()
    require(a.baseline.is_file() and a.baseline.stat().st_size==524288,'exact image size required')
    print(json.dumps(inspect(a.baseline.read_bytes()),sort_keys=True,indent=2))
