"""Offline transition contract for the already-reviewed stock timer prefix.
Uses synthetic state and the existing fixed original-code witness; no device I/O.
Only local count, admission, and expiry boundary; no continuation execution.
"""
import argparse
import hashlib
import itertools
import json
from pathlib import Path
from standby_sequence_witness import BASE, MASK, Timer, require


def expected(count, threshold, enabled, armed, connected, held, busy):
    if not (enabled and armed and connected) or held != 0:
        return ('common_tail', count, held)
    n = (count + 1) & MASK
    if n < threshold:
        return ('common_tail', n, 1)
    if busy:
        return ('common_tail', count, 0)
    return ('expiry_boundary', n, 1)


def inspect(image):
    require(isinstance(image, bytes) and len(image)==524288 and hashlib.sha256(image).hexdigest()==BASE, 'exact baseline required')
    results=[]
    for base in (0x10000, 0x30000):
        code=image[base:base+65536]
        coverage={}
        def check(group, count, threshold, enabled=True, armed=True, connected=True, held=0, busy=False):
            t=Timer(code,threshold,count=count,enable=enabled,armed=armed,link=connected,latch=held,busy=busy)
            before_policy=(t.bits[0x1a],t.bits[0x1b],t.bits[0x10])
            actual=(t.tick(),t.count,t.x[0x7e24])
            want=expected(count,threshold,enabled,armed,connected,held,busy)
            require(actual==want, f'{group}: transition differs from arithmetic contract')
            require(before_policy==(t.bits[0x1a],t.bits[0x1b],t.bits[0x10]),'policy unexpectedly changed')
            r=coverage.setdefault(group,{'cases':0,'expiry_boundaries':0,'instructions':0})
            r['cases']+=1;r['expiry_boundaries']+=int(actual[0]=='expiry_boundary');r['instructions']+=t.steps
            return actual
        # All combinations of the four logical conditions near the normal limit.
        for enabled,armed,connected,busy in itertools.product((False,True),repeat=4):
            for count,threshold in ((5998,6000),(5999,6000),(6000,6000),(0,0)):
                for held in (0,1):
                    check('admission',count,threshold,enabled,armed,connected,held,busy)
        # Distinguish any nonzero held observation from only the value one.
        for held in range(256):
            check('held_values',5999,6000,held=held)
        # Carry and unsigned comparison boundaries, including wrap, zero and both
        # busy outcomes. Deduplicate selected thresholds within each counter case.
        for count in (0,1,0xfe,0xff,0x100,0xfffe,0xffff,0x10000,0xfffffe,0xffffff,0x1000000,0x7fffffff,0x80000000,MASK-1,MASK):
            n=(count+1)&MASK
            for threshold in sorted({0,1,6000,18000,MASK,n,max(0,n-1),min(MASK,n+1)}):
                for busy in (False,True):
                    check('arithmetic',count,threshold,busy=busy)
        # Zero is not a disable sentinel at the already-admitted timer prefix.
        observations={
            'zero_enabled_idle':check('policy_examples',0,0),
            'zero_enabled_busy':check('policy_examples',0,0,busy=True),
            'zero_disabled':check('policy_examples',0,0,enabled=False),
            'maximum_threshold_boundary':check('policy_examples',MASK-1,MASK),
            'wrapped_count_below_limit':check('policy_examples',MASK,1),
            'wrapped_zero_busy':check('policy_examples',MASK,0,busy=True),
        }
        results.append({'coverage':coverage,'selected_observations':observations})
    require(results[0]==results[1],'logical views disagree')
    return {'baseline_sha256':BASE,'views':2,'per_view':results[0],
            'scope':'explicit local synthetic timer-prefix transitions; existing interpreter and arithmetic oracle',
            'actual_configuration_setter_proven':False,'automatic_event_admission_proven':False,
            'physical_effect_proven':False,'live_authorized':False}

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('baseline',type=Path);a=p.parse_args()
    require(a.baseline.is_file() and a.baseline.stat().st_size==524288,'exact image size required')
    print(json.dumps(inspect(a.baseline.read_bytes()),sort_keys=True,indent=2))
