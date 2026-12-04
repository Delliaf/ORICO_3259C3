#!/usr/bin/env python3
"""Fit candidate UART bit rates to owner-supplied within-frame transition gaps; offline only."""
import argparse,json,math
from pathlib import Path
RATES=(9600,19200,38400,57600,115200,230400,460800,921600,1000000,1500000,2000000)
def fit(gaps,rates=RATES,tolerance=0.1):
    if not isinstance(gaps,list) or not 1<=len(gaps)<=100000 or any(type(g) is not int or not 0<g<=10**9 for g in gaps):raise ValueError('positive integer within-frame gaps in ns required')
    if not isinstance(rates,(tuple,list)) or not 1<=len(rates)<=256 or any(type(r) is not int or not 1<=r<=100000000 for r in rates):raise ValueError('invalid candidate rate list')
    if type(tolerance) not in (int,float) or not math.isfinite(tolerance) or not 0<tolerance<0.25:raise ValueError('invalid tolerance')
    candidates=[]
    for rate in sorted(set(rates)):
        period=1e9/rate;steps=[max(1,round(g/period)) for g in gaps];errors=[abs(g/period-k) for g,k in zip(gaps,steps)]
        if max(steps)<=10 and max(errors)<=tolerance:
            candidates.append({'candidate_baud':rate,'period_ns':period,'max_error_bits':max(errors),'one_bit_gaps':steps.count(1)})
    return {'status':'no_compatible_candidate' if not candidates else 'one_compatible_candidate' if len(candidates)==1 else 'ambiguous_candidates','candidates':candidates,'gaps':len(gaps),'tolerance_bits':tolerance,'physical_baud_confirmed':False,'limits':'candidate fit only; caller must exclude idle gaps and verify sampling accuracy, polarity, complete frames and clock domain; harmonics and rates outside candidate list remain possible'}
def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('input',type=Path);a=p.parse_args()
    if not a.input.is_file() or a.input.stat().st_size>4*1024*1024:raise ValueError('regular bounded input file required')
    x=json.loads(a.input.read_text(encoding='utf-8'));print(json.dumps(fit(x['gaps_ns'],x.get('rates',RATES),x.get('tolerance',0.1)),sort_keys=True,indent=2))
if __name__=='__main__':main()
