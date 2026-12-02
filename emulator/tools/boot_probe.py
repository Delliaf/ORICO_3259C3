"""Original-image reset-entry investigation, no asserted hardware boot.

Report is local diagnostic data, not for public CI. Default baseline is strict.
The W2 clear-range hypothesis is intentionally separate and never enables
unknown SFRs, MMIO or a physical bank switch.
"""
import argparse
import hashlib
import json
from pathlib import Path
from emulator.memory.spi import BASELINE,parse,read_source
from emulator.memory.code_map import CodeMap
from emulator.hardware.bus import Bus,Region
from emulator.runner import CpuSession

def state_dict(cpu):
    s=cpu.state()
    return {'pc':s['pc'],'iram_hex':s['iram'].hex(),'sfr_hex':s['sfr'].hex(),
            'a':s['sfr'][0x60],'b':s['sfr'][0x70],'sp':s['sfr'][1],
            'psw':s['sfr'][0x50],'dptr':s['sfr'][2]|s['sfr'][3]<<8}

def cases(image,budget=30000):
    for bank in (0,1):
        for window in (1,2):
            yield run_case(image,bank,window,'strict',budget)
        yield run_case(image,bank,1,'w1-first-latch-candidate',budget)
        yield run_case(image,bank,2,'w2-clear-candidate',budget)
        yield run_case(image,bank,2,'w2-ie-candidate',budget)

def run_case(image,bank,window,policy,budget):
    if policy=='strict':
        regions=()
    elif policy=='w1-first-latch-candidate' and window==1:
        address=0xf0f4 if bank==0 else 0xfc3d
        regions=(Region(address,address,'first W1 store, write-only latch hypothesis',readable=False),)
    elif policy in ('w2-clear-candidate','w2-ie-candidate') and window==2:
        # Observed CF44..CF50 initialization loop; not a physical RAM proof.
        regions=(Region(0x3000,0x4fef,'W2 CF44..CF50 candidate scratch initialization'),)
    else:
        raise ValueError('unsupported explicit boot policy')
    m=CodeMap.image_view(image,bank,window)
    bus=Bus(regions)
    with CpuSession(m,pc=0,profile='flat',bus=bus,ie_map=() if policy=='w2-ie-candidate' else None) as cpu:
        r=cpu.run(budget,trace=True)
        end=state_dict(cpu)
    last=r['last']
    pc=end['pc']
    data=image.code(bank,window)
    # Private report includes local bytes near the fault, not a decoded image.
    return {'bank':bank,'window':window,'profile':'flat','policy':policy,
            'mapping':'experimental-flat-offset-0','map_sha256':m.digest(),
            'steps':r['steps'],'stop':r['stop'],'fault':last,
            'state':end,'pc_context':data[pc:min(pc+3,len(data))].hex(),
            'coverage':r['coverage'],'trace':r['trace'],'bus_trace':bus.trace,
            'bus_tick':bus.tick,'hardware_validated':False}

def sanitized(report):
    """No firmware bytes, full state, or private input paths in public summaries."""
    rows=[]
    for r in report['runs']:
        last=r['fault']
        rows.append({k:r[k] for k in ('bank','window','profile','policy','mapping','map_sha256','steps','stop','bus_tick')}
                    | {'pc':r['state']['pc'],'fault':last,
                       'registers':{k:r['state'][k] for k in ('a','b','sp','psw','dptr')},
                       'ie_events':[{'pc':e['pc'],**e['ie_access']} for e in r['trace'] if 'ie_access' in e],
                       'xdata_write_count':sum(x[1]=='write' and x[4]=='ok' for x in r['bus_trace']),
                       'trace_sha256':hashlib.sha256(json.dumps(r['trace'],sort_keys=True,separators=(',',':')).encode()).hexdigest()})
    return {'baseline_sha256':report['baseline_sha256'],'hardware_validated':False,'runs':rows}

def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('image',type=Path)
    p.add_argument('--out',type=Path,required=True,help='NEW local directory outside repository; full traces remain private')
    p.add_argument('--steps',type=int,default=30000)
    a=p.parse_args(argv)
    root=Path(__file__).resolve().parents[2]
    if a.out.resolve().is_relative_to(root):
        p.error('private reports must be outside emulator source tree')
    image=parse(read_source(a.image),BASELINE)
    report={'baseline_sha256':image.digest,'scope':'original code, experimental flat mapping, not a hardware boot',
            'runs':list(cases(image,a.steps))}
    a.out.mkdir(mode=0o700)
    for name,value in [('private_trace.json',report),('summary.json',sanitized(report))]:
        with (a.out/name).open('x') as f:json.dump(value,f,indent=2,sort_keys=True);f.write('\n')
        (a.out/name).chmod(0o600)
    print(json.dumps(sanitized(report),sort_keys=True))
    return 0
if __name__=='__main__':raise SystemExit(main())
