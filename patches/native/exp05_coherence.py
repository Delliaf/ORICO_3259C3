#!/usr/bin/env python3
"""Owner-local EXP05 table/descriptor coherence counterexamples.
Explicit synthetic change at a read boundary, never evidence of real IRQ/DMA.
No device access, new firmware code, or image export.
"""
import argparse
import itertools
import json
from pathlib import Path
import owner_pack as p

r = p.recovery
PIN = '027528719dc8731ec72596a10ad380c326548c21'
N = r.OBSERVED
PROFILES = ('classic-exp05', 'joint-exp05')


def require(ok, message):
    if not ok:
        raise ValueError(message)


class ChangeBus(r.Strict):
    def __init__(self, initial, hook):
        super().__init__(initial)
        self.hook = hook
        self.events = []

    def get(self, addr, default=None):
        self.hook(self, addr)
        value = super().get(addr, default)
        self.events.append((addr, value))
        return value


def execute(VM, code, rb, idx, lba, count, cap, hook):
    base = 0x4cfe + 0x78 * idx
    ram = {0x3558+i:0xa5 for i in range(12)}
    ram.update({0x3a08+i:v for i,v in enumerate(lba.to_bytes(8,'big')+count.to_bytes(4,'big'))})
    ram.update({base+i:v for i,v in enumerate(cap.to_bytes(6,'little'))})
    v = VM(code, ram, {0xd0:rb<<3,0x86:0,0x81:0x6f,0x43:idx,0xf0:0xa7})
    v.x = ChangeBus(v.x, hook)
    status, pc = v.run(0x308a, {0x3082,0x3168,0x31d4}, limit=512)
    require(status == 'stop' and not v.stack and not v.ret and v.get(0xf0) == 0xa7, 'terminal stack/B')
    reads = [(a,b) for a,b in v.x.events if base <= a < base+6]
    require([a for a,_ in reads] == list(range(base,base+6)), 'capacity read order')
    effective = int.from_bytes(bytes(b for _,b in reads), 'little')
    out = None
    if pc == 0x3168:
        out = (int.from_bytes(bytes(v.x[0x355e+i] for i in range(6)), 'little'),
               int.from_bytes(bytes(v.x[0x3558+i] for i in range(4)), 'little'))
    else:
        require(pc == 0x3082 and all(v.x[0x3558+i] == 0xa5 for i in range(12) if i not in (4,5)), 'reject state')
    return pc, effective, out


def table_case(VM, code, rb, idx, before, after, cut, end):
    base = 0x4cfe + 0x78 * idx
    seen = 0
    applied = False
    def hook(bus, addr):
        nonlocal seen, applied
        # Complete atomic table replacement before selected read, or after all six
        # reads (first subsequent XDATA access). Not an actual firmware writer.
        if seen == cut and not applied:
            if cut < 6 and addr == base+cut or cut == 6:
                bus.update({base+i:b for i,b in enumerate(after.to_bytes(6,'little'))})
                applied = True
        if base <= addr < base+6:
            seen += 1
    pc, effective, out = execute(VM,code,rb,idx,end-1,1,before,hook)
    mixed = int.from_bytes(before.to_bytes(6,'little')[:cut]+after.to_bytes(6,'little')[cut:],'little')
    require(seen == 6 and effective == mixed, 'mixed table oracle')
    require((pc == 0x3168) == (end <= mixed), 'local capacity comparison')
    require(out is None or out == (end-1,1), 'range copy')
    # cut6 is the explicit logical observation at validation end; if the request
    # rejects without another read, there is no opportunity to inject this change.
    require(applied or (cut==6 and out is None), 'missing injection')
    return bool(out), mixed, applied


def descriptor_case(VM,code,rb,idx,new_lba,new_count,change):
    base = 0x4cfe+0x78*idx
    seen = 0
    injected = False
    def hook(bus, addr):
        nonlocal seen,injected
        if seen == 6 and not injected and change:
            # After last capacity byte; before first copy-phase descriptor read.
            require(addr == 0x3a0f, 'unexpected first copy read')
            bus.update({0x3a08+i:b for i,b in enumerate(new_lba.to_bytes(8,'big')+new_count.to_bytes(4,'big'))})
            injected=True
        if base <= addr < base+6:
            seen += 1
    pc,cap,out=execute(VM,code,rb,idx,N-1,1,N,hook)
    require(seen==6 and cap==N and pc==0x3168 and injected==change,'descriptor boundary')
    expected=(new_lba & ((1<<48)-1),new_count) if change else (N-1,1)
    require(out==expected,'descriptor re-read oracle')
    return out, bool(out[1] and sum(out)>N), bool(change and new_lba>>48)


def evaluate(raw,phase16,profiles=PROFILES):
    require(p.blob(Path(p.__file__).read_bytes())==PIN,'owner_pack source pin')
    require(p.legacy.sha(raw)==p.legacy.SHA,'baseline')
    VM=r.vm_class(phase16)
    # Cross a low-byte boundary close to the observed count to create a torn
    # value larger than both endpoint counts; both directions are exercised.
    edge=(N//256)*256
    pairs=((N,N),(N,0),(0,N),(N,N-1),(N-1,N),(edge-1,edge),(edge,edge-1))
    summary={}
    for profile in profiles:
        image,_=p.build(raw,profile,p.recovered_bundle() if profile=='joint-exp05' else None,
                        origin='historical-digest-recovery' if profile=='joint-exp05' else 'none')
        stats={'image_sha256':p.legacy.sha(image),'table_cases':0,'table_accepted':0,
               'table_admitted_beyond_new':0,'table_admitted_beyond_both':0,
               'table_mixed_above_both_cases':0,'table_injections':0,
               'descriptor_cases':0,'descriptor_mutated':0,'descriptor_outside_capacity':0,
               'descriptor_high_lba_truncated':0,'stable_descriptor_controls':0}
        for bank,rb,idx in itertools.product((0x10000,0x30000),range(4),(0,1)):
            code=image[bank:bank+0xdf65]
            for before,after in pairs:
                endpoints=sorted({1,max(1,before),before+1,max(1,after),after+1,
                                  max(before,after)+1,max(before,after)+255,N})
                for cut,end in itertools.product(range(7),endpoints):
                    admitted,mixed,applied=table_case(VM,code,rb,idx,before,after,cut,end)
                    stats['table_cases']+=1
                    stats['table_accepted']+=admitted
                    stats['table_injections']+=applied
                    stats['table_admitted_beyond_new']+=admitted and end>after
                    stats['table_admitted_beyond_both']+=admitted and end>max(before,after)
                    stats['table_mixed_above_both_cases']+=mixed>max(before,after)
            for new_lba,new_count in ((N,1),(N-1,2),(N+100,1),(N-1,0),(0,1),((1<<48)+N-1,1)):
                for change in (False,True):
                    _,outside,truncated=descriptor_case(VM,code,rb,idx,new_lba,new_count,change)
                    stats['descriptor_cases']+=1
                    stats['descriptor_mutated']+=change
                    stats['stable_descriptor_controls']+=not change
                    stats['descriptor_outside_capacity']+=outside
                    stats['descriptor_high_lba_truncated']+=truncated
        require(stats['table_admitted_beyond_both']>0 and stats['descriptor_outside_capacity']>0,'counterexample missing')
        summary[profile]=stats
    if len(summary)==2:
        a,b=summary.values()
        require({k:v for k,v in a.items() if k!='image_sha256'}=={k:v for k,v in b.items() if k!='image_sha256'},'profile difference')
    return {'schema':1,'baseline_sha256':p.legacy.SHA,'observed_blocks':N,'profiles':summary,
            'scope':'actual packed local W2 parser; explicit synthetic read-boundary updates, abstract VM stack/carry, selector0',
            'hardware_concurrency_proven':False,'actual_producer_or_invalidation_proven':False,
            'full_packed_qualification':'not-run','hardware_validated':False,'release_approved':False,'image_exported':False}


if __name__=='__main__':
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument('baseline',type=Path);ap.add_argument('phase16',type=Path);ap.add_argument('--profile',choices=PROFILES);args=ap.parse_args()
    print(json.dumps(evaluate(r.load(args.baseline),args.phase16,(args.profile,) if args.profile else PROFILES),sort_keys=True,indent=2))
