#!/usr/bin/env python3
"""Import stock UART captures and pinned E4B probe reports, entirely offline."""
import argparse,collections,hashlib,json,re
from pathlib import Path
from diag_session import BASE,CLOCKS,PROVENANCE,integer,event,report
from uart_catalog import decode
CAT_SHA='704f593cce46cac76aa386ae185d3cbdf8f16a32a7584af38c1b150de1f339d8'
REASONS={'ok','unmapped-code','unmodeled-sfr','unmodeled-xdata','unknown-movx-page','reserved-opcode','unmodeled-reti','divide-by-zero','bad-argument','unknown-mask-rom'}
WAITS={'W1b0':{0x9d00,0x9d11,0xa607,0xa610,0xa8e1,0xa960},'W1b1':{0x212a,0x213b,0x24cb,0x24d4,0x25bd,0x263b},'W2':{0xdcd9,0xdcdb,0xdce4,0xdce6,0xdcef,0xdcf1,0x9b95,0x9b98,0x9b99,0xb994,0xb997,0xb998,0xb99a,0xb99d,0xb99e,0xb9a0,0xb9a1,0xdede,0xdee1,0xdee2}}
WATCH={'W1b0':{0xea5b:'EA5B',0xe79c:'service registration',0xe7e4:'UART gate'},'W1b1':{0xd265:'UART gate'},'W2':{0x7026:'transfer predicate',0x50e2:'drain predicate',0x714c:'SPI-like predicate',0x7071:'mode setting'}}
def bounded(v,maxv):
    n=integer(v)
    if n>maxv:raise ValueError('integer outside contract')
    return n
def native(x):
    if x.get('image_sha256')!=BASE or x.get('hardware_validated') is not False or x.get('mapping')!='experimental-flat-offset-0':raise ValueError('unsupported probe profile')
    bank=bounded(x['bank'],1);window=bounded(x['window'],2)
    if window not in (1,2):raise ValueError('invalid window')
    view=f'W1b{bank}' if window==1 else 'W2';trace=x.get('trace');bus=x.get('xdata_trace',[])
    if not isinstance(trace,list) or not isinstance(bus,list) or len(trace)>100000 or len(bus)>100000:raise ValueError('bounded trace arrays required')
    counts=collections.Counter();waits={};traps=[]
    for i,r in enumerate(trace):
        pc=bounded(r['pc'],65535);bounded(r['next_pc'],65535);reason=r['reason']
        if reason not in REASONS or r['space'] not in ('none','code','sfr','xdata'):raise ValueError('unknown trace enum')
        if r['opcode'] is not None:bounded(r['opcode'],255)
        counts[reason]+=1
        if pc in WAITS[view] and reason=='ok' and r.get('event')!='irq-entry':
            q=waits.setdefault(f'{pc:04X}',{'count':0,'first_trace_index':i});q['count']+=1;q['last_trace_index']=i
        if reason!='ok':traps.append({'index':i,'pc':f'{pc:04X}','reason':reason})
    observations={};last=-1
    for row in bus:
        if not isinstance(row,(list,tuple)) or len(row)!=5:raise ValueError('invalid bus tuple')
        tick,op,addr,value,outcome=row;tick=integer(tick);addr=bounded(addr,65535)
        if tick<last or op not in ('read','write','event') or outcome not in ('ok','unmapped','denied'):raise ValueError('invalid bus trace')
        last=tick
        if value is not None:bounded(value,255)
        if addr in WATCH[view]:
            q=observations.setdefault(f'{addr:04X}',{'label':WATCH[view][addr],'counts':{},'last_tick':tick});q['counts'][op+':'+outcome]=q['counts'].get(op+':'+outcome,0)+1;q['last_tick']=tick
            if outcome=='ok' and value is not None:q['last_observed_value']=value
    if x.get('stop') not in ('budget','breakpoint','trap'):raise ValueError('invalid stop')
    return {'schema':'orico.diag.native.v1','baseline_sha256':BASE,'view':view,'bank':bank,'provenance':'emulator','stop':x['stop'],'reported_steps':integer(x['steps']),'trace_rows':len(trace),'reason_counts':dict(counts),'wait_pc_observations':waits,'traps':traps,'selected_bus_observations':observations,'time_basis':'trace indices and separate modeled bus ticks; no ns conversion or PC-to-bus alignment','root_cause':'not established','live_transport':'blocked'}
def clocks(raw):
    result=[]
    for m in re.finditer(rb'(?:(?<=\n)|(?<=\r)|\A)clk=([0-9A-Fa-f]*)',raw):
        n=len(m[1]);r={'start':m.start(),'end':m.end(),'hex_digits':n,'status':'candidate_complete' if n==14 else 'partial' if n<14 else 'overlong','view_candidates':['W1b0','W1b1'],'physical_baud_confirmed':False}
        if n==14:r['opaque_bytes']={f'{a:04X}':int(m[1][i*2:i*2+2],16) for i,a in enumerate(range(0xfce6,0xfcdf,-1))}
        result.append(r)
    return result
def uart(raw,cat_bytes,spans=(),provenance='imported'):
    if len(raw)>65536 or hashlib.sha256(cat_bytes).hexdigest()!=CAT_SHA:raise ValueError('bounded stock capture and exact local catalog required')
    if provenance not in PROVENANCE or len(spans)>1000:raise ValueError('invalid provenance or spans')
    cat=json.loads(cat_bytes);assert cat['baseline_sha256']==BASE
    clean=[];last=0
    for s in spans:
        lo=bounded(s['start'],len(raw));hi=bounded(s['end'],len(raw));t0=integer(s['start_ns']);t1=integer(s['end_ns']);u=integer(s['uncertainty_ns'])
        if lo<last or hi<=lo or t1<t0 or s['clock'] not in CLOCKS:raise ValueError('invalid ordered timestamp span')
        last=hi;mid=(t0+t1)//2;unc=integer(max(mid-t0,t1-mid)+u);clean.append((lo,hi,mid,unc,s['clock']))
    # Raw bytes and matched text omitted; candidate addresses retained. A match is not execution proof.
    matches=decode(cat,raw);cs=clocks(raw)
    if len(matches)+len(cs)>1000:raise ValueError('too many matches; split capture preserving local offsets')
    events=[];items=[]
    for m in matches:
        r={'start':m['start'],'end':m['end'],'candidates':m['candidates'],'event_index':None}
        for lo,hi,mid,unc,clock in clean:
            if lo<=r['start'] and r['end']<=hi:
                r['event_index']=len(events);events.append(event({'source':'uart','provenance':provenance,'kind':'unknown','clock':clock,'time_ns':mid,'uncertainty_ns':unc}));break
        items.append(r)
    return {'schema':'orico.diag.uart.v1','baseline_sha256':BASE,'capture_length':len(raw),'provenance':provenance,'literal_matches':items,'clock_candidates':cs,'events':events,'timestamp_policy':'only fully contained explicit spans; midpoint with full span uncertainty; no inferred per-byte time','live_transport':'blocked','root_cause':'not established'}
def read_file(p,limit):
    if not p.is_file() or p.stat().st_size>limit:raise ValueError('regular bounded input file required')
    b=p.read_bytes()
    if len(b)>limit:raise ValueError('input size changed')
    return b
def main():
    p=argparse.ArgumentParser(description=__doc__);sub=p.add_subparsers(dest='mode',required=True)
    n=sub.add_parser('native');n.add_argument('input',type=Path)
    u=sub.add_parser('uart');u.add_argument('capture',type=Path);u.add_argument('catalog',type=Path);u.add_argument('--spans',type=Path);u.add_argument('--provenance',choices=sorted(PROVENANCE),default='imported')
    a=p.parse_args()
    if a.mode=='native':r=native(json.loads(read_file(a.input,32*1024*1024)))
    else:r=uart(read_file(a.capture,65536),read_file(a.catalog,2*1024*1024),json.loads(read_file(a.spans,512*1024)) if a.spans else [],a.provenance)
    print(json.dumps(r,sort_keys=True,indent=2))
if __name__=='__main__':main()
