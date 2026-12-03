#!/usr/bin/env python3
"""Offline-only JMS56x snapshots and timeline; no controller transport."""
import argparse,json,re
from pathlib import Path
BASE='6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f'
# view, space, address, size, format, owner, lifetime, evidence
FIELDS={
 'w1_uart_gate':('W1b0','XDATA',0xe7e4,1,'uint','logger','runtime','DIAG2D'),
 'w1b1_uart_gate':('W1b1','XDATA',0xd265,1,'uint','logger','runtime','DIAG2F'),
 'w1_fc03':('W1b0','XDATA',0xfc03,1,'uint','unknown MMIO','unknown','DIAG2F'),
 'w1_selector':('W1b1','SFR',0x96,1,'uint','selector','runtime','DIAG2F'),
 'w1_service_registered':('W1b0','XDATA',0xe79c,1,'uint','service ring','command lifetime','E4B-MAIN-LOOP'),
 'w1_service_pending':('W1b0','XDATA',0xe798,2,'bytes','management','command lifetime','Phase22A3'),
 'w1_service_busy':('W1b0','XDATA',0xe787,1,'uint','management','command lifetime','Phase22A3'),
 'w1_ea5b':('W1b0','XDATA',0xea5b,1,'uint','service guard','runtime','E4B-MAIN-LOOP'),
 'w1_c4':('W1b0','SFR',0xc4,1,'uint','unknown latch','unknown','E4B-MAIN-LOOP'),
 'w1_c5':('W1b0','SFR',0xc5,1,'uint','unknown','unknown','E4B open'),
 'w1_a6':('W1b0','SFR',0xa6,1,'uint','unknown selector','unknown','W05 preflight'),
 'w1_fd_status':('W1b0','XDATA',0xfd81,2,'bytes','local status','command lifetime','Phase22A6klm'),
 'w2_e8':('W2','SFR',0xe8,1,'uint','context guard','runtime','DIAG2D'),
 'w2_ie':('W2','SFR',0xa8,1,'uint','interrupt enable','runtime','DIAG2D'),
 'w2_th1':('W2','SFR',0x8d,1,'uint','UART timer reload','runtime','DIAG2E'),
 'w2_scon':('W2','SFR',0x98,1,'uint','UART control','runtime','DIAG2A'),
 'w2_usb_mode':('W2','XDATA',0x7071,1,'uint','mode-dependent setting','runtime','DIAG2E'),
 'w2_df_state':('W2','XDATA',0x3508,1,'uint','vendor service','command lifetime','DIAG6E'),
 'w2_reply_length':('W2','XDATA',0x341c,2,'uint','USB response','command lifetime','DIAG6B'),
 'w2_saved_context':('W2','XDATA',0x34f8,8,'private','operation context','until overwritten','DIAG6E'),
 'w2_vid_pid':('W2','XDATA',0x34ac,4,'bytes','configuration','runtime config','DIAG6F'),
 'w2_serial':('W2','XDATA',0x34e0,20,'private','configuration','runtime config','DIAG6G'),
 'w2_standby':('W2','XDATA',0x4c6d,5,'power','power configuration','runtime config','DIAG6F'),
 'w2_provisioning':('W2','XDATA',0x3fa9,4,'bytes','reported provisioning','runtime','DIAG6G'),
 'w2_rotation':('W2','XDATA',0x4c00,8,'words','reported rotation','runtime','DIAG6G'),
 'w2_limits':('W2','XDATA',0x3f10,4,'bytes','reported limits','runtime','DIAG6H'),
 'w2_queue_cursor':('W2','XDATA',0x3fad,1,'uint','USB queue','runtime','DIAG6E'),
 'w2_queue_slots':('W2','XDATA',0x3faf,32,'private','USB queue','runtime','DIAG6E'),
 'w2_command':('W2','XDATA',0x35d0,32,'private','USB command staging','command lifetime','DIAG6D'),
 'w2_response':('W2','XDATA',0x3a00,256,'private','USB response staging','command lifetime','DIAG6B'),
 'w2_transfer':('W2','XDATA',0x7026,1,'uint','transfer predicate','runtime','DIAG6C'),
 'w2_drain':('W2','XDATA',0x50e2,1,'uint','drain predicate','runtime','DIAG6D'),
 'w2_spi_busy':('W2','XDATA',0x714c,1,'uint','SPI-like predicate','runtime','DIAG6I'),
}
KINDS={'uart_wait','uart_tx','usb_wait','usb_response','usb_disconnect','sata_error','ata_completion','reset','power_transition','unknown'}
SOURCES={'uart','usb','sata','cpu','host'}
PROVENANCE={'synthetic','emulator','passive','imported'}
CLOCKS={'shared','uart','usb','sata','cpu','host'}
def integer(v):
    if type(v) is not int or not 0<=v<=2**63-1:raise ValueError('invalid integer')
    return v
def timing(x):
    if x.get('clock') not in CLOCKS:raise ValueError('invalid clock domain')
    return {'clock':x['clock'],'time_ns':integer(x['time_ns']),'uncertainty_ns':integer(x['uncertainty_ns'])}
def snapshot(x):
    if x.get('baseline_sha256')!=BASE or x.get('provenance') not in PROVENANCE or type(x.get('fields')) is not dict:raise ValueError('invalid snapshot profile')
    out={'baseline_sha256':BASE,'provenance':x['provenance'],'identity_verified':False,**timing(x),'fields':{},'unknown_field_count':len(set(x['fields'])-FIELDS.keys())}
    for key,(view,space,addr,n,fmt,owner,life,evidence) in FIELDS.items():
        f={'view':view,'space':space,'address':f'{addr:04X}','size':n,'owner_candidate':owner,'lifetime_candidate':life,'mutable':True,'evidence':evidence,'physical_confirmed':False,'read_side_effects':'unknown','live_allowed':False,'status':'missing'}
        if key in x['fields']:
            h=x['fields'][key]
            if not isinstance(h,str) or len(h)!=2*n or not re.fullmatch('[0-9a-fA-F]+',h):f['status']='invalid_length_or_encoding'
            elif fmt=='private':f.update(status='redacted')
            else:
                b=bytes.fromhex(h);v=int.from_bytes(b,'big') if fmt=='uint' else list(b) if fmt=='bytes' else [int.from_bytes(b[i:i+2],'big') for i in range(0,n,2)] if fmt=='words' else {'enable':bool(b[0]&1),'raw_timer':int.from_bytes(b[1:],'big')}
                f.update(status='decoded',value=v)
        out['fields'][key]=f
    return out
def compare(a,b):
    a,b=snapshot(a),snapshot(b);changes=[];unavailable=[]
    for k in FIELDS:
        x,y=a['fields'][k],b['fields'][k]
        if x['status']!='decoded' or y['status']!='decoded':unavailable.append(k)
        elif x['value']!=y['value']:changes.append({'field':k,'before':x['value'],'after':y['value']})
    return {'changes':changes,'unavailable':unavailable,'same_physical_device_verified':False,'atomic_snapshot_verified':False}
def event(x):
    if x.get('source') not in SOURCES or x.get('provenance') not in PROVENANCE:raise ValueError('invalid source or provenance')
    kind=x.get('kind');return {'source':x['source'],'provenance':x['provenance'],'kind':kind if isinstance(kind,str) and kind in KINDS else 'unknown',**timing(x)}
def correlate(events,window_ns):
    window_ns=integer(window_ns)
    if len(events)>1000:raise ValueError('too many events')
    ev=[event(x) for x in events];pairs=[]
    for i,a in enumerate(ev):
        for j in range(i+1,len(ev)):
            b=ev[j]
            if a['clock']!=b['clock'] or a['source']==b['source'] or a['provenance']!=b['provenance']:continue
            gap=max(0,abs(a['time_ns']-b['time_ns'])-a['uncertainty_ns']-b['uncertainty_ns'])
            if gap<=window_ns:pairs.append({'event_indices':[i,j],'minimum_gap_ns':gap,'causality':'not established'})
    return {'events':ev,'nearby_pairs':pairs,'clock_alignment':'caller supplied; not verified','window_ns':window_ns}
def report(x):
    if x.get('schema')!='orico.diag.v1' or x.get('baseline_sha256')!=BASE:raise ValueError('invalid session schema/profile')
    snaps=x.get('snapshots',[]);events=x.get('events',[])
    if type(snaps) is not list or len(snaps)>32 or type(events) is not list:raise ValueError('invalid session size')
    decoded=[snapshot(s) for s in snaps];timeline=correlate(events,x.get('window_ns',0))
    observations=[]
    for i,s in enumerate(decoded):
        f=s['fields']
        for k,mask in [('w2_transfer',1),('w2_drain',255),('w2_spi_busy',255)]:
            if f[k]['status']=='decoded' and f[k]['value']&mask:observations.append({'snapshot':i,'field':k,'interpretation':'nonzero wait predicate; duration and cause unknown'})
    return {'schema':'orico.diag.report.v1','baseline_sha256':BASE,'live_transport':'blocked','snapshots':decoded,'comparisons':[compare(a,b) for a,b in zip(snaps,snaps[1:])],'timeline':timeline,'observations':observations,'root_cause':'not established','unknown_subsystems':['DMA descriptor ownership','watchdog/reset cause','physical SATA port mapping','UART clock and pinmux','C4 clear/C5 semantics','atomic capture']}
def human(r):
    return '\n'.join(['ORICO offline diagnostic report','Live transport: BLOCKED',f"Snapshots: {len(r['snapshots'])}",f"Events: {len(r['timeline']['events'])}",f"Candidate temporal correlations: {len(r['timeline']['nearby_pairs'])}",f"Changed decoded fields: {sum(len(x['changes']) for x in r['comparisons'])}",f"Nonzero wait predicates: {len(r['observations'])}",'Root cause: NOT ESTABLISHED','Unknown: '+', '.join(r['unknown_subsystems'])])
def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('input',type=Path);p.add_argument('--human',action='store_true');a=p.parse_args()
    if not a.input.is_file() or a.input.stat().st_size>8*1024*1024:raise ValueError('regular bounded session file required')
    r=report(json.loads(a.input.read_text(encoding='utf-8')));print(human(r) if a.human else json.dumps(r,sort_keys=True,indent=2))
if __name__=='__main__':main()
