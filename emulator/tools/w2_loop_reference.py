"""Independent Phase16 continuous B575 -> W2 foreground-loop witnesses.
Synthetic initial caller frame, explicit bounded read observations and events.
No automatic readiness, hardware I/O or native reset qualification.
"""
import argparse,ctypes as ct,hashlib,itertools,json,subprocess,tempfile,zipfile,sys
from pathlib import Path
from collections import Counter
from emulator.tools.w2_b575_reference import BASELINE,ARCHIVE,FILES,sha,digest

# Explicit hypotheses, not physical reset defaults. 3400..350B and 4C59
# are synthetic initial values; other zero values are separate MMIO inputs.
# 7058=54 and 7CFF=17 have independent non-atomic DIAG read observations.
INITIAL_ZERO=(0x0001,0x0017,0x5082,0x7072,0x70f3,0x7280,
    0x3400,0x3401,0x3402,0x3403,0x3414,0x3415,0x3416,0x3417,0x3484,
    0x3405,0x3404,0x3509,0x350b,0x4c59,0x5056,0x5023,0x5027,0x502b,
    0x502f,0x5033,0x5037,0x503b,0x503f,0x704a,0x7033,0x70f5,0x5064,
    0x5065,0x5085,0x50ec,0x5084,0x5009,0x5008,0x5080)
# Sites frozen after exploratory runs; values always from explicit observations
# or preceding actual CPU writes. No default RAM or arbitrary register access.
SITES=frozenset((int(pc,16),op,int(a,16)) for line in """
4a2c r 5009
4a52 r 5008
4a7a r 5008
4a8e r 5008
4a97 w 5004
4aa2 r 0002
4aaf r 5080
4ad4 r 5080
4b2c r 5008
5904 r 3400
5908 r 3401
590c r 3402
5910 r 3403
5916 r 3414
591a r 3415
591e r 3416
5922 r 3417
5928 r 3484
592e r 3405
5934 r 3404
593a r 3509
5940 r 350b
744d w 0040
7450 w 0041
7453 w 0042
7456 w 0043
745a w 0044
745f w 0046
7461 w 0047
7465 w 004b
746b w 004f
746f r 35b5
7475 w 0070
7477 w 0071
7482 w 0076
7486 w 0077
748b w 0080
748d w 0081
7498 w 0086
749c w 0087
7c66 w 4ac1
7c68 w 4ac2
7c6e w 7e25
7c72 r 7e25
7c7e r 0002
7c85 r 7054
7c88 w 7054
7c8e w 7c04
7c92 r 7058
7f60 r 35b2
7fd3 r 7e26
861e r 7054
8621 w 7054
8627 w 7c04
862b r 7058
8633 w 4ff8
863b w 4ff8
863f r 4ff9
8647 r 4ff8
864c w 3463
8650 w 7cd8
865e r 7cd8
866b r 7cff
867e w 7ce1
8682 r 7cff
8695 w 7e26
992f w 5010
9934 w 5013
9939 w 5015
993e w 5010
9943 w 5013
9949 w 5015
994f w 5010
9954 w 5013
995a w 5015
995f w 5010
9964 w 5013
996a w 5015
9970 w 5010
9975 w 5013
997b w 5015
9981 w 5010
9986 w 5013
998c w 5015
aaf1 w 0008,0009,000a,000b,0018,0019,001a,001b,3406,3407,3408,3409,340a,340b,340c,340d,340e,340f,3410,3411,3412,3413,3414,3415,5000,5001,5002,5003,5010,5011,5012,5013,7cd8,7cd9,7cda,7cdb,7cdc,7cdd,7cde,7cdf
ad5a w 3513
ad5e w 3450
ad62 w 34a0
ad71 w 3510,3511,3512
ad7e w 350d,350e,350f
ad8a w 7cdd
b3dc w 3488,3489,348a,348b,348c,348d,348e,348f,3490,3491,3492,3493,3494,3495,3496
b3ea w 4c1c,4c1d,4c1e,4c1f,4c20,4c21,4c22,4c23,4c24,4c25,4c26,4c27,4c28,4c29,4c2a
b3f6 w 4c32
b3f8 w 4c33
b3fc r 4c59
b3ff w 4c59
b405 w 3457
b409 w 3458
b582 r 7cff
b5a8 w 3515
b89c r 7e27
b942 w 3461
b946 r 7033
b95d w 70fd
b963 w 7cf5
b967 w 7cf6
b96b w 7cf7
b96f r 70f5
b972 w 70f5
babd w 5051
bac1 r 5056
bac4 w 5056
badd w 5048
bae0 w 5049
bae2 w 504a
bae4 w 504b
bae8 r 704a
baeb w 704a
bcbe r 502b
bcc1 w 502b
bcc2 r 502b
bcc5 w 502b
bccc r 5033
bccf w 5033
bcd0 r 5033
bcd3 w 5033
bcd7 r 5037
bcda w 5037
bcdb r 5037
bcde w 5037
bce5 r 503f
bce8 w 503f
bce9 r 503f
bcec w 503f
bed6 w 7203
bee0 r 70f3
bee3 w 70f3
bee8 w 4c43
beec w 4c44
bef5 w 7e10
c017 w 0000
c01b w 0004
c031 w 0108
c034 w 0109
c036 w 010a
c038 w 010b
c03c r 0017
c03f w 0017
c101 w 35b4
c106 w 341a
c108 w 341b
c10c w 35b5
c111 w 3406
c116 w 3419
c480 w 3462
c484 r 5064
c487 w 5064
c489 r 5065
c48c w 5065
c490 r 5085
c493 w 5085
c497 r 50ec
c49a w 50ec
c49e r 5084
c4a1 w 5084
c6ba r 7280
cdd8 r 7e10
cdde r 5084
cde1 w 5084
d0c3 r 5023
d0c6 w 5023
d0c7 r 5023
d0ca w 5023
d0ce r 5027
d0d1 w 5027
d0d2 r 5027
d0d5 w 5027
d3b7 w 0082
d3b8 r 0082
d3bb w 0082
d3bf w 0083
d3c5 w 0084
d3cb w 000c
d52e r 7e08
d69b w 3424
d69d w 3425
d69f w 3426
d6a1 w 3427
d6a3 w 3428
d6a5 w 3429
d741 r 70f3
d744 w 70f3
d7e4 w 5050
d7e8 w 5054
d7ee w 5051
d8c6 r 7072
d8c9 w 7072
d8ca r 7072
d8cd w 7072
d8ce r 7072
d8d1 w 7072
d8e3 w 0072
d8e4 r 0072
d8e7 w 0072
d8eb w 0073
d8f1 w 0074
d8f8 w 008a
d8fa w 008a
d8ff w 007a
d901 w 007a
d906 r 0002
d981 r 5082
d984 w 5082
d985 r 5082
d988 w 5082
d9e9 w 7026
d9eb w 7026
da3b r 5082
da3e w 5082
da3f r 5082
da42 w 5082
da82 w 504c
da85 w 504d
da88 w 504e
da8a w 504f
dac8 w 010c
dacb w 010d
dace w 010e
dad0 w 010f
dafe w 7e08
db0b w 7e27
db73 w 5004
db75 w 5005
db77 w 5006
db79 w 5007
db80 w 000c
db82 w 000d
db84 w 000e
db86 w 000f
dc28 r 503b
dc2b w 503b
dc2c r 503b
dc2f w 503b
dc34 r 502f
dc37 w 502f
dc38 r 502f
dc3b w 502f
dca8 w 3422
dcab w 3423
dd26 w 35b2
dd2a w 35b3
dd46 w 3422
dd48 w 3423
ddbb r 0001
ddbe w 0001
deb9 w 7008
""".splitlines() if line for pc,op,addresses in (line.split(),) for a in addresses.split(','))
TURNS=64

def load_inputs(backup,archive,root):
    with zipfile.ZipFile(backup) as z:
        raws=[z.read(n) for n in z.namelist() if n.endswith(('orico_spi_1.bin','orico_spi_2.bin'))]
        if len(raws)!=2 or raws[0]!=raws[1] or len(raws[0])!=524288 or sha(raws[0])!=BASELINE:raise ValueError('baseline mismatch')
    if sha(archive.read_bytes())!=ARCHIVE:raise ValueError('archive mismatch')
    with zipfile.ZipFile(archive) as z:
        for p,h in FILES.items():
            b=z.read(p)
            if sha(b)!=h:raise ValueError('reference member mismatch')
            dest=root/p;dest.parent.mkdir(parents=True,exist_ok=True);dest.write_bytes(b)
    sys.path.insert(0,str(root/'phase14'));from test_lift import CPU,R,W
    lib=root/'w2.so'
    subprocess.run(['gcc','-std=c11','-O0','-Wall','-Wextra','-Werror','-pedantic','-fPIC','-shared','-I'+str(root/'phase14'),'-I'+str(root/'phase15'),str(root/'phase15/out/w2_lift_LOCAL.c'),'-o',str(lib)],check=True)
    dll=ct.CDLL(str(lib));dll.w2_step.argtypes=[ct.POINTER(CPU)];dll.w2_step.restype=ct.c_int
    codes=[(ct.c_uint8*0xdf65).from_buffer_copy(raws[0][off:off+0xdf65]) for off in (0x10000,0x30000)]
    return CPU,R,W,dll,codes

def run(env,bank,psw,x2,x58,status,config,delay,events,omit=None):
    CPU,R,W,dll,codes=env
    c=CPU();c.pc=0xb575;c.code=codes[bank];c.code_size=len(codes[bank]);c.put(0x81,0x6f);c.push_pc(0x7c5c)
    c.put(0xd0,psw*8);c.put(0xa8,4);c.put(0x98,0x52)
    mem=dict.fromkeys(INITIAL_ZERO,0);mem.update({2:x2,0x7054:0xfb,0x7058:x58,0x7cff:status,0x4ff9:config})
    unused=set(mem);consumed={};trace=[];fault=[];roots=[];callbacks=[];returns=[];tx=[];external=[]
    if omit is not None:del mem[omit];unused.remove(omit)
    steps=0;pending=None;site=0;entered=False;calls=[]
    @R
    def read(_,a,p):
        key=(site,'r',a)
        if key not in SITES or a not in mem:
            fault.append(key);return 1
        if a in unused:unused.remove(a);consumed[a]=(site,len(trace))
        v=mem[a];trace.append((site,'r',a,v));p[0]=v;return 0
    @W
    def write(_,a,v):
        key=(site,'w',a)
        if key not in SITES:fault.append(key);return 1
        unused.discard(a);mem[a]=v;trace.append((site,'w',a,v));return 0
    c.xread=read;c.xwrite=write
    diag=not (x2&16) and bool(x58&16)
    for _ in range(16000):
        if c.pc==0x7c5c and not entered:
            assert c.get(0x81)==0x6f and c.get(0x86)==0
            assert mem.get(0x3515)==1 if status&3==3 else 0x3515 not in mem
            entered=True
        if c.pc==0x7c6f:
            assert entered and c.get(0x81)==0x6f and c.get(0x86)==0
            pair=(c.get(0x68)*256+c.get(0x69),c.get(0x6c)*256+c.get(0x6d))
            roots.append((steps,*pair,c.get(0xa8)))
            n=len(roots)
            if n==TURNS+1:stop='turns';break
            if events and n==4:
                a=0x7e27 if diag else 0x7e10;old=0x0a if diag else 0x0c
                assert mem[a]==old and pair[0]==(0xb899 if diag else 0xcdd5)
                mem[a]=0;external.append((n,a,old,0))
            if events and n==7 and not diag:
                assert pair[0]==0x4a29 and mem[0x5008]==0
                mem[0x5008]=4;external.append((n,0x5008,0,4))
        if pending is not None and steps>=pending:
            assert c.get(0x98)==0x50;c.put(0x98,0x52);pending=None
        site=c.pc;rc=dll.w2_step(ct.byref(c))
        if rc:
            assert rc==-3 and fault and c.pc==site;stop='missing';break
        steps+=1
        if site in (0xdce1,0xdcf7):
            assert c.get(0x98)==0x50 and pending is None
            tx.append((site,steps));pending=steps+delay if delay is not None else None
        if site==0x5aeb:
            sp=c.get(0x81);assert sp==0x71
            ret=c.iram[sp]*256+c.iram[sp-1];assert ret in (0x7cdd,0x7ced)
            callbacks.append((len(roots),ret,c.pc));calls.append(ret)
        if c.pc in (0x7cdd,0x7ced):
            # Actual callback RET, not manual PC/SP assignment.
            assert calls and c.pc==calls.pop() and c.get(0x81)==0x6f
            returns.append((len(roots),site,c.pc))
    else:stop='budget'
    if omit is None and delay is not None:
        assert stop=='turns', (psw,x2,x58,status,config,delay,events,stop,hex(c.pc),fault)
        assert len(roots)==TURNS+1 and not calls and len(callbacks)==len(returns)==2*TURNS
        first=[r[1] for r in roots]
        if diag:
            expected=[0xc6ac]+[0xb899]*(3 if events else TURNS)+([0xd53f]*(TURNS-3) if events else [])
        else:
            expected=[0xc6ac,0xbece]+([0xcdd5]*2+[0x4a29]*3+[0xdaf9]+[0xd52b]*(TURNS-7) if events else [0xcdd5]*(TURNS-1))
        assert first==expected,(first,expected)
        assert [r[2] for r in roots]==[0x8618]+[0x7f5d]*TURNS
        assert [t[2] for t in callbacks if t[1]==0x7cdd]==([0xdb06]+expected[1:-1] if diag else expected[:-1])
        assert [t[2] for t in callbacks if t[1]==0x7ced]==[0x8618]+[0x7f5d]*(TURNS-1)
    elif delay is None:
        assert stop=='budget' and c.pc in (0xdcd9,0xdcdb) and len(tx)==1 and not roots and not trace
        stop='wait'
    else:
        assert stop=='missing' and fault==[(site,'r',omit)],(omit,stop,fault)
    row={'psw':psw,'x2':x2,'x58':x58,'status':status,'config':config,'delay':delay,'events':events,'omit':omit,'stop':stop,'pc':c.pc,
         'steps':steps,'turns':max(0,len(roots)-1),'callback_entries':len(callbacks),'callback_returns':len(returns),
         'external_events':external,'tx_count':len(tx),'final_callback':roots[-1][1:3] if roots else None,
         'trace_sha256':digest(trace),'root_sha256':digest(roots),'callback_sha256':digest([callbacks,returns]),
         'state_sha256':digest([list(c.iram),list(c.sfr),sorted(mem.items()),c.pc,pending]),'fault':fault}
    return row,consumed,trace

def execute(backup,archive,root):
    env=load_inputs(backup,archive,root)
    cases=list(itertools.product(range(4),(0,16),(0,0x54),(0,0x17),(0,1),(2,9),(False,True)))
    rows=[];negative=[];omission_count=0;omission_sites=set()
    for bank in (0,1):
        rows.append([run(env,bank,*case)[0] for case in cases])
        neg=[]
        # Every actually consumed initial observation in each distinct path
        # has an individual omission control with an identical trace prefix.
        for case in ((0,16,0,0,0,2,True),(0,0,0,0x17,1,2,True),
                     (0,0,0x54,0x17,1,2,True)):
            good,consumed,trace=run(env,bank,*case)
            for a,(site,n) in sorted(consumed.items()):
                bad,_,prefix=run(env,bank,*case,omit=a)
                assert bad['fault']==[(site,'r',a)] and prefix==trace[:n]
                neg.append(bad);omission_sites.add((site,a))
        for psw in range(4):neg.append(run(env,bank,psw,0,0x54,0x17,0,None,False)[0])
        negative.append(neg)
    assert rows[0]==rows[1] and negative[0]==negative[1]
    allrows=rows[0]+rows[1];allneg=negative[0]+negative[1]
    counts=Counter(r['stop'] for r in allrows+allneg)
    finals=Counter('%04X/%04X'%tuple(r['final_callback']) for r in allrows)
    result={'baseline_sha256':BASELINE,'reference_archive_sha256':ARCHIVE,
            'reference_source_sha256':FILES['phase15/out/w2_lift_LOCAL.c'],
            'cases':len(allrows)+len(allneg),'complete_sessions':len(allrows),
            'complete_turns':sum(r['turns'] for r in allrows),
            'callback_entries':sum(r['callback_entries'] for r in allrows),
            'callback_returns':sum(r['callback_returns'] for r in allrows),
            'steps':sum(r['steps'] for r in allrows+allneg),
            'outcomes':dict(counts),'final_callbacks':dict(finals),
            'explicit_external_events':sum(len(r['external_events']) for r in allrows),
            'omission_sites':len(omission_sites),'allowed_accesses':len(SITES),
            'matrix_sha256':digest([rows,negative]),
            'representative_rows':[r for r in rows[0] if r['psw']==0 and r['status']==0x17 and r['config']==0 and r['delay']==2 and (r['x2'],r['x58']) in ((16,0),(0,0),(0,0x54))],
            'compiler':subprocess.check_output(['gcc','--version'],text=True).splitlines()[0],
            'hardware_validated':False,'scope':'independent synthetic B575 caller to 64 actual foreground turns; explicit observations/events; not native reset or physical transport'}
    return result

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('backup',type=Path);p.add_argument('archive',type=Path);p.add_argument('--out',required=True,type=Path);a=p.parse_args()
    with tempfile.TemporaryDirectory() as td:r=execute(a.backup,a.archive,Path(td))
    with a.out.open('x') as f:json.dump(r,f,sort_keys=True,indent=2);f.write('\n')
    print({k:v for k,v in r.items() if k!='representative_rows'})
if __name__=='__main__':main()
