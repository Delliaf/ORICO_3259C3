"""Owner-local Phase16 W2 721D -> AA01/9616 retry reference.
Synthetic loop admission, explicit timer observations. No hardware/native proof.
"""
import argparse, ctypes as ct, hashlib, itertools, json, subprocess, sys, tempfile, zipfile
from collections import Counter
from pathlib import Path
BASELINE='6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f'
ARCHIVE='1858c9636a20f107a8313d41a0ef2d89d6679f7aa39408e93c6211ecd02a3998'
FILES={'phase14/test_lift.py':'728d10983f925b9c2837cb33913d16796aedf42ff96604da47a4b0c1bbddad8d','phase14/w1_cpu.h':'658e1a8059d9a7d5f606248d734b44b5dcd719d5da7b54a36e37176d7e87aba2','phase15/w2_cpu.h':'1e4930d18b25b744143d3e84ba2f3fe4d2bcc65aabd3e416227ad300e9186e55','phase15/out/w2_lift_LOCAL.c':'449ae6201bf410cf23d4a6ededb790dd42b226457834a3faf4ad3f478364a463'}
def sha(b):return hashlib.sha256(b).hexdigest()
def digest(x):return sha(json.dumps(x,sort_keys=True,separators=(',',':')).encode())
LOG=tuple(zip((0x5904,0x5908,0x590c,0x5910,0x5916,0x591a,0x591e,0x5922,0x5928,0x592e,0x5934,0x593a,0x5940),(0x3400,0x3401,0x3402,0x3403,0x3414,0x3415,0x3416,0x3417,0x3484,0x3405,0x3404,0x3509,0x350b)))
def oracle(status,limit,initial,pending,x58,expire):
    trace=[]; roots=[]; calls=[]; events=[]; tx=[]; cb=0x721d; reg=initial; count=0; timer=0; waited=False
    def r(pc,a,v):trace.append((pc,'r',a,v))
    def w(pc,a,v):trace.append((pc,'w',a,v))
    for turn in range(16):
        roots.append(cb)
        if cb==0x9616 and expire and waited:
            assert timer==3;events.append((turn,3,0));timer=0;waited=False
        r(0x7c72,0x7e25,20);r(0x7c7e,2,0);r(0x7c85,0x7054,0xfb);w(0x7c88,0x7054,0xfb);w(0x7c8e,0x7c04,0x44);r(0x7c92,0x7058,x58)
        calls.append(cb)
        if cb==0x721d:
            r(0x7220,0x35b3,pending);tx.extend((0x70,0x64,0x61));w(0xdd26,0x35b2,0);w(0xdd2a,0x35b3,0);w(0x7240,0x7034,0);cb=0xaa01
        elif cb==0xaa01:
            r(0xaa04,0x7cff,status);k=status&3
            if k==1:r(0xaa1d,0x34a0,limit);r(0xaa24,0x7cfa,reg)
            elif k==2:r(0xaa35,0x7cfa,reg)
            else:r(0xaa17,0x7cfa,reg)
            if k==2 or (k==1 and limit<2):
                w(0xaa38,0x7cfa,reg&0xfd);r(0xaa39,0x7cfa,reg&0xfd);w(0xaa3c,0x7cfa,reg|2);reg|=2
            else:
                w(0xaa2b,0x7cfa,reg&0xfe);r(0xaa2c,0x7cfa,reg&0xfe);w(0xaa2f,0x7cfa,reg|1);reg|=1
            w(0xaa48,0x7e10,3);timer=3;cb=0x9616
        else:
            assert cb==0x9616;r(0x9619,0x7e10,timer)
            if timer:waited=True
            else:
                r(0x961f,2,0);tx.extend((0x63,0x74,0x72));r(0x9635,0x7034,count);count=(count+1)&255;w(0x9637,0x7034,count);w(0x963c,0x346c,0);r(0x9640,0x7034,count)
                if count==5:return trace,roots,calls,events,tx,count,reg,0x9644
                w(0x965a,0x7e10,3);timer=3;cb=0xaa01
        for pc,a in LOG:r(pc,a,0)
    roots.append(cb)
    return trace,roots,calls,events,tx,count,reg,0x7c6f

def run(env,bank,psw,status,limit,reg,pending,x58,expire,delay,omit=None):
    CPU,R,W,dll,codes=env
    wanted,roots,calls,events,tx,count,final,stop=oracle(status,limit,reg,pending,x58,expire)
    c=CPU();c.pc=0x7c6f;c.code=codes[bank];c.code_size=len(codes[bank]);c.put(0x81,0x6f);c.put(0xd0,psw*8);c.put(0xa8,0x84);c.put(0x98,0x52);c.put(0x20,0x80);c.put(0x68,0x72);c.put(0x69,0x1d)
    mem={a:0 for _,a in LOG};mem.update({0x7e25:20,2:0,0x7054:0xfb,0x7058:x58,0x35b3:pending,0x35b2:0xa5,0x7cfa:reg,0x7cff:status,0x34a0:limit,0x7034:0xa5,0x346c:0xa5})
    if omit is not None:del mem[omit]
    actual=[];fail=[];site=0;steps=0;due=None;root=[];entered=[];returned=[];seen_events=[];sent=[];eidx=0
    @R
    def read(_,a,p):
        if len(actual)>=len(wanted) or a not in mem or wanted[len(actual)]!=(site,'r',a,mem[a]):fail.append((site,'r',a));return 1
        p[0]=mem[a];actual.append((site,'r',a,mem[a]));return 0
    @W
    def write(_,a,v):
        t=(site,'w',a,v)
        if len(actual)>=len(wanted) or wanted[len(actual)]!=t:fail.append(t);return 1
        actual.append(t);mem[a]=v;return 0
    c.xread=read;c.xwrite=write
    for _ in range(4096):
        if c.pc==0x9644:
            assert stop==c.pc and c.get(0x81)==0x71 and c.iram[0x70]==0xdd and c.iram[0x71]==0x7c;out='threshold';break
        if c.pc==0x7c6f:
            assert c.get(0x81)==0x6f and c.get(0x86)==0 and not(c.get(0x22)&1)
            cb=(c.get(0x68)<<8)|c.get(0x69);n=len(root);assert cb==roots[n];root.append(cb)
            if n==16:assert stop==c.pc;out='retained';break
            if eidx<len(events) and events[eidx][0]==n:
                assert cb==0x9616 and mem[0x7e10]==3;mem[0x7e10]=0;seen_events.append(events[eidx]);eidx+=1
        if due is not None and steps==due:
            assert c.get(0x98)==0x50;c.put(0x98,0x52);due=None
        site=c.pc;rc=dll.w2_step(ct.byref(c))
        if rc:assert rc==-3 and fail and c.pc==site;out='missing';break
        steps+=1
        if site==0xdce1:
            assert c.get(0x98)==0x50 and due is None
            sent.append(c.get(0x99));due=steps+delay if delay is not None else None
        if site==0x5aeb:
            assert c.get(0x81)==0x71 and c.iram[0x70]==0xdd and c.iram[0x71]==0x7c
            entered.append(c.pc);assert entered[-1]==calls[len(entered)-1]
        if c.pc==0x7cdd:
            assert c.get(0x81)==0x6f and len(entered)==len(returned)+1;returned.append(site)
    else:out='wait'
    if omit is not None:
        assert out=='missing' and fail==[wanted[len(actual)][:3]] and fail[0][2]==omit,(omit,out,fail)
    elif delay is None:
        assert out=='wait' and c.pc in (0xdcd9,0xdcdb) and sent==tx[:1] and mem[0x35b3]==pending
    else:
        assert out==('threshold' if expire else 'retained') and actual==wanted and root==roots and entered==calls and sent==tx and seen_events==events,(out,hex(c.pc),fail,len(actual),len(wanted),root,roots)
        assert len(returned)==len(calls)-int(expire) and mem[0x7034]==count and mem[0x7cfa]==final and mem[0x35b3]==mem[0x35b2]==0 and c.get(0xa8)==4
    return {'outcome':out,'steps':steps,'returns':len(returned),'entries':len(entered),'events':len(seen_events),'writes':sum(t[1]=='w' for t in actual),'reads':sum(t[1]=='r' for t in actual),'tx':len(sent),'pc':c.pc,'trace_sha256':digest(actual),'state_sha256':digest([list(c.iram),list(c.sfr),sorted(mem.items()),c.pc,due]),'fail':fail}

def execute(backup,archive,root):
    if sha(archive.read_bytes())!=ARCHIVE:raise ValueError('archive mismatch')
    with zipfile.ZipFile(backup) as z:
        raw=[z.read(n) for n in z.namelist() if n.endswith(('orico_spi_1.bin','orico_spi_2.bin'))]
        if len(raw)!=2 or raw[0]!=raw[1] or len(raw[0])!=524288 or sha(raw[0])!=BASELINE:raise ValueError('baseline mismatch')
    with zipfile.ZipFile(archive) as z:
        for path,h in FILES.items():
            b=z.read(path)
            if sha(b)!=h:raise ValueError('member mismatch')
            p=root/path;p.parent.mkdir(parents=True,exist_ok=True);p.write_bytes(b)
    sys.path.insert(0,str(root/'phase14'));from test_lift import CPU,R,W
    lib=root/'w2.so';subprocess.run(['gcc','-std=c11','-O0','-Wall','-Wextra','-Werror','-pedantic','-fPIC','-shared','-I'+str(root/'phase14'),'-I'+str(root/'phase15'),str(root/'phase15/out/w2_lift_LOCAL.c'),'-o',str(lib)],check=True)
    dll=ct.CDLL(str(lib));dll.w2_step.argtypes=[ct.POINTER(CPU)];dll.w2_step.restype=ct.c_int
    codes=[(ct.c_uint8*0xdf65).from_buffer_copy(raw[0][off:off+0xdf65]) for off in (0x10000,0x30000)];env=(CPU,R,W,dll,codes)
    cases=[(0,v,2,0xa4,3,0x54,True,2,None) for v in range(256)]
    cases += [(0,1,v,0x59,1,0,False,2,None) for v in range(256)]
    cases += [(*p,None) for p in itertools.product(range(4),(0,1,2,3),(0,2),(0,255),(1,3),(0,0x54),(False,True),(2,9))]
    controls=(0,1,2,0xa4,3,0x54,True,2,None)
    cases += [controls[:-1]+(a,) for a in (0x7e25,2,0x7054,0x7058,0x35b3,0x7cff,0x34a0,0x7cfa,0x3400)]
    cases += [(b,1,2,0xa4,3,0x54,True,None,None) for b in range(4)]
    rows=[[run(env,b,*case) for case in cases] for b in (0,1)];assert rows[0]==rows[1];flat=rows[0]+rows[1]
    return {'baseline_sha256':BASELINE,'reference_archive_sha256':ARCHIVE,'cases':len(flat),'outcomes':dict(Counter(r['outcome'] for r in flat)),**{k:sum(r[k] for r in flat) for k in ('steps','returns','entries','events','writes','reads','tx')},'matrix_sha256':digest(rows),'compiler':subprocess.check_output(['gcc','--version'],text=True).splitlines()[0],'hardware_validated':False,'scope':'synthetic 721D foreground to repeated AA01/9616, strict ordered oracle; stop before 9644 body; explicit timers; not native reset or physical timing'}
def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('backup',type=Path);p.add_argument('archive',type=Path);p.add_argument('--out',required=True,type=Path);a=p.parse_args()
    with tempfile.TemporaryDirectory() as td:r=execute(a.backup,a.archive,Path(td))
    with a.out.open('x') as f:json.dump(r,f,sort_keys=True,indent=2);f.write('\n')
    print(r)
if __name__=='__main__':main()
