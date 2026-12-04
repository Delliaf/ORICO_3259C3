"""Independent Phase16 fragment replay: selector subcases and AB39 transfer setup.

Uses owner-local original archives only. Not a reset-origin native test, physical
SPI/DMA model or firmware modification. Reads are explicit observations; every
MOVX access must match an ordered contract. No call stubs or PC changes in VM.
"""
import argparse
import hashlib
import json
from pathlib import Path
import types
import zipfile

BASELINE='6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f'
ARCHIVE='1858c9636a20f107a8313d41a0ef2d89d6679f7aa39408e93c6211ecd02a3998'
VM_SHA='814ff9bf97790a4d59a6b0d961480fb1e86f9b7c89acb8a20df93ce772f94c3e'

def sha(data):return hashlib.sha256(data).hexdigest()
def digest(rows):return sha(json.dumps(rows,sort_keys=True,separators=(',',':')).encode())

def load(original,reference):
    with zipfile.ZipFile(original) as z:
        raw=[z.read(n) for n in z.namelist() if n.endswith(('orico_spi_1.bin','orico_spi_2.bin'))]
        assert len(raw)==2 and raw[0]==raw[1] and len(raw[0])==524288 and sha(raw[0])==BASELINE
        assert raw[0][:512]==z.read('orico_header.bin')
    assert sha(reference.read_bytes())==ARCHIVE
    with zipfile.ZipFile(reference) as z:source=z.read('phase10/vm_w1.py')
    assert sha(source)==VM_SHA
    vm=types.ModuleType('phase16_reference');exec(compile(source,'phase10/vm_w1.py','exec'),vm.__dict__)
    code=[raw[0][b:b+0xdf65] for b in (0x10000,0x30000)]
    assert code[0]==code[1]
    return vm.VM,code

class MissingObservation(RuntimeError):pass

class ScriptedX:
    def __init__(self,events):
        self.events=tuple(events);self.index=0
    def access(self,op,a,v=None):
        if self.index==len(self.events):raise MissingObservation(op,a,v)
        kind,address,value=self.events[self.index]
        assert (op,a)==(kind,address),(self.index,op,a,kind,address)
        if op=='w':assert v==value,(self.index,a,v,value)
        self.index+=1
        return value
    def get(self,a,default=None):return self.access('r',a)
    def __setitem__(self,a,v):self.access('w',a,v)

def r(a,v):return ('r',a,v)
def w(a,v):return ('w',a,v)

def run(VM,code,entry,events,*,stop=None,fault=None,limit=1000,wait=False):
    vm=VM(code);mem=vm.x=ScriptedX(events)
    try:out=vm.run(entry,stop=stop,limit=limit)
    except MissingObservation as e:
        assert e.args==fault,(e.args,fault);out=('fault',*e.args)
    except ValueError as e:
        assert wait and str(e) in ('limit dede','limit dee1','limit dee2'),str(e)
        out=('wait',str(e))
    else:
        assert fault is None and not wait
        assert out==(('stop',stop) if stop is not None else ('ret',0xab85)),out
    if not wait:assert mem.index==len(events),(mem.index,len(events))
    else:assert mem.index<=len(events) and mem.index>20
    assert vm.writes==[(a,v) for op,a,v in events[:mem.index] if op=='w']
    assert vm.reads==[a for op,a,v in events[:mem.index] if op=='r']
    return (out,mem.index,len(vm.writes),len(vm.reads))

def selector_cases(VM,code):
    n=matches=0;rows=[]
    for entry,address,key in ((0x24e2,0x347b,0x9d),(0x250d,0x347c,0x7f)):
        for v in range(256):
            good=v==key;events=[r(address,v)]
            if good:events.extend((w(0x3476,0xd7),w(0x3470,1)))
            result=run(VM,code,entry,events,stop=0x269a if good else 0x2595)
            n+=1;matches+=good;rows.append((entry,v,result))
    c2=0;c2matches=0
    for a in range(256):
        for b in range(256):
            good=a==0x22 and b in (0x10,0x11,0x13)
            events=[r(0x347b,a)]
            if a==0x22:events.append(r(0x347c,b))
            if good:events.extend((w(0x3473,0),w(0x3472,0),w(0x3471,0x20)))
            events.append(w(0x3470,5))
            result=run(VM,code,0x2548,events,stop=0x269a)
            c2+=1;c2matches+=good;rows.append((0x2548,a,b,result))
    return {'7f_9d_cases':n,'direct_matches':matches,'c2_cases':c2,'c2_special_matches':c2matches,'digest':digest(rows)}

def prefix(config,prior):
    e=[r(0x4ff8,config)]
    if config:e.append(w(0x3480,2))
    e.extend((w(0x347f,0),w(0x347e,0x18),w(0x3481,0),w(0x3482,0),w(0x3483,0),w(0x3481,8),
              w(0x7162,0),w(0x7161,0x36),w(0x7160,0),r(0x3483,0),r(0x3482,0),r(0x3481,8)))
    return e

def transfer(config,prior,busy=(0,0),reply=None):
    e=prefix(config,prior)+[w(0x716d,0),r(0x714c,0),w(0x7140,4),w(0x714c,1)]
    e.extend([r(0x714c,1)]*busy[0]+[r(0x714c,0)])
    e.extend((r(0x3483,0),w(0x7163,0),r(0x3482,0),w(0x7167,0),r(0x3481,8),w(0x7166,8),
              w(0x714a,0),w(0x7149,0),w(0x7148,8),w(0x7140,3),r(0x3480,2 if config else prior),w(0x7140,2 if config else prior),
              r(0x347f,0),w(0x7140,0),r(0x347e,0x18),w(0x7140,0x18),w(0x7142,0x11),w(0x714c,1)))
    e.extend([r(0x714c,1)]*busy[1]+[r(0x714c,0)])
    if reply is not None:
        for i,v in enumerate(reply):e.extend((r(0x3601+i,v),w(0x34a5+i,v)))
    return e

def transfer_cases(VM,code):
    rows=[]
    for config in range(256):
        for prior in (0,0xa5):
            reply=(config,prior,0x5a,0xff)
            result=run(VM,code,0xab39,transfer(config,prior,(0,0),reply))
            rows.append((config,prior,result))
    for config in (0,1,255):
        for prior in (0,0xa5):
            for busy in ((1,3),(7,1)):
                rows.append((config,prior,busy,run(VM,code,0xab39,transfer(config,prior,busy,(1,2,3,4)))))
    negative=[run(VM,code,0xab39,[],fault=('r',0x4ff8,None))]
    for config in (0,1):
        negative.append(run(VM,code,0xab39,prefix(config,0),fault=('w',0x716d,0)))
        negative.append(run(VM,code,0xab39,prefix(config,0)+[w(0x716d,0)],fault=('r',0x714c,None)))
        negative.append(run(VM,code,0xab39,transfer(config,0),fault=('r',0x3601,None)))
        # Never deliver ready in either poll loop; VM budget stays bounded.
        first=prefix(config,0)+[w(0x716d,0),r(0x714c,0),w(0x7140,4),w(0x714c,1)]+[r(0x714c,1)]*512
        second=transfer(config,0)[:-1]+[r(0x714c,1)]*512
        for events in (first,second):negative.append(run(VM,code,0xab39,events,limit=512,wait=True))
    return {'completed':len(rows),'negative':len(negative),'digest':digest((rows,negative))}

def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('original',type=Path);p.add_argument('reference',type=Path);p.add_argument('--out',type=Path,required=True)
    a=p.parse_args(argv);VM,codes=load(a.original,a.reference)
    banks=[{'selector':selector_cases(VM,c),'transfer':transfer_cases(VM,c)} for c in codes]
    assert banks[0]==banks[1]
    result={'baseline_sha256':BASELINE,'reference_archive_sha256':ARCHIVE,'vm_sha256':VM_SHA,'banks':banks,'hardware_validated':False,'scope':'independent synthetic-entry fragments; explicit SPI polls and transfer readback observations, no native reset-origin replay'}
    with a.out.open('x') as f:json.dump(result,f,indent=2,sort_keys=True);f.write('\n')
    print(json.dumps(result,sort_keys=True))
    return 0
if __name__=='__main__':raise SystemExit(main())
