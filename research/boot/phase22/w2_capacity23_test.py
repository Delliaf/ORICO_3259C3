#!/usr/bin/env python3
"""Original W2 48EA inline dispatch vs independent capacity response C.
Use owner-local verified archives, explicit readbacks, never device I/O."""
import argparse,ctypes as C,hashlib,itertools,json,subprocess,sys,tempfile
from pathlib import Path
BASE='6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f'
ZIP='81c287b77dfb050ee8c3ea184bc5c863466ef1245a30c0f3fc4c08531e87c311'
def main():
    p=argparse.ArgumentParser();[p.add_argument(n,type=Path) for n in ('root','baseline','output')];a=p.parse_args()
    sys.path[:0]=[str(a.root/'phase2'),str(a.root/'phase10')]
    from audit import load
    import vm_w1
    assert hashlib.sha256(a.baseline.read_bytes()).hexdigest()==ZIP
    raw=load(a.baseline);assert len(raw)==524288 and hashlib.sha256(raw).hexdigest()==BASE
    code=raw[0x10000:0x1df65];assert code==raw[0x30000:0x3df65]
    source=Path(vm_w1.__file__).read_bytes();assert hashlib.sha256(source).hexdigest()=='814ff9bf97790a4d59a6b0d961480fb1e86f9b7c89acb8a20df93ce772f94c3e'
    s=source.decode()
    def change(old,new):
        nonlocal s
        assert s.count(old)==1,old;s=s.replace(old,new)
    change('elif op==0xc0:self.stack.append(self.get(b()))','elif op==0xc0:self.push(self.get(b()))')
    change('elif op==0xd0:self.put(b(),self.stack.pop())','elif op==0xd0:self.put(b(),self.pop())')
    change('if t not in stub:self.ret.append(p);p=t','if t not in stub:self.push(p&255);self.push(p>>8);p=t')
    change("if not self.ret:return ('ret',at)\n                p=self.ret.pop()","if self.get(0x81)==self.entry_sp:return ('ret',at)\n                p=self.pop()*256+self.pop()")
    change('elif op==0x02:p=word()','elif op==0x73:p=(self.dp+self.a)&65535\n            elif op==0x02:p=word()')
    change('elif op==0x54:self.a &= b()','elif op==0x54:self.a &= b()\n            elif op==0x95:v=self.a-self.get(b())-self.c;self.a=v;self.c=int(v<0)\n            elif op==0x42:a=b();self.put(a,self.get(a)|self.a)')
    ns={};exec(s,ns)
    class VM(ns['VM']):
        def __init__(self,*args,**kw):super().__init__(*args,**kw);self.entry_sp=self.get(0x81)
        def push(self,v):
            sp=self.get(0x81)+1;assert sp<128;self.put(0x81,sp);self.put(sp,v)
        def pop(self):
            sp=self.get(0x81);assert sp>self.entry_sp;v=self.get(sp);self.put(0x81,sp-1);return v
        def bit(self,k):return (self.get(0x20+k//8)>>(k%8))&1 if k<128 else super().bit(k)
    adapter='''#include <stdint.h>
uint8_t x[65536],d[256],wv[128];uint16_t wa[128];unsigned wn;
uint8_t jm_xread(uint16_t a){return x[a];}
void jm_xwrite(uint16_t a,uint8_t v){x[a]=v;wa[wn]=a;wv[wn++]=v;}
uint8_t jm_sread(uint8_t a){return d[a];}
void jm_swrite(uint8_t a,uint8_t v){d[a]=v;}
'''
    counts=dict(cases=0,rc10=0,rc16=0,errors=0,success=0,saturated=0,arithmetic=0,override=0,clamped=0,ordered_writes=0,rc16_zero_provision_bits=0,rc16_mixed_lba_accepted=0,exponent_cases=0,exponent_zero_length=0,control_guards=0,negative=0)
    with tempfile.TemporaryDirectory() as td:
        td=Path(td);src=td/'adapter.c';src.write_text(adapter);so=td/'ref.so'
        subprocess.run(['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-pedantic','-shared','-fPIC',str(Path(__file__).with_name('jm_w2_capacity23.c')),str(src),'-o',str(so)],check=True)
        lib=C.CDLL(str(so));lib.jm_w2_capacity_response.restype=C.c_uint8
        x=(C.c_uint8*65536).in_dll(lib,'x');d=(C.c_uint8*256).in_dll(lib,'d');wa=(C.c_uint16*128).in_dll(lib,'wa');wv=(C.c_uint8*128).in_dll(lib,'wv');wn=C.c_uint.in_dll(lib,'wn')
        def check(v):
            C.memset(x,0,65536);C.memset(d,0,256);wn.value=0
            for k,b in v.x.items():x[k]=b
            for k,b in v.d.items():d[k]=b
            assert lib.jm_w2_capacity_response()==0
            assert v.run(0x48ea)==('ret',0x4a28)
            assert v.writes==list(zip(wa[:wn.value],wv[:wn.value])),(v.writes,list(zip(wa[:wn.value],wv[:wn.value])))
            assert all(v.get(k)==d[k] for k in (0x41,0x42,0x54,0x55,0x81))
            assert v.get(0x81)==v.entry_sp and v.get(0x54)==0x5d and v.get(0x55)==0xb6
        for op,ctx,bank,mode,pmi,lba,seed in itertools.product((0x25,0x9e),(0,1,7),(0,1,2,3),(0,1),(0,1,2),(0,1,2,3),(0,1,255)):
            src=0x4cfe+120*ctx
            xx={0x35df:op,0x35e0:16,0x35e1:int(bool(lba&1)),0x35e5:int(bool(lba&2)),(0x35e7 if op==0x25 else 0x35ed):pmi,0x35ec:seed,0x4c9a+120*ctx:seed,**{src+i:(seed+i)&255 for i in range(6)},**{0x70c0+i:(seed^i)&255 for i in range(6)},**{0x7a08+i:(seed if i<4 else 0) for i in range(6)}}
            # RC10 high words zero in one seed; context1/7 can overwrite table.
            if seed==0:xx[src+4]=xx[src+5]=0
            v=VM(code,x=xx,d={0x81:0x6f,0xd0:bank<<3,0x21:0x80*mode,0x40:ctx,0x43:ctx,0x47:int(seed==255),0x41:3})
            check(v);counts['cases']+=1;counts['rc10' if op==0x25 else 'rc16']+=1;counts['ordered_writes']+=len(v.writes)
            if v.get(0x42):counts['errors']+=1;continue
            counts['success']+=1;counts['arithmetic']+=any(k==0x70b6 for k,b in v.writes)
            counts['override']+=op==0x25 and ctx!=0 and seed==255
            if op==0x25:counts['saturated']+=all(v.x[0x3a00+i]==255 for i in range(4))
            else:
                assert all(v.x[0x3a00+i]==0 for i in range(12,32));counts['rc16_zero_provision_bits']+=1
                counts['rc16_mixed_lba_accepted']+=pmi==0 and lba in (1,2)
                counts['clamped']+=seed<32
        # All allocation boundaries and invalid control/service action cases.
        for alloc,control,action in itertools.product((0,1,31,32,33,255,256,65535,65536,0xffffffff),(0,1),(0x10,0x11,0xf0)):
            xx={0x35df:0x9e,0x35e0:action,0x35ee:control,**{0x35e9+i:b for i,b in enumerate(alloc.to_bytes(4,'big'))}}
            v=VM(code,x=xx,d={0x81:0x6f});check(v);counts['cases']+=1;counts['rc16']+=1;counts['ordered_writes']+=len(v.writes)
            if v.get(0x42):counts['errors']+=1
            else:
                assert v.x[0x341c]*256+v.x[0x341d]==min(32,alloc)
                counts['success']+=1;counts['arithmetic']+=1;counts['rc16_zero_provision_bits']+=1;counts['clamped']+=alloc<32
        # Exact byte-width shift behavior, not an assumed sector-size range.
        for op,exp in itertools.product((0x25,0x9e),range(256)):
            v=VM(code,x={0x35df:op,0x35e0:16,0x35ec:32,0x4c9a:exp},d={0x81:0x6f})
            check(v);counts['cases']+=1;counts['rc10' if op==0x25 else 'rc16']+=1;counts['success']+=1;counts['arithmetic']+=1;counts['ordered_writes']+=len(v.writes);counts['exponent_cases']+=1
            at=0x3a04 if op==0x25 else 0x3a08
            expected=512<<exp if exp<7 else 0
            assert int.from_bytes(bytes(v.x[at+i] for i in range(4)),'big')==expected
            counts['exponent_zero_length']+=expected==0
            counts['rc16_zero_provision_bits']+=op==0x9e
        # CCAC out-of-range logical error context does not write a slot.
        for op,ctx in itertools.product((0x25,0x9e),(0,14,15,16,255)):
            v=VM(code,x={0x35df:op,0x35e0:16,(0x35e8 if op==0x25 else 0x35ee):1},d={0x81:0x6f,0x40:ctx})
            check(v);counts['cases']+=1;counts['rc10' if op==0x25 else 'rc16']+=1;counts['errors']+=1;counts['ordered_writes']+=len(v.writes);counts['control_guards']+=1
            assert v.get(0x42)==1 and len(v.writes)==int(ctx<15)
        for addr in (0x4f87,0x50c6):
            # mutate only a transient private view, never write original.
            mutant=bytearray(code);mutant[addr]^=1
            v=VM(mutant,x={0x35df:0x25 if addr==0x4f87 else 0x9e,0x35e0:16,0x35ec:32},d={0x81:0x6f})
            try:check(v)
            except AssertionError:counts['negative']+=1
            else:raise AssertionError('mutant escaped')
    out={'baseline_sha256':BASE,**counts,'scope':'original W2 48EA switch and RC10/16 local response, explicit peripheral readbacks, no wire or physical capacity proof'}
    a.output.write_text(json.dumps(out,sort_keys=True,indent=2)+'\n');print(json.dumps(out,sort_keys=True))
if __name__=='__main__':main()
