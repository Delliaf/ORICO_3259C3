#!/usr/bin/env python3
"""Owner-local Phase16 archive + verified raw SPI. Host logical comparisons only."""
import ctypes as C, hashlib, itertools, json, pathlib, subprocess, sys, tempfile
root=pathlib.Path(sys.argv[1]);raw=pathlib.Path(sys.argv[2]).read_bytes()
assert hashlib.sha256(raw).hexdigest()=='6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f'
assert raw[0x10000:0x1fffc]==raw[0x30000:0x3fffc]
sys.path.insert(0,str(root/'phase14'))
from test_lift import CPU,R,W
lift=root/'phase15/out/w2_lift_LOCAL.c'
assert hashlib.sha256(lift.read_bytes()).hexdigest()=='449ae6201bf410cf23d4a6ededb790dd42b226457834a3faf4ad3f478364a463'
source=pathlib.Path(__file__).with_name('jm_w2_identify_fetch23.c')
counts={};writes=reads=steps=0
with tempfile.TemporaryDirectory() as td:
    td=pathlib.Path(td)
    adapter=td/'adapter.c';adapter.write_text('''#include <stdint.h>
typedef uint8_t (*rfn)(uint16_t);typedef void (*wfn)(uint16_t,uint8_t);
static rfn rd;static wfn wr;
void init(rfn r,wfn w){rd=r;wr=w;}
uint8_t jm_xread(uint16_t a){return rd(a);}void jm_xwrite(uint16_t a,uint8_t b){wr(a,b);}
''')
    flags=['gcc','-std=c11','-O0','-Wall','-Wextra','-Werror','-fPIC','-shared']
    subprocess.run(flags+['-I'+str(root/'phase14'),'-I'+str(root/'phase15'),str(lift),'-o',str(td/'ref.so')],check=True)
    subprocess.run(flags+[str(source),str(adapter),'-o',str(td/'model.so')],check=True)
    ref=C.CDLL(str(td/'ref.so'));model=C.CDLL(str(td/'model.so'));ref.w2_step.argtypes=[C.POINTER(CPU)];ref.w2_step.restype=C.c_int
    RX=C.CFUNCTYPE(C.c_uint8,C.c_uint16);WX=C.CFUNCTYPE(None,C.c_uint16,C.c_uint8);model.init.argtypes=[RX,WX]
    for name in ('prepare','submit','poll','account'):getattr(model,'jm_identify_'+name).restype=C.c_uint16
    model.jm_identify_poll.argtypes=[C.c_uint16];model.jm_identify_b1_mode0e.argtypes=[C.c_uint8];model.jm_identify_b1_mode0e.restype=None
    def compare(name,entry,mem,bank,psw,args=(),stop=0xffff,callback=True):
        global writes,reads,steps
        code=raw[0x10000+0x20000*bank:0x10000+0x20000*bank+0xdf65];cb=(C.c_uint8*len(code)).from_buffer_copy(code)
        v=CPU();v.pc=entry;v.code=cb;v.code_size=len(code);v.put(0x81,0x6f);v.put(0xd0,psw);v.put(0xa8,0x81);v.put(0x6c,0xb7);v.put(0x6d,0x0e);v.put(0x40,args[0] if name=='b1_mode0e' else 0)
        v.push_pc(0xffff);a=dict(mem);b=dict(mem);tr=[];tm=[]
        @R
        def rd(_,addr,p):tr.append(('r',addr));p[0]=a.get(addr,0);return 0
        @W
        def wr(_,addr,value):tr.append(('w',addr,value));a[addr]=value;return 0
        @RX
        def mr(addr):tm.append(('r',addr));return b.get(addr,0)
        @WX
        def mw(addr,value):tm.append(('w',addr,value));b[addr]=value
        v.xread=rd;v.xwrite=wr
        for i in range(30000):
            if v.pc==stop:break
            rc=ref.w2_step(C.byref(v));assert rc==0,(name,hex(v.pc),rc);steps+=1
        else:raise AssertionError(('limit',name,hex(v.pc)))
        model.init(mr,mw);target=getattr(model,'jm_identify_'+name)(*args)
        assert tr==tm,(name,next(((x,y) for x,y in zip(tr,tm) if x!=y),None),len(tr),len(tm))
        assert a==b
        if callback:assert target==(v.get(0x6c)<<8|v.get(0x6d)),(name,target,v.get(0x6c),v.get(0x6d));assert v.get(0x81)==0x6f
        if name=='prepare':assert v.get(0x45)==1
        counts[name]=counts.get(name,0)+1;writes+=sum(t[0]=='w' for t in tr);reads+=sum(t[0]=='r' for t in tr)
    for bank,psw,seed in itertools.product(range(2),(0,8,16,24),(0,1,255)):
        compare('prepare',0xc452,{a:(a*17+seed)&255 for a in range(0x3424,0x6400)},bank,psw)
        for ctx in (0,1,2):compare('submit',0xa11d,{**{0x342c+i:(seed+i)&255 for i in range(12)},0x342e:0xec,0x3513:ctx},bank,psw)
        for ready,busy,timer in itertools.product((0,0x20),(0,2),(0,1,255)):
            compare('poll',0xb70e,{**{0x6300+i:(seed+i)&255 for i in range(19)},0x7098:ready,0x632c:busy,0x7e2d:timer,0x3414:seed,0x3417:seed},bank,psw,(0xb70e,))
        for n,status in itertools.product((0,1,2,255),(0,0x40,0x41,0xff)):compare('account',0xba82,{0x3464:n,0x343b:status,0x3414:seed},bank,psw)
        for idx,flag in itertools.product(range(3),(0,1,255)):compare('b1_mode0e',0x20a1,{0x3fa9+idx:flag,0x4c00+2*idx:0x15,0x4c01+2*idx:0x18,0x3a04:0},bank,psw,(idx,),0x20fa,False)
print(json.dumps({'cases':counts,'total_cases':sum(counts.values()),'ordered_writes':writes,'ordered_reads':reads,'original_translation_steps':steps,'scope':'host generated Phase15 reference vs independent C; no target or physical completion'},sort_keys=True,indent=2))
if len(sys.argv)>3:
    dump=pathlib.Path(sys.argv[3]).read_bytes()
    assert hashlib.sha256(dump).hexdigest()=='17dd96ab08f1c1409d1e254ac2bc0267305de672c08c25b1a4a05e3569bdc56e'
    rows=[json.loads(line) for line in dump.splitlines()];assert len(rows)==224
    def expand(rows):
        m={}
        for row in rows:
            for i,v in enumerate(bytes.fromhex(row['raw_hex'])):
                a=int(row['address'],16)+i;assert a not in m;m[a]=v
        assert len(m)==7152;return m
    a,b=expand(rows[:112]),expand(rows[112:]);assert a==b
    def get(addr,n):return bytes(a[addr+i] for i in range(n))
    fields={f'{addr:04X}':get(addr,n).hex() for addr,n in [(0x36ad,1),(0x36af,1),(0x36c8,8),(0x37cc,8),(0x3752,2),(0x37b2,2),(0x3ef8,1),(0x3fa9,1),(0x4c00,8),(0x3513,1),(0x34f7,1),(0x3f10,1)]}
    assert int.from_bytes(get(0x37b2,2),'little')==5400
    assert get(0x3752,2)==b'\x01\x00' and get(0x3fa9,1)==b'\x01' and get(0x4c00,8)==bytes(8)
    assert int.from_bytes(get(0x36c8,8),'little')==7814037168 and get(0x36c8,8)==get(0x37cc,8)
    print(json.dumps({'selected_hardware_fields':fields,'passes_equal':True,'bytes_per_pass':7152,'atomic':False,'rpm_word217':5400,'raw_private_published':False},sort_keys=True,indent=2))
