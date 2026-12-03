#!/usr/bin/env python3
"""Attach isolated RPM policy to the pinned original reference test, not to firmware.
Only shadow the two output bytes; original memory and callbacks are untouched.
"""
import hashlib,pathlib,sys
p=pathlib.Path(__file__).with_name('w2_init_to_b123.py')
b=p.read_bytes();assert hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()=='4fea2c70bb9dc3751143c5fe8b1c98a2917985d7'
s=b.decode()
def inject(old,new):
    global s
    assert s.count(old)==1,old
    s=s.replace(old,new)
inject('counts={};steps=', '''class Slot(C.Structure):
    _fields_=[('generation',C.c_uint32),('rpm',C.c_uint16),('phase',C.c_uint8)]
class Cache(C.Structure):
    _fields_=[('slot',Slot*2)]
policy_dir=pathlib.Path(__file__).parent
policy_cases=0; original_false_nonrotating=0
counts={};steps=''')
inject("    lib=pathlib.Path(td)/'ref.so'",'''    pol=pathlib.Path(td)/'policy.so'
    subprocess.run(['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-fPIC','-shared',str(policy_dir/'jm_rpm_policy23.c'),'-o',str(pol)],check=True)
    policy=C.CDLL(str(pol));P=C.POINTER(Cache);U=C.c_uint8;G=C.c_uint32;B=C.POINTER(U)
    for name,args,ret in [('begin',[P,U],G),('capture',[P,U,G,U,U,U,B,C.c_uint16],U),('publish',[P,U,G],U),('get',[P,U,G],C.c_uint16),('b1',[P,U,U,G,U,B],None),('invalidate_all',[P],None)]:
        fn=getattr(policy,'jm_rpm_'+name);fn.argtypes=args;fn.restype=ret
    lib=pathlib.Path(td)/'ref.so' ''')
inject('        def identify(context,word,first):','''        cache=Cache();gens={}
        def identify(context,word,first):''')
inject('rpm=rotations[context];trim=', 'rpm=1234 if first else rotations[context];trim=')
inject('            identifies+=1;return run(0x5ccb)', '''            identifies+=1;nxt=run(0x5ccb)
            if not first:
                assert nxt in (0xc8fe,0x4b5d) and m[0x3513]==context
                frame=(U*512)(*[m[0x3600+j] for j in range(512)])
                assert policy.jm_rpm_capture(C.byref(cache),context,gens[context],m[0x3513],1,1,frame,512)
                assert policy.jm_rpm_get(C.byref(cache),context,gens[context])==0
            return nxt''')
inject('            assert run(0x4b5d)==0xc452 and m[0x3513]==context and m[0x349c]==i+1','''            gens[context]=policy.jm_rpm_begin(C.byref(cache),context);assert gens[context]
            assert run(0x4b5d)==0xc452 and m[0x3513]==context and m[0x349c]==i+1''')
inject('        assert bytes(tx[-7:])', '''        for ctx,gen in gens.items():assert policy.jm_rpm_publish(C.byref(cache),ctx,gen)
        assert bytes(tx[-7:])''')
inject('            vpd_cases+=1','''            original=bytes(m[0x3a00+j] for j in range(64))
            out=(U*2)(0xa5,0xa5);policy.jm_rpm_b1(C.byref(cache),0x0e,i,gens[i],1,out)
            candidate=original[:4]+bytes(out)+original[6:]
            assert candidate[4:6]==rotations[i].to_bytes(2,'big')
            assert candidate[:4]==original[:4] and candidate[6:]==original[6:]
            assert m[0x3fa9+i]==(trim_mask>>i)&1
            policy.jm_rpm_b1(C.byref(cache),0x0e,i,gens[i],0,out);assert bytes(out)==b'\\0\\0'
            original_false_nonrotating+=original[4:6]==b'\\0\\1';policy_cases+=1;vpd_cases+=1''')
inject('        assert not missing','''        policy.jm_rpm_invalidate_all(C.byref(cache))
        for ctx,gen in gens.items():assert policy.jm_rpm_get(C.byref(cache),ctx,gen)==0
        assert not missing''')
inject("'rpm_writes_after_reset':rpm_writes,", "'rpm_writes_after_reset':rpm_writes,'corrected_shadow_pages':policy_cases,'original_false_nonrotating':original_false_nonrotating,")
exec(compile(s,str(p),'exec'))
