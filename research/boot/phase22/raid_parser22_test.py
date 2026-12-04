#!/usr/bin/env python3
"""A6m: compose previously tested metadata parser projections, retaining
one XDATA state, compare against contiguous original CPU execution.
Entry 22C7 is after externally observed FE gate; no hardware."""
import argparse,ctypes as C,hashlib,json,random,subprocess,tempfile
from pathlib import Path
from itertools import product
from audit import load
from window1_codec import transform,verify_inner
from raid_select22_test import Scripted,arr,vec,Trace as SelectTrace
from raid_select_tail22_test import Trace as TailTrace
from raid_metadata22_test import Trace as MetaTrace
from raid_restore22_test import Trace as RestoreTrace
BASE="6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f"
ZIP="81c287b77dfb050ee8c3ea184bc5c863466ef1245a30c0f3fc4c08531e87c311"
u8=C.c_uint8;p8=C.POINTER(u8)
def main():
    ap=argparse.ArgumentParser();ap.add_argument("baseline",type=Path);ap.add_argument("output",type=Path);a=ap.parse_args()
    assert hashlib.sha256(a.baseline.read_bytes()).hexdigest()==ZIP
    raw=load(a.baseline);assert len(raw)==524288 and hashlib.sha256(raw).hexdigest()==BASE
    enc=raw[0x1000:0xfffc];enc=enc[:(len(enc.rstrip(b'\0'))+3)&~3]
    c=transform(enc);assert verify_inner(c) and transform(c)==enc;c=c[:-4]
    with tempfile.TemporaryDirectory() as td:
        funcs={}
        for file,trace,specs in (
            ("jm_raid_metadata22.c",MetaTrace,{"jm_metadata_unpack_prefix":[p8,u8,u8,u8]}),
            ("jm_raid_select22.c",SelectTrace,{"jm_select_existing":[p8,p8,p8,u8,u8,C.c_uint16],"jm_select_compare":[p8,p8,p8,p8,p8,u8]}),
            ("jm_raid_select_tail22.c",TailTrace,{"jm_metadata_route":[p8]+[u8]*5,"jm_metadata_reject":[p8]+[u8]*4,"jm_metadata_special_exit":[p8,u8],"jm_metadata_match_continue":[p8,p8,u8,u8,u8]}),
            ("jm_raid_restore22.c",RestoreTrace,{"jm_metadata_restore":[p8]+[u8]*7,"jm_metadata_member_find":[p8]+[u8]*4})):
            so=Path(td)/(file+".so")
            subprocess.run(["gcc","-std=c11","-O2","-Wall","-Wextra","-Werror","-pedantic","-shared","-fPIC",str(Path(__file__).with_name(file)),"-o",str(so)],check=True)
            lib=C.CDLL(str(so))
            for name,types in specs.items():
                f=getattr(lib,name);f.argtypes=types;f.restype=trace;funcs[name]=f
        rng=random.Random(2273);counts={};total=0
        # All paths enter the real parser after FE observation. Scripted
        # FC87/F738/F8/FC status read sequences are not inferred algorithms.
        for case,port,sub,n,k,seed in product(range(9),range(4),range(2),(1,3,6),(0,1,2),range(2)):
            x={j:rng.randrange(256) for j in range(0xea00,0xed00)}
            x.update({j:rng.randrange(256) for j in range(0xd800,0xdc00)})
            x.update({0xe7e4:1,0xe788:12,0xe78c:16,0xd806:0,0xea5b:0,0xd816:0,0xd811:n,0xf7df:n,0xf739:k,0xf75b:0,0xf73c:0,0xec86+port:8+port,0xeca4+port:16+port})
            a6,b6=rng.randrange(256),rng.randrange(256)
            obs87=[];obs738=[];obsf8=[];obsfc=[]
            # direct, flagged reject, EA5B gated special, missing member,
            # existing context (match or all fail), new context (valid or
            # invalid), comparison hit with delayed member match.
            if case==0:x[0xd806]=2
            elif case==1:x[0xd806]=4
            elif case==2:x.update({0xea5b:128,0xd816:8})
            elif case==3:obs87=[0]*n
            elif case in (4,5):
                obs87=[0]*(n-1)+[1,1]+([1] if case==4 else [0]*n)
                obs738=[0]*k+[1];x[0xfc87]=int(case==4)
            elif case in (6,7):
                x[0xd816]=8
                if case==7:x[0xf739]=3
                obs87=[0]*(n-1)+[1];obs738=[0,0,0]
            else:
                obs87=[0]*(n-1)+[1,1]+[0]*(n-1)+[1]
                obs738=[0,0,0]+[0]*k+[1];obsf8=[1]
            m=arr(x);expected=[];chain=[]
            def run(name,*args):
                t=funcs[name](m,*args)
                expected.extend((t.w[i].a,t.w[i].v) for i in range(t.n))
                chain.append(name)
                return t
            sel=(2*port)|sub
            run("jm_metadata_unpack_prefix",port,sub,a6)
            t=run("jm_metadata_route",x[0xd806],port,sub,a6,sel)
            if t.stop==0x23d5:
                t=run("jm_select_existing",vec(obs87),vec(obs738),0,0,0)
                offset87,offset738=t.used87,t.used738
                ctx=t.ctx
                if t.stop==0x24b9:
                    t=run("jm_select_compare",vec(obs87[offset87:]),vec(obs738[offset738:]),vec(obsf8),vec(obsfc),t.e5)
                    offset87+=t.used87;ctx=t.ctx
                    assert t.stop==0x2525
                    t=run("jm_metadata_match_continue",vec(obs87[offset87:]),port,sub,a6)
                elif t.stop==0x25f0:
                    t=run("jm_metadata_restore",ctx,0,0,0,0,b6,a6)
                elif t.stop==0x28ee:
                    t=run("jm_metadata_member_find",port,sub,b6,a6)
            if t.stop in (0x23ac,0x2406):
                t=run("jm_metadata_reject",int(t.stop==0x2406),port,sub,a6)
            elif t.stop==0x248b:t=run("jm_metadata_special_exit",a6)
            vm=Scripted(c,x=x,d={0x96:port,0x97:sub,0xa6:a6,0xb6:b6},observed={0xfc87:obs87,0xf738:obs738,0xfcf8:obsf8,0xfcfc:obsfc})
            res=vm.run(0x22c7)
            assert res[0]=="ret",(case,res,chain)
            assert vm.writes==expected,(case,chain,vm.writes,expected)
            assert all(m[j]==v for j,v in vm.x.items()),(case,chain)
            assert vm.used[0xfc87]==len(obs87) and vm.used[0xf738]==len(obs738) and vm.used[0xfcf8]==len(obsf8)
            key=("direct","flag_reject","special","missing","existing_match","existing_missing","restore_valid","restore_invalid","compare_match")[case]
            counts[key]=counts.get(key,0)+1;total+=1
        result={"baseline_sha256":BASE,"cases":counts,"total":total,"scope":"contiguous original 22C7 parser vs composed C, retained XDATA, scripted observations; no physical FE/DMA or device"}
        a.output.write_text(json.dumps(result,sort_keys=True,indent=2)+"\n")
        print(json.dumps(result,sort_keys=True))
if __name__=="__main__":main()
