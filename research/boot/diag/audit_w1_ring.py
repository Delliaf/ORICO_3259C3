#!/usr/bin/env python3
"""Offline original W1 ring producers/consumers. No hardware transport."""
import argparse, hashlib, itertools, json, sys
from pathlib import Path
BASE='6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f'
VM_HASH='814ff9bf97790a4d59a6b0d961480fb1e86f9b7c89acb8a20df93ce772f94c3e'
# view-specific original sentinel init, literal callback producer, insert/remove and dispatcher
VIEWS=(
    (0xa5d4,0xa5f6,0xa7e9,0xa807,0xe7d9,0xada0,0x2c,0x4c,0x48,0x97d7,0x9818,0x9483,0x94cb,0x93c0,0x93c3,0x93eb,((0xe7a2,0xab15),(0xe7a8,0xabd1),(0xe7af,0xacc4))),
    (0x2475,0x2497,0x10c1,0x10e9,0xd25b,0x2615,0x3b,0x14,0x10,0x1f59,0x1f9a,0x1e82,0x1eca,0x1e0c,0x1e0f,0x1e37,((0xd205,0x23de),(0xd211,0x255b),(0xd217,0x25e1),(0xd21d,0x25fb)))
)

def run(root,flash):
    raw=flash.read_bytes();assert hashlib.sha256(raw).hexdigest()==BASE
    sys.path[:0]=[str(root/s) for s in ('phase10','research/tools')]
    from window1_codec import transform,BANKS,verify_inner
    assert hashlib.sha256((root/'phase10/vm_w1.py').read_bytes()).hexdigest()==VM_HASH
    from vm_w1 import VM
    result={'baseline_sha256':BASE,'views':[],'scope':'original node routines on one synthetic VM per session; explicit dispatcher prefix only, no target/RET/IRQ/hardware execution'}
    for i,(o,n) in enumerate(BANKS):
        c=transform(raw[o:o+n]);assert verify_inner(c)
        init,iret,prod,pend,head,handler,cur,ip,rp,ins,iret2,rem,rret,disp,ret,jmp,entries=VIEWS[i]
        entries=dict(entries);targets={head:handler,**entries};nodes=list(entries)[:3]
        counts=dict.fromkeys(('sessions','init','producer','insert','remove','dispatch','remove_current','remove_other','writes','reads'),0)
        def pair(x,a):return (x[a]<<8)|x[a+1]
        def setptr(v,r,p):v.put(r,p>>8);v.put(r+1,p&255)
        def getptr(v,r):return (v.get(r)<<8)|v.get(r+1)
        def check(v,order,current):
            assert getptr(v,cur)==current
            for k,a in enumerate(order):
                assert pair(v.x,a)==targets[a]
                assert pair(v.x,a+2)==order[(k+1)%len(order)]
                assert pair(v.x,a+4)==order[k-1]
        for bank,ea,add,delete,advance in itertools.product(range(4),(0,1),itertools.permutations(nodes),itertools.permutations(nodes),(0,1)):
            v=VM(c,x={a+k:0xcc for a in targets for k in range(6)},d={0x86:0,0xd0:bank<<3,0xa8:ea<<7})
            assert v.run(init)==('ret',iret)
            assert v.writes==[(head+4,head>>8),(head+5,head&255),(head+2,head>>8),(head+3,head&255),(head,handler>>8),(head+1,handler&255)]
            counts['init']+=1
            assert v.run(prod,stop=pend)==('stop',pend) if i else v.run(prod)==('ret',pend)
            assert v.writes[6:]==[(a+k,(t>>8 if k==0 else t&255)) for a,t in entries.items() for k in (0,1)]
            counts['producer']+=1
            order=[head];current=head;check(v,order,current)
            for node in add:
                setptr(v,ip,node);prev=order[order.index(current)-1];w=len(v.writes);r=len(v.reads);ie=v.get(0xa8)
                assert v.run(ins)==('ret',iret2)
                assert v.writes[w:]==[(node+2,current>>8),(node+3,current&255),(node+4,prev>>8),(node+5,prev&255),(prev+2,node>>8),(prev+3,node&255),(current+4,node>>8),(current+5,node&255)]
                assert v.get(0xa8)==ie and not v.ret
                order.insert(order.index(current),node);check(v,order,current);counts['insert']+=1
            def dispatch():
                nonlocal current
                old=current;current=order[(order.index(current)+1)%len(order)];r=len(v.reads);w=len(v.writes)
                assert not v.stack and not v.ret
                assert v.run(disp,stop=jmp)==('stop',jmp)
                assert v.stack==[ret&255,ret>>8] and v.dp==targets[current] and v.a==0 and v.get(0xa8)==0x85
                assert v.reads[r:]==[old+2,old+3,current,current+1] and len(v.writes)==w
                check(v,order,current);counts['dispatch']+=1
                # Explicit test boundary, not a model of real RET or handler execution.
                v.stack.clear()
            for _ in range(advance):dispatch()
            for node in delete:
                k=order.index(node);prev=order[k-1];nxt=order[(k+1)%len(order)];w=len(v.writes);r=len(v.reads);ie=v.get(0xa8)
                setptr(v,rp,node);assert v.run(rem)==('ret',rret)
                assert v.writes[w:]==[(prev+2,nxt>>8),(prev+3,nxt&255),(nxt+4,prev>>8),(nxt+5,prev&255)]
                assert v.reads[r:]==[node+2,node+3,node+4,node+5,node+4,node+5,node+2,node+3]+([node+4,node+5] if node==current else [])
                if current==node:current=prev;counts['remove_current']+=1
                else:counts['remove_other']+=1
                order.remove(node);assert v.get(0xa8)==ie and not v.ret;check(v,order,current);counts['remove']+=1
                dispatch()
            assert order==[head] and current==head;check(v,order,current)
            counts['sessions']+=1;counts['writes']+=len(v.writes);counts['reads']+=len(v.reads)
        result['views'].append({'view':i,'sentinel':f'{head:04X}','handler':f'{handler:04X}','literal_node_count':len(entries),'counts':counts})
    return result
if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('root',type=Path);p.add_argument('flash',type=Path);a=p.parse_args();print(json.dumps(run(a.root,a.flash),sort_keys=True,indent=2))
