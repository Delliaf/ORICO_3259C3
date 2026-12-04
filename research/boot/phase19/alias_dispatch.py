#!/usr/bin/env python3
"""W01 bounded W2 alias, stack and indirect-dispatch audit. No device I/O."""
import argparse, csv, hashlib, json, re, sys, tempfile, subprocess, ctypes as ct
from pathlib import Path
from collections import Counter
BASELINE='6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f'
def write_csv(path,head,rows):
    with path.open('w',newline='') as f:
        w=csv.writer(f,lineterminator='\n'); w.writerow(head);w.writerows(rows)
def main(root,baseline,out):
    out.mkdir(parents=True,exist_ok=True)
    for d in ('phase14','phase2'):sys.path.insert(0,str(root/d))
    import audit as a
    from test_lift import CPU,R,W
    raw=a.load(baseline);assert hashlib.sha256(raw).hexdigest()==BASELINE
    c=raw[0x10000:0x1df65];assert c==raw[0x30000:0x3df65]
    nodes={}
    for l in (root/'phase15/out/w2_LOCAL.asm').read_text().splitlines():
        p=int(l[:4],16)
        if l[6:].startswith('.db '):
            b=bytes.fromhex(l[10:]);assert c[p:p+len(b)]==b
        else:
            nodes[p]=a.dec(c,p);assert nodes[p][1]==l[6:]
    for row in csv.DictReader((root/'phase16/out/w2_orphans.csv').open()):
        p=int(row['start'],16);end=int(row['end_exclusive'],16)
        while p<end:
            assert p not in nodes;nodes[p]=a.dec(c,p);p+=nodes[p][0]
        assert p==end
    assert len(nodes)==29363
    alias=[p for p,(_,i,_) in sorted(nodes.items()) if re.match(r'(MOV|INC|DEC|ANL|ORL|XRL|POP|DJNZ) @R[01](,|$)|XCHD? A,@R[01]$',i)]
    assert alias==[0x4c5d,0x4c5f,0x5a27,0xb3c4,0xcf41]
    sp=[(p,i) for p,(_,i,_) in sorted(nodes.items()) if re.match(r'(MOV|INC|DEC|ANL|ORL|XRL|POP|DJNZ) 0x81(,|$)|XCH A,0x81$',i)]
    assert sp==[(0xcf52,'MOV 0x81,#0x6F')]
    # Check known direct entries into the three loops; no claims about indirect entries.
    regions=[(0x4c48,0x4c67),(0xb3bc,0xb3cc),(0xcf3e,0xcf44)]
    for lo,hi in regions:
        outside=[(p,t) for p,(_,i,t) in nodes.items() if t is not None and lo<t<hi and not lo<=p<hi]
        assert not outside,outside
    # Normalized A bounds at CJNE, followed by dispatch. Validate each original guard and table.
    specs=[(0xc71,0xc86,8,0xf86),(0xf9c,0xfb1,9,0x12a8),(0x1bb8,0x1bc6,8,0x1e98),(0x439a,0x43af,13,0x44ff),(0x5db9,0x5dce,11,0x5e93),(0x772d,0x7742,13,0x77b4),(0x8001,0x8013,12,0x807e),(0x81b6,0x81c8,9,0x8222),(0x953b,0x954d,12,0x9597)]
    rows=[]
    for start,jmp,n,default in specs:
        assert c[start:start+3]==bytes([0xb4,n,0]) and c[jmp]==0x73
        for i in range(n):
            p=jmp+1+3*i;assert c[p]==2 and p in nodes and nodes[p][2] in nodes
            rows.append((f'{jmp:04X}',i,f'{p:04X}',f'{nodes[p][2]:04X}'))
    assert {p for p,(_,i,_) in nodes.items() if i=='JMP @A+DPTR'}=={s[1] for s in specs}|{0x5a78,0x5aad,0x5ad3,0x5aeb}
    write_csv(out/'w2_table_targets.csv',['dispatch','normalized_index','stub','destination'],rows)
    irq=[]
    for vector in (3,0x13,0x3b,0x43):
        entry=nodes[vector][2];p=entry;saved=[]
        while nodes[p][1].startswith('PUSH '):
            saved.append(nodes[p][1].split()[1]);p+=nodes[p][0]
        irq.append((f'{vector:04X}',f'{entry:04X}',len(saved),';'.join(saved),nodes[p][1],2+len(saved)))
    write_csv(out/'irq_stack.csv',['vector','entry','explicit_pushes','saved_direct','next_instruction','minimum_stack_bytes_including_irq_pc'],irq)
    write_csv(out/'iram_aliases.csv',['site','instruction','conditional_address_domain','scope'],[(f'{p:04X}',nodes[p][1],d,s) for p,d,s in [(0x4c5d,'4A..4C','entry 4C48'),(0x4c5f,'4A..4C','entry 4C48'),(0x5a27,'00..FF','kind 00; low sum, arbitrary input'),(0xb3c4,'4A..4C','entry B3BC with A=0'),(0xcf41,'01..FF','boot entry CF3E')]])
    cb=(ct.c_uint8*len(c)).from_buffer_copy(c);counts=Counter();steps=0
    with tempfile.TemporaryDirectory() as td:
        lib=Path(td)/'ref.so';subprocess.run(['gcc','-std=c11','-O0','-Wall','-Wextra','-Werror','-pedantic','-shared','-fPIC','-I'+str(root/'phase14'),'-I'+str(root/'phase15'),str(root/'phase15/out/w2_lift_LOCAL.c'),'-o',str(lib)],check=True)
        dll=ct.CDLL(str(lib));dll.w2_step.argtypes=[ct.POINTER(CPU)];dll.w2_step.restype=ct.c_int
        def create(entry,bank=0,x=None):
            v=CPU();v.pc=entry;v.code=cb;v.code_size=len(c);v.put(0x81,0xa0);v.put(0xd0,bank*8);mem=dict(x or {});trace=[]
            @R
            def rd(_,a,p):trace.append(('R',a));p[0]=mem.get(a,0);return 0
            @W
            def wr(_,a,b):trace.append(('W',a,b));mem[a]=b;return 0
            v.xread=rd;v.xwrite=wr;return v,trace
        def run(v,stops,observe=None,limit=1100):
            nonlocal steps
            for _ in range(limit):
                if v.pc in stops:return v.pc
                if observe:observe(v)
                status=dll.w2_step(ct.byref(v));steps+=1;assert status==0,(hex(v.pc),status)
            raise AssertionError(('budget',hex(v.pc)))
        # Original-instruction table checks, all 256 indices and four register banks.
        for start,jmp,n,default in specs:
            for bank in range(4):
                for i in range(256):
                    v,tr=create(start,bank);v.put(0xe0,i)
                    stops={jmp+1+3*k for k in range(n)}|{default}
                    assert run(v,stops)==(jmp+1+3*i if i<n else default)
                    assert not tr;counts['bounded_dispatch']+=1
        # Observe actual @R0 address just before each indirect store.
        for bank in range(4):
            for val in range(256):
                v,tr=create(0x4c48,bank,{0x3510+i:(val+i)&255 for i in range(3)});v.iram[0x39]=0xfe;obs=[]
                run(v,{0x4c67},lambda v:obs.append((v.pc,v.iram[bank*8])) if v.pc in (0x4c5d,0x4c5f) else None)
                assert obs==[(p,i) for i in range(0x4a,0x4d) for p in (0x4c5d,0x4c5f)] and v.iram[0x39]==0xfe
                assert list(v.iram[0x4a:0x4d])==[(val+i)&255 for i in range(3)]
                counts['loop_readback']+=1
                v,tr=create(0xb3bc,bank);v.put(0xe0,0);v.iram[0x39]=val;v.iram[0x4a:0x4d]=[val]*3;obs=[]
                run(v,{0xb3cc},lambda v:obs.append(v.iram[bank*8]) if v.pc==0xb3c4 else None)
                assert obs==[0x4a,0x4b,0x4c] and v.iram[0x39]==val and not any(v.iram[0x4a:0x4d]);counts['loop_clear']+=1
            v,tr=create(0xcf3e,bank);v.iram[:]=[0x55]*256;obs=[]
            # Check exactly one sweep and its subsequent branch. Nonzero bank
            # self-aliases the active R0 cell and restarts at FF.
            for i in range(255,bank*8,-1):
                assert v.pc==(0xcf3e if i==255 else 0xcf41)
                if i==255:run(v,{0xcf41})
                assert v.iram[bank*8]==i
                run(v,{0xcf42});run(v,{0xcf41,0xcf44})
            if bank==0:
                assert v.pc==0xcf44 and not any(v.iram[1:]);counts['boot_clear_bank0']+=1
            else:
                assert v.pc==0xcf41 and v.iram[bank*8]==bank*8
                run(v,{0xcf42});run(v,{0xcf41});assert v.iram[bank*8]==255
                counts['boot_clear_bank_alias_restart']+=1
            assert v.iram[0x39]==0
        # Direct proof of possible alias in helper at type 00 (not known caller).
        for bank in range(4):
            for low in range(256):
                v,tr=create(0x5a10,bank);v.iram[bank*8+1]=low;v.iram[bank*8+2]=0x12;v.iram[bank*8+3]=0;v.put(0x82,0);v.put(0xe0,0xfe);v.iram[0x39]=0x55
                run(v,{0x5a28});assert v.iram[0x39]==(0xfe if low==0x39 else 0x55);assert not tr;counts['generic_store_alias']+=1
    report={'baseline':BASELINE,'w2_instructions':len(nodes),'sp_explicit_set':'CF52=6F','indirect_stores':len(alias),'table_dispatches':len(specs),'table_entries':len(rows),'other_indirect_jump_sites':['5A78','5AAD','5AD3','5AEB'],'explicit_push_sites':sum(i.startswith('PUSH ') for _,i,_ in nodes.values()),'explicit_pop_sites':sum(i.startswith('POP ') for _,i,_ in nodes.values()),'LCALL_sites':sum(i.startswith('LCALL ') for _,i,_ in nodes.values()),'irq_prologues':len(irq),'stack_bytes_before_wrap_after_6F':144,'cases':dict(counts),'steps':steps,'scope':'entry-conditioned tests against phase15 machine C reference, selector0, no IRQ or hardware; no global alias or stack proof'}
    (out/'alias_dispatch.json').write_text(json.dumps(report,indent=2,sort_keys=True)+'\n');print(report)
if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('root',type=Path);p.add_argument('baseline',type=Path);p.add_argument('out',type=Path);a=p.parse_args();main(a.root.resolve(),a.baseline,a.out)
