#!/usr/bin/env python3
"""Detached F05 V2 dual-DPTR comparison and experimental save/select/restore variant."""
import argparse, hashlib, itertools, json, pathlib, sys, zipfile
BASE='6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f'
# Symbolic V2 helper transcribed from the pinned V1 and V2 PROGRAM definitions.
PROGRAM='''
entry_ok:
PUSH 0xD0
PUSH 0xE0
PUSH 0x82
PUSH 0x83
MOV A,R7
PUSH 0xE0
MOV R7,#0x00
SJMP guard
entry_fail:
PUSH 0xD0
PUSH 0xE0
PUSH 0x82
PUSH 0x83
MOV A,R7
PUSH 0xE0
MOV R7,#0x01
guard:
JNB 0x10,finish
MOV A,0x46
CJNE A,#0x0B,finish
MOV A,0x54
CJNE A,#0xDD,finish
MOV A,0x55
CJNE A,#0xA4,finish
MOV A,0x40
CLR C
SUBB A,#0x0F
JNC finish
MOV DPTR,#0x35DF
MOVX A,@DPTR
CJNE A,#0x35,other
SJMP scoped
other:
CJNE A,#0x91,finish
scoped:
MOV A,R7
JNZ latch
MOV DPTR,#0x3513
MOVX A,@DPTR
XRL A,0x43
JNZ mismatch
MOV DPTR,#0x343C
MOVX A,@DPTR
XRL A,0x43
JZ finish
mismatch:
MOV R7,#0x01
MOV DPTR,#0x3414
MOVX A,@DPTR
ORL A,#0x40
MOVX @DPTR,A
latch:
MOV A,0x42
JZ fallback
MOV A,#0x88
ADD A,0x40
MOV 0x82,A
CLR A
ADDC A,#0x34
MOV 0x83,A
MOVX A,@DPTR
JZ fallback
MOV R7,A
CLR C
SUBB A,#0x41
JNC fallback
MOV A,R7
SJMP record
fallback:
MOV R7,#0x26
record:
LCALL 0xCCAC
MOV R7,#0x01
finish:
MOV A,R7
JZ success
MOV 0x6C,#0xCB
MOV 0x6D,#0xAD
SJMP restore
success:
MOV 0x6C,#0xD8
MOV 0x6D,#0x83
restore:
POP 0xE0
MOV R7,A
POP 0x83
POP 0x82
POP 0xE0
POP 0xD0
RET
'''
# Only an isolated ABI hypothesis: save DPS, force DPTR0 inside, restore DPS.
# No interrupt exclusion or proof of arbitrary SFR selector values.
DPS_VARIANT=PROGRAM.replace('PUSH 0xD0\n','PUSH 0x86\nMOV 0x86,#0x00\nPUSH 0xD0\n').replace('POP 0xD0\nRET','POP 0xD0\nPOP 0x86\nRET')
def assemble(root,original,program):
    from assemble_w1 import Assembler
    asm=Assembler(root/'phase2/audit.py');labels={};rows=[];pc=0xe000
    for line in program.strip().splitlines():
        if line.endswith(':'):labels[line[:-1]]=pc;continue
        tail=line.split(',')[-1].split()[-1];sym=tail.islower() and tail.isalpha()
        size=len(asm.encode(pc,line[:-len(tail)]+f'0x{pc:04X}' if sym else line));rows.append((pc,line,tail if sym else None));pc+=size
    helper=b''.join(asm.encode(p,l[:-len(t)]+f'0x{labels[t]:04X}' if t else l) for p,l,t in rows)
    code=bytearray(original)
    for p,old,name in ((0xb8e4,'756cd8','entry_ok'),(0xb900,'756ccb','entry_fail')):
        assert code[p:p+3].hex()==old;t=labels[name];code[p:p+3]=bytes([2,t>>8,t&255])
    code.extend(bytes(0xe000-len(code)));code.extend(helper)
    return bytes(code),len(helper),hashlib.sha256(helper).hexdigest()
def run(backup,root):
    with zipfile.ZipFile(backup) as z: raw=[z.read(n) for n in z.namelist() if n.endswith(('orico_spi_1.bin','orico_spi_2.bin'))]
    assert len(raw)==2 and raw[0]==raw[1] and hashlib.sha256(raw[0]).hexdigest()==BASE
    code=[raw[0][i:i+0xdf65] for i in (0x10000,0x30000)];assert code[0]==code[1]
    for d in ('phase10','phase13'):sys.path.insert(0,str(root/d))
    from vm_w1 import VM
    v2,n2,h2=assemble(root,code[0],PROGRAM);v3,n3,h3=assemble(root,code[0],DPS_VARIANT);assert n2==156 and n3==168
    counts={}
    def inc(k):counts[k]=counts.get(k,0)+1
    for rb,owner,dps,hook,op,variant,prior,slot in itertools.product(range(4),range(2),(0,1),(0xb8e4,0xb900),(0x35,0x91,0x1b),('match','returned_mismatch','selector_mismatch','not_busy','not_state'),(0,1,2),(0,0x23,255)):
        d={0xd0:rb*8,0x40:owner,0x43:owner,0x42:prior,0x46:0 if variant=='not_state' else 0x0b,0x54:0xdd,0x55:0xa4,0xe0:0xa5,0x82:0x14,0x83:0x34,0x84:0x67,0x85:0x45,0x86:dps,rb*8+7:0x5a}
        m={0x35df:op,0x3513:owner^int(variant=='selector_mismatch'),0x343c:owner^int(variant=='returned_mismatch'),0x3414:0x20,0x3488+owner:slot,0x3488+(owner^1):0x55}
        scope=op in (0x35,0x91) and variant not in ('not_busy','not_state');failure=hook==0xb900 or (scope and variant in ('returned_mismatch','selector_mismatch'))
        want=dict(m);ed=dict(d);ed.update({0x6c:0xcb if failure else 0xd8,0x6d:0xad if failure else 0x83})
        if scope and failure:
            if hook==0xb8e4:want[0x3414]|=0x40
            want[0x3488+owner]=slot if prior and 1<=slot<=64 else 0x26;ed[0x42]=1;ed[0x41]=3
        def vm(img):
            v=VM(img,m,d,{0x10:int(variant!='not_busy')});assert v.run(hook)[0]=='ret' and not v.stack and not v.ret
            return v
        def matches(v):return v.x==want and all(v.get(a)==b for a,b in ed.items())
        old=vm(v2);new=vm(v3);assert matches(new)
        assert set(new.reads)<=set(m) and all(a in m for a,_ in new.writes)
        if dps==0:assert matches(old);inc('v2_dps0_pass')
        else:
            inc('v2_dps1_pass' if matches(old) else 'v2_dps1_state_mismatch')
            if any(a not in (0x3414,0x3488+owner) for a,_ in old.writes):inc('v2_dps1_unexpected_write_address')
            if old.x[0x3488+owner]!=want[0x3488+owner]:inc('v2_dps1_error_slot_mismatch')
        inc('dps_variant_pass')
    return {'baseline_sha256':BASE,'cases':counts,'v2_helper_bytes':n2,'dps_variant_helper_bytes':n3,'v2_helper_sha256':h2,'dps_variant_helper_sha256':h3,'scope':'detached opcode VM with abstract stack and explicit DPS0/1, no IRQ or actual physical placement; V2 symbolic helper transcribed','hardware_validated':False,'release_approved':False}
if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('backup',type=pathlib.Path);p.add_argument('root',type=pathlib.Path);a=p.parse_args();print(json.dumps(run(a.backup,a.root),indent=2,sort_keys=True))
