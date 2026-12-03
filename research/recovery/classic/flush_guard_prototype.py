#!/usr/bin/env python3
"""Detached F05 prototype: virtual CODE overlay only; never emits firmware."""
import argparse, hashlib, pathlib, sys, tempfile

# Symbolic helper with absolute virtual origin; E000 is NOT a flash reservation.
PROGRAM = '''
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
MOV DPTR,#0x3513
MOVX A,@DPTR
XRL A,0x43
JNZ finish
MOV DPTR,#0x35DF
MOVX A,@DPTR
CJNE A,#0x35,other
SJMP scoped
other:
CJNE A,#0x91,finish
scoped:
MOV A,R7
JNZ latch
MOV DPTR,#0x343C
MOVX A,@DPTR
XRL A,0x43
JZ finish
MOV R7,#0x01
MOV DPTR,#0x3414
MOVX A,@DPTR
ORL A,#0x40
MOVX @DPTR,A
latch:
MOV A,0x42
JNZ finish
MOV R7,#0x26
LCALL 0xCCAC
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

def overlay(root, original, source, destination):
    for sub in ('phase2','phase13','phase14'):sys.path.insert(0,str(root/sub))
    from audit import dec
    from assemble_w1 import Assembler
    from lift_w1 import emit
    asm=Assembler(root/'phase2/audit.py');labels={};rows=[];pc=0xe000
    for line in PROGRAM.strip().splitlines():
        if line.endswith(':'):labels[line[:-1]]=pc;continue
        tail=line.split(',')[-1].split()[-1]
        symbolic=tail.islower() and tail.isalpha()
        sample=line[:-len(tail)]+f'0x{pc:04X}' if symbolic else line
        size=len(asm.encode(pc,sample));rows.append((pc,line,tail if symbolic else None));pc+=size
    helper=b''.join(asm.encode(p,l[:-len(t)]+f'0x{labels[t]:04X}' if t else l) for p,l,t in rows)
    code=bytearray(original);assert len(code)==0xdf65
    hooks={0xb8e4:('756cd8',labels['entry_ok']),0xb900:('756ccb',labels['entry_fail'])}
    for p,(old,t) in hooks.items():
        assert code[p:p+3].hex()==old;code[p:p+3]=bytes([2,t>>8,t&255])
    # Gap inaccessible by design in C lift, not a claim about physical memory.
    code.extend(bytes(0xe000-len(code)));code.extend(helper)
    def line(p):
        n,t,target=dec(code,p);r=dict(offset=p,instruction_or_note=t,target=target,bytes=code[p:p+n].hex())
        out=emit(r).replace('dp_get(s)','w2_dp_get(s)').replace('dp_put(s,','w2_dp_put(s,')
        if 'DPTR' in t:
            prefix=f'case 0x{p:04x}: ';out=prefix+'if(direct_get(s,0x86)>1)return W2_DPTR_SELECTOR_UNKNOWN; '+out[len(prefix):]
        return out
    text=source.read_text();lines=text.splitlines()
    for p in hooks:
        indices=[i for i,l in enumerate(lines) if l.startswith(f'case 0x{p:04x}: ')];assert len(indices)==1;lines[indices[0]]=line(p)
    text='\n'.join(lines)+'\n';marker='int w2_step(w1_cpu *s)';assert text.count(marker)==1
    page='static int w2_page_e0(w1_cpu *s) { uint8_t v=0,w=0;unsigned n=0;(void)v;(void)w;(void)n;switch(s->pc) {\n'+'\n'.join(line(p) for p,_,_ in rows)+'\ndefault:return W1_UNMAPPED;}}\n'
    assert pc<=0xe100;text=text.replace(marker,page+marker)
    marker='case 0xde:return w2_page_de(s);';assert text.count(marker)==1;text=text.replace(marker,marker+'\ncase 0xe0:return w2_page_e0(s);')
    destination.write_text(text)
    return bytes(code),len(helper),labels

# Reuse the exact previously qualified harness, changing only explicit fixture
# expectations and overlay installation. Never modify the archived lift on disk.
def run(backup,root,harness):
    text=harness.read_text();assert hashlib.sha256(harness.read_bytes()).hexdigest()==HARNESS_SHA
    def edit(old,new):
        nonlocal text
        assert text.count(old)==1,old;text=text.replace(old,new)
    edit("lib=pathlib.Path(td)/'ref.so';subprocess.run", "lib=pathlib.Path(td)/'ref.so';trial=pathlib.Path(td)/'trial.c';patched,n,labels=overlay(root,code[0],lift,trial);code=[patched,patched];subprocess.run")
    edit("str(lift),'-o'", "str(trial),'-o'")
    edit("            trace=[];failure=[]", "            mem.update({a:0 for a in range(0x3a00,0x3a80)})\n            mem.update({a:0 for a in range(0x4b20,0x4b50)})\n            mem.update({a:0 for a in range(0x1480,0x14c0)})\n            mem.update({a:0 for a in range(0x4c0b,0x4c13)})\n            mem.update({0x341c:0,0x341d:0})\n            trace=[];failure=[]")
    edit("if scenario in ('ok','wrong_owner'):\n                assert cb()", "if scenario=='ok':\n                assert cb()")
    edit("assert cb()==0xcbad and c.get(0x42)==prior and mem[0x3414]==0", "assert cb()==0xcbad and c.get(0x42)==1 and mem[0x3414]==0")
    edit("mask=0x40 if scenario=='error' else 0x20", "mask=0x20 if scenario=='timeout' else 0x40")
    edit("loop();assert fg()==0xdf5e and c.get(0x42)==prior and c.get(0x46)==0", "expected=int(prior or scenario!='ok');slot=0x23 if prior else 0x26 if expected else 0\n            loop();assert fg()==0xdf5e and c.get(0x42)==expected and c.get(0x46)==0")
    edit("mem[0x3488+ctx]==(0x23 if prior else 0)", "mem[0x3488+ctx]==slot")
    edit("if stage_iu and not prior:", "if stage_iu:")
    edit("assert mem[0x0068]==16 and mem[0x006b]==0", "length=34 if expected else 16\n                assert mem[0x0068]==length and mem[0x006b]==0")
    edit("range(0x1480,0x1490)]==[mem[a] for a in range(0x4b10,0x4b20)]", "range(0x1480,0x1480+length)]==[mem[a] for a in range(0x4b10,0x4b10+length)]")
    edit("assert mem[0x1480]==3 and mem[0x1486]==0", "assert mem[0x1480]==3 and mem[0x1486]==(2 if expected else 0)\n                if expected:assert (mem[0x1492],mem[0x149c],mem[0x149d])==((7,0x27,0) if prior else (4,0x44,0))")
    edit("inc(scenario+('_prior_error_preserved' if prior else '_no_local_error'))", "inc(scenario+('_prior_error_preserved' if prior else '_error_latched' if expected else '_success'))")
    edit("'scope':'original C lift, seeded foreground, actual scheduler loop, explicit descriptor events and SFR byte latches; no hardware completion or host status delivery'", "'scope':'detached virtual machine-code overlay in generated C lift; no flash placement or hardware', 'helper_bytes':n, 'hook_bytes':6")
    ns={'overlay':overlay,'__name__':'detached_fixture'};exec(compile(text,str(harness),'exec'),ns)
    return ns['run'](backup,root,True)

HARNESS_SHA='d66e3d1c1322acc9f32ca04a2140c82636299eac1ade402e0ae4f1473666b30c'
if __name__=='__main__':
    import json
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('backup',type=pathlib.Path);p.add_argument('root',type=pathlib.Path);p.add_argument('harness',type=pathlib.Path);a=p.parse_args();print(json.dumps(run(a.backup,a.root,a.harness),indent=2,sort_keys=True))
