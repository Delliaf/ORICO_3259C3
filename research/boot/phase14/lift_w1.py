#!/usr/bin/env python3
"""Translate each classified instruction to portable C operations; generated
sources contain original control flow and stay owner-local. Not a target compiler.
A missing/unclassified PC traps; CODE data is a caller-provided verified block.
"""
import argparse,collections,json,hashlib,importlib.util
from pathlib import Path

def val(s):
    if s.startswith('#'):return s[1:]
    if s=='A':return 'direct_get(s,0xe0)'
    if s=='C':return 'bit_get(s,0xd7)'
    if s.startswith('0x'):return f'direct_get(s,{s})'
    if s.startswith('@R'):return f'ri_get(s,{s[2:]})'
    if s.startswith('R'):return f'rn_get(s,{s[1:]})'
    raise ValueError(s)
def put(d,v):
    if d=='A':return f'direct_put(s,0xe0,(uint8_t)({v}));'
    if d=='C':return f'bit_put(s,0xd7,{v});'
    if d.startswith('0x'):return f'direct_put(s,{d},(uint8_t)({v}));'
    if d.startswith('@R'):return f'ri_put(s,{d[2:]},(uint8_t)({v}));'
    if d.startswith('R'):return f'rn_put(s,{d[1:]},(uint8_t)({v}));'
    raise ValueError(d)
def bit(d):return f'bit_get(s,{d})'
def branch(cond,t):return f'if ({cond}) s->pc=0x{t:04x};'
def emit(r):
    p=r['offset'];s=r['instruction_or_note'];op,_,arg=s.partition(' ');a=arg.split(',');d=a[0];b=a[1] if len(a)>1 else '';t=r['target'];q=p+len(bytes.fromhex(r['bytes']))
    pre=f's->pc=0x{q:04x};';end='parity(s);return W1_OK;';body=''
    if op=='MOV':
        if d=='DPTR':body=f'dp_put(s,{b[1:]});'
        elif d=='C':body=f'bit_put(s,0xd7,{bit(b)});'
        elif b=='C':body=f'bit_put(s,{d},bit_get(s,0xd7));'
        else:body=put(d,val(b))
    elif op=='MOVX':
        # Failure leaves PC at the failed instruction and makes no fictitious success.
        if d=='A':body=f'if(!s->xread){{s->pc=0x{p:04x};return W1_NO_BUS;}} if(s->xread(s->ctx,dp_get(s),&v)){{s->pc=0x{p:04x};return W1_BUS_FAULT;}} direct_put(s,0xe0,v);'
        else:body=f'if(!s->xwrite){{s->pc=0x{p:04x};return W1_NO_BUS;}} if(s->xwrite(s->ctx,dp_get(s),direct_get(s,0xe0))){{s->pc=0x{p:04x};return W1_BUS_FAULT;}}'
    elif op=='MOVC':body=f'n=(uint16_t)(dp_get(s)+direct_get(s,0xe0));if(!s->code||n>=s->code_size){{s->pc=0x{p:04x};return W1_CODE_RANGE;}}direct_put(s,0xe0,s->code[n]);'
    elif op in ('ADD','ADDC','SUBB'):body=f'alu(s,{val(b)},{"0" if op=="ADD" else "bit_get(s,0xd7)"},{int(op=="SUBB")});'
    elif op in ('ANL','ORL','XRL'):body=put(d,f'{val(d)} {dict(ANL="&",ORL="|",XRL="^")[op]} {val(b)}')
    elif op in ('INC','DEC'):
        sign='+' if op=='INC' else '-';body=f'dp_put(s,(uint16_t)(dp_get(s){sign}1));' if d=='DPTR' else put(d,f'{val(d)}{sign}1')
    elif op in ('CLR','SETB','CPL'):
        if d in ('A','C'):body=put(d,('0' if op=='CLR' else '1' if op=='SETB' else f'{val(d)}^{255 if d=="A" else 1}'))
        else:body=f'bit_put(s,{d},{"0" if op=="CLR" else "1" if op=="SETB" else "!"+bit(d)});'
    elif op=='XCH':body=f'v={val(d)};w={val(b)};'+put(d,'w')+put(b,'v')
    elif op=='PUSH':body=f'push(s,{val(d)});'
    elif op=='POP':body=f'v=pop(s);'+put(d,'v')
    elif op in ('RLC','RRC'):
        body='v=direct_get(s,0xe0);w=(uint8_t)bit_get(s,0xd7);'+('bit_put(s,0xd7,v>>7);direct_put(s,0xe0,(uint8_t)((v<<1)|w));' if op=='RLC' else 'bit_put(s,0xd7,v&1);direct_put(s,0xe0,(uint8_t)((v>>1)|(w<<7)));')
    elif op=='SWAP':body='v=direct_get(s,0xe0);direct_put(s,0xe0,(uint8_t)((v>>4)|(v<<4)));'
    elif op=='MUL':body='n=(unsigned)direct_get(s,0xe0)*direct_get(s,0xf0);direct_put(s,0xe0,(uint8_t)n);direct_put(s,0xf0,(uint8_t)(n>>8));bit_put(s,0xd7,0);bit_put(s,0xd2,n>255);'
    elif op=='DIV':body=f'v=direct_get(s,0xe0);w=direct_get(s,0xf0);bit_put(s,0xd7,0);if(!w){{bit_put(s,0xd2,1);s->pc=0x{p:04x};return W1_DIV_ZERO;}}direct_put(s,0xe0,v/w);direct_put(s,0xf0,v%w);bit_put(s,0xd2,0);'
    elif op in ('LCALL','ACALL'):body=f'push_pc(s,s->pc);s->pc=0x{t:04x};'
    elif op in ('LJMP','AJMP','SJMP'):body=f's->pc=0x{t:04x};'
    elif op=='JMP':body='s->pc=(uint16_t)(dp_get(s)+direct_get(s,0xe0));'
    elif op=='RET':body='s->pc=pop_pc(s);'
    elif op=='RETI':body='s->pc=pop_pc(s);';end='parity(s);return W1_RETI_BOUNDARY;'
    elif op in ('JZ','JNZ','JC','JNC'):body=branch({'JZ':'!direct_get(s,0xe0)','JNZ':'direct_get(s,0xe0)','JC':'bit_get(s,0xd7)','JNC':'!bit_get(s,0xd7)'}[op],t)
    elif op in ('JB','JNB'):body=branch(('!' if op=='JNB' else '')+bit(d),t)
    elif op=='CJNE':body=f'v={val(d)};w={val(b)};bit_put(s,0xd7,v<w);'+branch('v!=w',t)
    elif op=='DJNZ':body=f'v=(uint8_t)({val(d)}-1);'+put(d,'v')+branch('v!=0',t)
    elif op=='NOP':pass
    else:raise ValueError((p,s))
    return f'case 0x{p:04x}: {pre}{body}{end}'
def lift(root,out):
    out.mkdir(parents=True,exist_ok=True);summary=[]
    spec=importlib.util.spec_from_file_location('audit_decoder',root/'phase2/audit.py');audit=importlib.util.module_from_spec(spec);spec.loader.exec_module(audit)
    expected=['5cfe657b2bc65d2153eed3d6ff3db9d42f1c007d4bd9b4f27f15cc6f6e5e19ea','6a894a91c13ae9af8b8c569f0a9575c44ceff4e09fea75fb99da1f02a0e23d10']
    for bank in (0,1):
        pages=collections.defaultdict(list);ops=collections.Counter();n=0
        records=list(map(json.loads,(root/f'phase13/out/bank{bank}_lossless_LOCAL.jsonl').open()));image=bytearray()
        for r in records:
            if r['offset']!=len(image):raise ValueError('partition gap/overlap')
            image.extend(bytes.fromhex(r['bytes']))
        if hashlib.sha256(image).hexdigest()!=expected[bank]:raise ValueError('decoded input SHA mismatch')
        for r in records:
            if r['kind'] not in ('candidate-code','orphan-code','isolated-ret'):continue
            if audit.dec(image,r['offset'])!=(len(bytes.fromhex(r['bytes'])),r['instruction_or_note'],r['target']):raise ValueError(('IR decoder mismatch',bank,r['offset']))
            pages[r['offset']>>8].append(emit(r));ops[r['instruction_or_note'].split()[0]]+=1;n+=1
        p=out/f'bank{bank}_lift_LOCAL.c'
        with p.open('w') as f:
            f.write('#include "w1_cpu.h"\n/* Generated owner-local C control-flow representation. No device backend. */\n')
            for page,lines in sorted(pages.items()):
                f.write(f'static int page_{page:02x}(w1_cpu *s) {{ uint8_t v=0,w=0;unsigned n=0;(void)v;(void)w;(void)n;switch(s->pc) {{\n'+'\n'.join(lines)+'\ndefault:return W1_UNMAPPED;}}\n')
            f.write(f'int w1_bank{bank}_step(w1_cpu *s) {{switch(s->pc>>8) {{\n')
            for page in sorted(pages):f.write(f'case 0x{page:02x}:return page_{page:02x}(s);\n')
            f.write('default:return W1_UNMAPPED;}}\n')
        summary.append({'bank':bank,'instructions':n,'pages':len(pages),'opcodes_by_mnemonic':dict(sorted(ops.items()))})
    (out/'lift_summary.json').write_text(json.dumps(summary,indent=2)+'\n');print([(x['bank'],x['instructions']) for x in summary])
if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('root',type=Path);p.add_argument('out',type=Path);a=p.parse_args();lift(a.root,a.out)
