#!/usr/bin/env python3
"""Pinned original W2 static control-flow evidence, not dynamic reachability.
Do not treat direct-call inventory as exhaustive (ROM/indirect calls/aliases unknown).
"""
import argparse,hashlib,json,pathlib,re,sys
p=argparse.ArgumentParser();p.add_argument('phase16');p.add_argument('--wrong-pair-oracle',action='store_true');p.add_argument('--wrong-setter-oracle',action='store_true');args=p.parse_args()
asm=pathlib.Path(args.phase16)/'phase15/out/w2_LOCAL.asm'
s=asm.read_text()
assert 'D4B3: JB 0x0B,0xD4C6' in s and 'D724: JNB 0x0B,0xD734' in s
refs={target:sorted((int(x,16),op) for x,op in re.findall(r'(?m)^([0-9A-F]{4}): (LCALL|LJMP) 0x'+target+'$',s)) for target in ('D4B3','D724','D4C7')}
assert refs['D4B3']==[(0x6756,'LCALL'),(0x67d8,'LCALL'),(0xb2ea,'LCALL'),(0xc27d,'LCALL'),(0xcc8e,'LCALL'),(0xd211,'LCALL'),(0xd5ed,'LCALL')]
assert refs['D724']==[(0x677f,'LCALL'),(0x6801,'LCALL'),(0xb30e,'LJMP'),(0xc2a5,'LJMP'),(0xcca9,'LJMP'),(0xd225,'LJMP'),(0xd5fd,'LJMP')]
assert refs['D4C7']==[(0xb4b7,'LCALL'),(0xbafd,'LCALL'),(0xcb56,'LCALL'),(0xdccb,'LJMP'),(0xdde9,'LCALL')]
pairs=list(zip([x[0] for x in refs['D4B3']],[x[0] for x in refs['D724']]))
assert pairs==[(0x6756,0x677f),(0x67d8,0x6801),(0xb2ea,0xb30e),(0xc27d,0xc2a5),(0xcc8e,0xcca9),(0xd211,0xd225),(0xd5ed,0xd5fd)]
setbits=re.findall(r'(?m)^([0-9A-F]{4}): SETB 0x0B$',s)
clearbits=re.findall(r'(?m)^([0-9A-F]{4}): CLR 0x0B$',s)
assert setbits==['D4B6'] and clearbits==['D732']
# Direct-byte 0x21 is NOT bit address 0x21; these are different IRAM locations.
byte21=re.findall(r'(?m)^([0-9A-F]{4}): (?:MOV 0x21,|ANL 0x21,|ORL 0x21,|INC 0x21$|DEC 0x21$|POP 0x21$)',s)
assert not byte21,byte21
if args.wrong_pair_oracle:assert pairs==pairs[:-1],'deliberately wrong pairing rejected'
if args.wrong_setter_oracle:assert setbits==['D4B6','D4C0'],'deliberate incorrect setter rejected'
print(json.dumps({'w2_asm_sha256':hashlib.sha256(asm.read_bytes()).hexdigest(),'d4b3_direct_lcall':[f'{x:04X}' for x,_ in refs['D4B3']],'d724_direct_lcall_or_ljmp':[f'{x:04X}:{op}' for x,op in refs['D724']],'candidate_lexical_pairs':[f'{a:04X}->{b:04X}' for a,b in pairs],'d4c7_direct_call_or_tail_jump':[f'{x:04X}:{op}' for x,op in refs['D4C7']],'explicit_bit0b_set':setbits,'explicit_bit0b_clear':clearbits,'direct_byte21_writer_subset':byte21,'scope':'ordinary generated W2 assembly only; pairing is lexical neighborhood, no exhaustive reachability/IRQ/ROM/hardware or hidden pointer writes'},sort_keys=True,indent=2))
