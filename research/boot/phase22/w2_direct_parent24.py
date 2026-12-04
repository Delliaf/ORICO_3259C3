#!/usr/bin/env python3
"""W01 Phase24Y lexical direct-parent map from pinned original W2 disassembly.
Not a reachability proof: no indirect/ROM/hardware or native event provenance.
"""
import argparse,hashlib,json,pathlib,re
p=argparse.ArgumentParser();p.add_argument('phase16')
p.add_argument('--wrong-guard',action='store_true');p.add_argument('--wrong-dptr',action='store_true')
a=p.parse_args();asm=pathlib.Path(a.phase16)/'phase15/out/w2_LOCAL.asm'
source=asm.read_bytes();assert hashlib.sha256(source).hexdigest()=='b69f7d5901e09d4483012241de5cf7db90a46d39abc2a44a84cda0ac3cc4a4b9'
s=source.decode();rows={int(addr,16):instr for addr,instr in re.findall(r'(?m)^([0-9A-F]{4}): ([^\r\n]+)$',s)}
expected={
 'C27D':[(0x6f79,'LCALL'),(0x6f91,'LCALL'),(0xb0e6,'LCALL'),(0xc6d8,'LCALL'),(0xd20e,'LJMP'),(0xd899,'LCALL'),(0xdd9a,'LCALL')],
 'CC8E':[(0x847e,'LCALL'),(0xac6f,'LCALL'),(0xb540,'LCALL'),(0xb6db,'LCALL'),(0xb71c,'LCALL'),(0xb8d7,'LCALL'),(0xc4fe,'LCALL'),(0xc808,'LCALL')],
 'D211':[(0xd873,'LCALL'),(0xd8a3,'LCALL')],
 'D5ED':[(0xd2f7,'LCALL'),(0xd3a7,'LCALL')],
}
for target,sites in expected.items():
 observed=sorted((int(addr,16),op) for addr,op in re.findall(r'(?m)^([0-9A-F]{4}): (LCALL|LJMP) 0x'+target+'$',s))
 assert observed==sites,(target,observed)
assert sum(map(len,expected.values()))==19
# Seven CC8E callsites have a MOV DPTR7098 / MOVX / JNB ACC.0 precondition.
bit0=[addr for addr,_ in expected['CC8E'] if addr!=0xb71c]
for addr in bit0:
 assert rows[addr-7]=='MOV DPTR,#0x7098',(hex(addr),rows.get(addr-7))
 assert rows[addr-4]=='MOVX A,@DPTR'
 assert rows[addr-3].startswith('JNB 0xE0,')
# Eighth callsite is a conjunction: 7098 bit5 SET and 632C bit1 CLEAR.
assert rows[0xb70e]=='MOV DPTR,#0x7098' and rows[0xb711]=='MOVX A,@DPTR'
assert rows[0xb712]=='JNB 0xE5,0xB734'
assert rows[0xb715]=='MOV DPTR,#0x632C' and rows[0xb718]=='MOVX A,@DPTR'
assert rows[0xb719]=='JB 0xE1,0xB726'
for addr,_ in expected['D5ED']:
 assert rows[addr-6]=='MOV DPTR,#0x7E09' and rows[addr-3]=='MOVX A,@DPTR'
 assert rows[addr-2].startswith('JNZ 0x')
# C27D and CC8E pass opposite AB00 dual-DPTR orientations.
assert [rows[x] for x in (0xc283,0xc285,0xc287,0xc289,0xc28b)]==[
 'MOV R6,#0x34','MOV R7,#0x2C','MOV R3,#0x0C','MOV R5,#0x00','MOV R4,#0x63']
assert [rows[x] for x in (0xcc91,0xcc93,0xcc95,0xcc97,0xcc99)]==[
 'MOV R4,#0x34','MOV R5,#0x2C','MOV R3,#0x10','MOV R7,#0x00','MOV R6,#0x63']
if a.wrong_guard:assert len(bit0)==8,'deliberately wrong uniform-bit0 CC8E guard rejected'
if a.wrong_dptr:assert rows[0xcc91]=='MOV R4,#0x63','deliberately wrong CC8E destination direction rejected'
print(json.dumps({'w2_asm_sha256':hashlib.sha256(source).hexdigest(),
 'direct_parent_sites':{k:[f'{addr:04X}:{op}' for addr,op in v] for k,v in expected.items()},
 'total_direct_lexical_edges':sum(map(len,expected.values())),
 'cc8e_acc0_gates':[f'{addr:04X}' for addr in bit0],
 'cc8e_7098_bit5_632c_bit1_conjunction':'B71C',
 'd5ed_7e09_zero_gates':['D2F7','D3A7'],
 'direction_c27d':'XDATA342C -> XDATA6300, 12B',
 'direction_cc8e':'XDATA6300 -> XDATA342C, 16B',
 'scope':'Pinned original ordinary generated W2 disassembly; static exact direct branches only, NOT physical reachability/IRQ/DMA/hardware or indirect/ROM completeness'},sort_keys=True,indent=2))
