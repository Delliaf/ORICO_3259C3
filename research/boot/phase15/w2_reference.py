#!/usr/bin/env python3
"""W2 owner-local exact assembly and host reference generation. No image output.
Only candidate instructions are executable by the reference; gap bytes preserved
as data without asserting that all are data. Unknown @Ri MOVX traps, not guesses.
"""
import argparse,sys,hashlib,collections,json,csv,importlib.util
from pathlib import Path

def main(root,baseline,out):
 root=root.resolve();out.mkdir(parents=True,exist_ok=True)
 for d in ('phase14','phase13','phase5/completion','phase5','phase4','phase3','phase2','research/tools'):sys.path.insert(0,str(root/d))
 from register_compare import w2_nodes,load_image,checked,BASELINE
 from assemble_w1 import Assembler
 from lift_w1 import emit
 b=checked(load_image(baseline),BASELINE)
 assert len(b)==0x80000 and b[0x10000:0x1fffc]==b[0x30000:0x3fffc]
 c=b[0x10000:0x10000+0xdf65];n=w2_nodes(c,root/'phase2/audit.py');assert len(n)==28562
 prior=set(n);seeds=set(n);proof=[]
 spec=importlib.util.spec_from_file_location('audit_w2_15',root/'phase2/audit.py');audit=importlib.util.module_from_spec(spec);spec.loader.exec_module(audit)
 # Bounds check at each table's predecessor; JMP index*3 into 12 LJMP stubs.
 for site in (0x8013,0x954d):
  p=site-18;assert c[p:p+3]==bytes.fromhex('b40c00') and c[p+3]==0x50
  assert c[p+5:site+1]==b'\x90'+(site+1).to_bytes(2,'big')+bytes.fromhex('75f003a4c58325f0c58373')
  for i in range(12):
   t=site+1+3*i;assert c[t]==2;seeds.add(t);proof.append((f'{site:04X}',f'{t:04X}','bounded LJMP table',i))
 while True:
  n,e,conf,own=audit.trace(c,sorted(seeds),len(c));assert not conf and prior<=set(n)
  add=set()
  # Explicitly observed 5AE6 caller slots from phase9/previous CFG.
  for p in sorted(n):
   q=c[p:p+6]
   if len(q)==6 and q[0]==q[3]==0x75 and q[1] in (0x54,0x58,0x5c,0x60,0x68,0x6c) and q[4]==q[1]+1 and p+3 in n:
    t=q[2]*256+q[5]
    if t not in n and 0<t<len(c):add.add(t);proof.append((f'{p:04X}',f'{t:04X}','literal callback candidate',f'{q[1]:02X}:{q[4]:02X}'))
  if not add:break
  seeds.update(add)
 assert len(n)==28953
 with (out/'w2_new_roots.csv').open('w',newline='') as f:w=csv.writer(f,lineterminator='\n');w.writerow(['writer_or_dispatch','target','kind','index_or_slot']);w.writerows(proof)
 asm=Assembler(root/'phase2/audit.py');pages=collections.defaultdict(list);ops=collections.Counter();owner=set();unmodeled=[]
 for p,(size,ins,t) in sorted(n.items()):
  raw=c[p:p+size];assert asm.encode(p,ins)==raw and not owner.intersection(range(p,p+size));owner.update(range(p,p+size));ops[ins.split()[0]]+=1
  if ins.startswith('MOVX') and '@DPTR' not in ins:
   line=f'case 0x{p:04x}: return W2_MOVX_RI_UNMODELED;';unmodeled.append({'pc':f'{p:04X}','reason':'MOVX @Ri high address mapping not proven'})
  else:
   r=dict(offset=p,instruction_or_note=ins,target=t,bytes=raw.hex());line=emit(r).replace('dp_get(s)','w2_dp_get(s)').replace('dp_put(s,','w2_dp_put(s,')
   if 'DPTR' in ins:
    prefix=f'case 0x{p:04x}: ';assert line.startswith(prefix);line=prefix+'if(direct_get(s,0x86)>1)return W2_DPTR_SELECTOR_UNKNOWN; '+line[len(prefix):]
  pages[p>>8].append(line)
 assert len(owner)==54580
 with (out/'w2_lift_LOCAL.c').open('w') as f:
  f.write('#include "w2_cpu.h"\n/* Generated local reference. Not target C. */\n')
  for page,lines in sorted(pages.items()):f.write(f'static int w2_page_{page:02x}(w1_cpu *s) {{ uint8_t v=0,w=0;unsigned n=0;(void)v;(void)w;(void)n;switch(s->pc) {{\n'+'\n'.join(lines)+'\ndefault:return W1_UNMAPPED;}}\n')
  f.write('int w2_step(w1_cpu *s) {if(!s)return W1_BAD_BANK;switch(s->pc>>8) {\n')
  for page in sorted(pages):f.write(f'case 0x{page:02x}:return w2_page_{page:02x}(s);\n')
  f.write('default:return W1_UNMAPPED;}}\n')
 # Preserve every byte of the code span, even unclassified ranges; no new entry roots.
 lines=[];gaps=[];p=0
 while p<len(c):
  if p in n:
   size,ins,_=n[p];lines.append(f'{p:04X}: {ins}');p+=size
  else:
   a=p
   while p<len(c) and p not in n:p+=1
   gaps.append((f'{a:04X}',f'{p:04X}',p-a,'unclassified; retained as bytes'))
   for q in range(a,p,16):lines.append(f'{q:04X}: .db {c[q:min(p,q+16)].hex()}')
 assert asm.assemble(lines)==c
 (out/'w2_LOCAL.asm').write_text('\n'.join(lines)+'\n')
 with (out/'w2_gaps.csv').open('w',newline='') as f:w=csv.writer(f,lineterminator='\n');w.writerow(['start','end_exclusive','size','status']);w.writerows(gaps)
 report={'baseline':BASELINE,'w2_code_span_bytes':len(c),'w2_code_sha256':hashlib.sha256(c).hexdigest(),'identical_windows_through_fffb':True,'previous_candidate_instructions':len(prior),'new_candidate_instructions':len(n)-len(prior),'candidate_instructions':len(n),'candidate_bytes':len(owner),'unclassified_bytes':len(c)-len(owner),'unclassified_ranges':len(gaps),'independently_reencoded_instructions':len(n),'whole_code_span_roundtrip':True,'reference_generated_cases':len(n),'unmodeled_instruction_cases':unmodeled,'opcode_counts':dict(sorted(ops.items())),'hardware_validation':False,'target_firmware':False}
 (out/'w2_summary.json').write_text(json.dumps(report,indent=2,sort_keys=True)+'\n');print(json.dumps(report,indent=2))
if __name__=='__main__':
 p=argparse.ArgumentParser();p.add_argument('root',type=Path);p.add_argument('baseline',type=Path);p.add_argument('out',type=Path);a=p.parse_args();main(a.root,a.baseline,a.out)
