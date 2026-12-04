#!/usr/bin/env python3
"""Source-only, pinned original Ghidra W2 direct Rn -> DPL/DPH census.

Classification of 8051 MOV direct,Rn from ORIGINAL disassembled starts:
0x88..8F followed by immediate direct SFR 82/83, not raw byte matches.
All original P-code destination/source ops and CFG entry callers verified.
No assumption that every register source is a real hardware pointer.
"""
import argparse,collections,json,os
from pathlib import Path
from conditional_review import read_plan
from classified_decompiler import need,sha
ROOT=Path(__file__).resolve().parent
CODE_SHA='2efc016a0ee58c921b0f68f3a957df6b2e45bc2607f24a479aac29b30b6b7e54'
PCODE_SHA='26c6b679c8a9324b2a7d45d05354db1888867d5096b32e6ea7c5b57c5510d05b'
CFG_SHA='372f4f528955a3ae7cdea985d9bfdd18f0c04b91960293589680bef6765259b8'
ROOT_CALLS={0xaaec:66,0xaaf6:4,0x59f7:10}
ROOT_BRANCHES={0xaaec:13,0xaaf6:1,0x59f7:0}
NEEDED={0xaaec:'8e838f82e4f0a3ddfc22',
        0xaaf6:'8e838f82edf0a3dbfc22',
        0x59f7:'bb010689828a83e0225002e722bbfe02e32289828a83e49322'}

def main():
 ap=argparse.ArgumentParser(description=__doc__)
 ap.add_argument('scratch',type=Path)
 ap.add_argument('--out',type=Path,required=True)
 a=ap.parse_args()
 need(os.environ.get('GITHUB_ACTIONS','').lower()!='true','private original evidence never on public CI')
 os.umask(0o077)
 a.out.mkdir(mode=0o700,parents=False,exist_ok=False)
 p=a.scratch/'owner-decompile.S2gDec/original-plan/w2'
 pin=json.loads((ROOT/'original-decompile-results.json').read_text())['views']['w2']
 code,starts,_=read_plan(p,'w2',pin)
 need(len(code)==57189 and sha(code)==CODE_SHA,'pinned original W2 Ghidra logical CODE')
 need(len(starts)==29363 and pin['pcode_ops']==343054,'original W2 classified/P-code size')
 need(sha((p/'export/pcode.tsv').read_bytes())==PCODE_SHA,'pinned original Ghidra P-code TSV')
 need(sha((p/'raw-edges.tsv').read_bytes())==CFG_SHA,'pinned original raw CFG TSV')
 for pc,hx in NEEDED.items():
  need(pc in starts and code[pc:pc+len(hx)//2].hex()==hx,'original AAEC/AAF6/59F7 exact source')
 targets=collections.Counter()
 site_details=[]
 for pc,(n,_) in starts.items():
  if n==2 and 0x88<=code[pc]<=0x8f and code[pc+1] in (0x82,0x83):
   reg=code[pc]-0x88
   dest=code[pc+1]
   targets[(reg,dest)]+=1
   site_details.append((pc,reg,dest))
 need(sum(targets.values())==150,'bounded original direct Rn->DPL/DPH census')
 relevant=set(pc for pc,_,_ in site_details)
 relevant_ops=collections.defaultdict(list)
 for line in (p/'export/pcode.tsv').open():
  if not line.startswith('P\t'):continue
  f=line.rstrip().split('\t')
  pc=int(f[1])
  if pc in relevant:
   relevant_ops[pc].append((f[3],f[4],f[5:]))
 for pc,reg,dest in site_details:
  need(any(op=='COPY' and to==f'register:{(0x82 if dest==0x83 else 0x83):x}:1' for op,to,args in relevant_ops[pc]),
       'Ghidra P-code actual source instruction direct DPTR register copy')
 for pc,dest in ((0xaaec,0x83),(0xaaee,0x82),(0xaaf6,0x83),(0xaaf8,0x82),
                 (0x59fa,0x82),(0x59fc,0x83),(0x5a09,0x82),(0x5a0b,0x83)):
  need(any(src==pc and d==dest for src,reg,d in site_details),
       'critical source register pointer writer known byte and P-code')
 edges=collections.defaultdict(collections.Counter)
 callsites=collections.defaultdict(list)
 for line in (p/'raw-edges.tsv').open():
  f=line.rstrip().split('\t')
  src,dst,kind=int(f[0]),int(f[1]),f[2]
  if dst in ROOT_CALLS:
   edges[dst][kind]+=1
   callsites[dst].append((src,kind))
 for dest,expected in ROOT_CALLS.items():
  need(edges[dest]['call']==expected and edges[dest]['branch']==ROOT_BRANCHES[dest],
       'pinned original classified direct call root count')
 evidence={'private_direct_original_Rn_to_DPTR_sites':[
              {'pc':f'{pc:04X}','source_R':reg,'destination':f'{dest:02X}',
               'exact_bytes':code[pc:pc+2].hex(),
               'Ghidra_original_Pcode':relevant_ops[pc]}
              for pc,reg,dest in sorted(site_details)],
           'private_root_incoming_edges':{
              f'{dest:04X}':[[f'{src:04X}',kind] for src,kind in sorted(callsites[dest])]
              for dest in ROOT_CALLS}}
 (a.out/'private-Rn-DPTR-source.json').write_text(json.dumps(evidence,sort_keys=True,indent=2)+'\n')
 result={
  'scope':'original W2 57189-byte Ghidra CPU CODE full classified original MOV DPH/DPL,Rn P-code-backed direct Rn alias census and three original machine-code data transfer entry points',
  'original_code_sha256':CODE_SHA,
  'original_pcode_sha256':PCODE_SHA,
  'original_cfg_sha256':CFG_SHA,
  'original_classified_instruction_starts':len(starts),
  'original_direct_Rn_to_DPTR0_half_word_writer_sites':sum(targets.values()),
  'original_DPTR0_half_writer_Rn_histogram':{
    f'R{reg}->{"DPL" if dest==0x82 else "DPH"}':n
    for (reg,dest),n in sorted(targets.items())},
  'original_direct_AAEC_calls':ROOT_CALLS[0xaaec],
  'original_direct_AAF6_calls':ROOT_CALLS[0xaaf6],
  'original_direct_59F7_calls':ROOT_CALLS[0x59f7],
  'original_three_root_direct_call_sum':sum(ROOT_CALLS.values()),
  'original_AAEC_R6_R7_to_DPTR0_then_MOVX_zero_fill':'AAEC 8E83; AAEE 8F82; AAF0 CLR A; AAF1 MOVX @DPTR,A; AAF2 INC DPTR; AAF3 DJNZ R5; AAF5 RET',
  'original_AAF6_R6_R7_to_DPTR0_then_MOVX_byte_fill':'AAF6 8E83; AAF8 8F82; AAFA MOV A,R5; AAFB MOVX @DPTR,A; AAFC INC DPTR; AAFD DJNZ R3; AAFF RET',
  'original_59F7_R1_R2_source_options':['R3=00 -> original 5A02 MOV A,@R1 IRAM',
       'R3=01 -> original 59FA R1->DPL and59FC R2->DPH then59FE MOVX @DPTR',
       'R3=02 -> original 5A09 R1->DPL and5A0B R2->DPH then5A0E MOVC @A+DPTR from actual original CODE',
       'R3=FE -> original 5A07 MOVX @R1 peripheral/page-dependent instruction unqualified, stop BEFORE it'],
  'original_selected_DPS0_or_DPS1_input_for_finite_tests':'synthetic, not natural ingress or physical IRQ',
  'original_AAEC_AAF6_no_DPS_reset_or_EA_mask':'pinned original ten-byte routine bodies; caller-owned DPS precondition remains unresolved',
  'original_code_model_limit':'0000..DF64 only; separate EMU archive logical view 65520 bytes not mapped here',
  'private_complete_original_DPTOperand_and_calls_sha256':sha((a.out/'private-Rn-DPTR-source.json').read_bytes()),
  'limitations':[
    '150 only counts MOV direct,Rn instructions when direct is SFR82/83 within pinned classified W2 window; other DPTR sources include immediate, direct RAM, SFR, arithmetic, CALL/ROM or computed cases.',
    'P-code direct writes to DPTR0 SFR82/83 do not guarantee selected MOVX uses DPTR0; DPS1 can select DPTR1 under experimental 8051 model.',
    'No real interrupt or stack/ROM/source C ABI, no physical USB/SATA/ATA status, no hardware data/power/release qualification.'
  ]}
 (a.out/'summary.json').write_text(json.dumps(result,sort_keys=True,indent=2)+'\n')
 print('W2_ORIGINAL_Rn_TO_DPTR_STATIC_PASS direct_sites=150 AAEC_calls=66 AAF6_calls=4 R1R2_59F7_calls=10')
if __name__=='__main__':main()
