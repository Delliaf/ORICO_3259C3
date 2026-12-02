#!/usr/bin/env python3
"""Synthetic soundness regressions + selected original instruction observations."""
import argparse,csv,json,sys,itertools,hashlib,collections
from pathlib import Path
import flow15 as f

def rec(p,s,t=None,n=1):return {'offset':p,'instruction_or_note':s,'target':t,'bytes':'00'*n}
def run(s,*seq):
 for i,x in enumerate(seq):s=f.step(s,rec(i,x),bytes(range(256)))
 return s

def synthetic():
 # Rn may alias any of four banks. Changing PSW invalidates logical Rn.
 s=run({},'MOV R0,#0x01','MOV 0xD0,#0x08');assert f.get(s,'R0')==f.U
 s=run({},'MOV R0,#0x01','SETB 0xD3');assert f.get(s,'R0')==f.U
 s=run({},'MOV R1,#0x12','MOV 0x19,#0x34');assert f.get(s,'R1')==f.U
 s=run({},'MOV 0x09,#0x12','MOV R1,#0x34');assert f.get(s,'0x09')==f.U
 s=run({},'MOV 0x30,#0x12','MOV @R0,A');assert f.get(s,'0x30')==f.U
 s=run({},'MOV 0x30,#0x12','PUSH 0xE0');assert f.get(s,'0x30')==f.U
 s=run({},'MOV DPTR,#0x1234','MOV 0x86,#0x01');assert f.get(s,'0x82')==f.U and f.get(s,'0x83')==f.U
 s=run({},'SETB C','MOV C,0xD7');assert f.get(s,'C')==2
 s=run({},'MOV DPTR,#0xFFFF','INC DPTR');assert f.get(s,'0x82')==1 and f.get(s,'0x83')==1
 s=run({},'MOV DPTR,#0x0010','MOV A,#0x05','MOVC A,@A+DPTR');assert f.get(s,'A')==1<<21
 s=run({},'MOV DPTR,#0xFF00','MOV A,#0x05','MOVC A,@A+DPTR');assert f.get(s,'A')==f.U
 # Known root and alternate unknown entry; no stale DPTR through indirect entry.
 n={0:rec(0,'MOV DPTR,#0x1234'),1:rec(1,'MOVX A,@DPTR'),2:rec(2,'RET')};e={0:{(1,'fall')},1:{(2,'fall')},2:set()}
 v,_=f.analyze(b'\0'*3,n,e,{0,1},0);assert v[1]=={}
 # Direct call pushes return address into potentially aliased IRAM. Summary may
 # use known accumulator/DPTR, but caller Rn and direct RAM values must widen.
 n={0:rec(0,'MOV R0,#0x22'),1:rec(1,'MOV DPTR,#0x1234'),2:rec(2,'LCALL 0x0005',5),3:rec(3,'MOVX A,@DPTR'),4:rec(4,'RET'),5:rec(5,'INC DPTR'),6:rec(6,'RET')}
 e={0:{(1,'fall')},1:{(2,'fall')},2:{(5,'call'),(3,'return')},3:{(4,'fall')},4:set(),5:{(6,'fall')},6:set()}
 v,_=f.analyze(b'\0'*7,n,e,{0},0);assert f.get(v[3],'R0')==f.U and f.get(v[3],'0x82')==1<<0x35 and f.get(v[3],'0x83')==1<<0x12
 # Missing callee and unsupported summaries cannot preserve old address.
 n[2]=rec(2,'LCALL 0x00FF',255);e[2]={(3,'return')};v,_=f.analyze(b'\0'*7,n,e,{0,5},0);assert v[3]=={}
 # Branch restriction may omit only an impossible zero/carry edge in this model.
 r=rec(0,'JZ 0x0002',2);s={'A':1};assert f.refine(s,r,1,1) is None and f.refine(s,r,2,1)==s
 # Exhaust all 16-bit pointer increment inputs, with an independent integer oracle.
 for a in range(65536):
  s={'L':1<<(a&255),'H':1<<(a>>8)};v=f.step(s,rec(0,'INC DPTR'),b'');n=(a+1)&65535;assert v['L']==1<<(n&255) and v['H']==1<<(n>>8)
 return {'synthetic_regressions':15,'pointer_increment_cases':65536}

def main(root,baseline,out):
 result=synthetic();root=root.resolve()
 for d in ('phase10','phase3','phase2','research/tools'):sys.path.insert(0,str(root/d))
 from vm_w1 import VM
 from phase3_checks import get_banks
 from vendor_compare import load_image,BASELINE
 raw=load_image(baseline);assert hashlib.sha256(raw).hexdigest()==BASELINE;B=get_banks(raw)
 rows={(int(r['bank']),int(r['site'],16)):r for r in csv.DictReader((out/'all_movx_LOCAL.csv').open())};assert len(rows)==4318
 for r in rows.values():
  l,h=int(r['dpl_bitmap'],16),int(r['dph_bitmap'],16);assert l and h and l.bit_count()*h.bit_count()==int(r['upper_bound'])
 counts=collections.Counter()
 def includes(b,p,a):
  r=rows[b,p];assert int(r['dpl_bitmap'],16)>>(a&255)&1 and int(r['dph_bitmap'],16)>>(a>>8)&1,(b,hex(p),hex(a));counts[f'{b}:{p:04X}']+=1
 for i in range(256):
  v=VM(B[0],d={0x97:i});assert v.run(0x1e35)[0]=='ret';assert v.reads==[0xec6f+i];includes(0,0x1e41,v.reads[0])
  v=VM(B[1],{0xf787:i});assert v.run(0x14c3)[0]=='ret';assert v.writes==[(0xfa00+2*i,10)];includes(1,0x14d2,v.writes[0][0])
  for e6 in (2,3):
   class Readback(dict):
    def get(self,k,default=None):return i if k==0xec88+e6-2 else super().get(k,default)
   v=VM(B[0],d={0xe6:e6});v.x=Readback(v.x);assert v.run(0xa009)[0]=='ret';includes(0,0xa093,v.writes[3][0])
 for i,dev in itertools.product(range(4),range(256)):
  v=VM(B[1],{0xfddd:1,0xfddc:1,0xfd50:1,0xfd11:dev},{0x96:i},bits={0x43:0});assert v.run(0x0fb3,stop=0x0fd9)==('stop',0x0fd9);includes(1,0x0fd8,v.writes[0][0])
 result.update({'bitmap_rows':len(rows),'observations':dict(counts),'observation_cases':sum(counts.values()),'scope':'flat DPTR, synthetic original VM observations, not exhaustive soundness or silicon proof'})
 (out/'tests.json').write_text(json.dumps(result,indent=2,sort_keys=True)+'\n');print(result)
if __name__=='__main__':
 p=argparse.ArgumentParser();p.add_argument('root',type=Path);p.add_argument('baseline',type=Path);p.add_argument('out',type=Path);a=p.parse_args();main(a.root,a.baseline,a.out)
