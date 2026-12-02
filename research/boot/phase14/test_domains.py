#!/usr/bin/env python3
"""Check bitmap self-consistency and selected actual original-instruction
accesses against the conditional logical address domains. Not full path proof."""
import argparse,csv,hashlib,itertools,json,sys
from pathlib import Path

def main():
 p=argparse.ArgumentParser();p.add_argument('root',type=Path);p.add_argument('baseline',type=Path);p.add_argument('domains',type=Path);p.add_argument('out',type=Path);a=p.parse_args();a.root=a.root.resolve()
 for d in ('phase10','phase3','phase2','research/tools'):sys.path.insert(0,str(a.root/d))
 from vm_w1 import VM
 from phase3_checks import get_banks
 from vendor_compare import load_image,BASELINE
 raw=load_image(a.baseline);assert hashlib.sha256(raw).hexdigest()==BASELINE;B=get_banks(raw)
 rows={(int(r['bank']),int(r['site'],16)):r for r in csv.DictReader(a.domains.open())};counts={}
 for r in rows.values():
  lo=int(r['dpl_bitmap'],16);hi=int(r['dph_bitmap'],16);assert lo and hi
  size=lo.bit_count()*hi.bit_count();low=(hi&-hi).bit_length()-1;ll=(lo&-lo).bit_length()-1
  assert size==int(r['cardinality_upper_bound']);assert 256*low+ll==int(r['min'],16);assert 256*(hi.bit_length()-1)+lo.bit_length()-1==int(r['max'],16)
 def includes(bank,site,addr):
  r=rows[bank,site];assert int(r['dpl_bitmap'],16)>>(addr&255)&1 and int(r['dph_bitmap'],16)>>(addr>>8)&1,(bank,hex(site),hex(addr))
  key=f'b{bank}:{site:04X}';counts[key]=counts.get(key,0)+1
 for i in range(256):
  v=VM(B[0],d={0x97:i});assert v.run(0x1e35)[0]=='ret';assert v.reads==[0xec6f+i];includes(0,0x1e41,v.reads[0])
  v=VM(B[1],{0xf787:i});assert v.run(0x14c3)[0]=='ret';assert v.writes==[(0xfa00+2*i,10)];includes(1,0x14d2,v.writes[0][0])
  for e6 in (2,3):
   class Readback(dict):
    def get(self,k,default=None):return i if k==0xec88+e6-2 else super().get(k,default)
   v=VM(B[0],d={0xe6:e6});v.x=Readback(v.x);assert v.run(0xa009)[0]=='ret';assert v.writes[3]==(0xfa00+i,9);includes(0,0xa093,v.writes[3][0])
 for i,dev in itertools.product(range(4),range(256)):
  v=VM(B[1],{0xfddd:1,0xfddc:1,0xfd50:1,0xfd11:dev},{0x96:i},bits={0x43:0});assert v.run(0x0fb3,stop=0x0fd9)==('stop',0x0fd9);assert len(v.writes)==1;includes(1,0x0fd8,v.writes[0][0])
 result={'bitmap_rows_checked':len(rows),'observed_address_cases':counts,'total_observed_address_cases':sum(counts.values()),'scope':'four selected MOVX sites; not universal path or hardware proof'}
 (a.out/'domain_tests.json').write_text(json.dumps(result,indent=2,sort_keys=True)+'\n');print(result)
if __name__=='__main__':main()
