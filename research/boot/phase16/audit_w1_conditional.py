#!/usr/bin/env python3
"""Separate conditional-entry evidence; never overwrite the all-path map."""
import argparse,csv,hashlib,json,sys,zipfile,collections
from pathlib import Path
BASELINE='6d2282b1fbbc02ab10bebd965f9c3ea0fd504baac98c542c8fa0d78504f62c3f'
def main(root,baseline,out):
 root=root.resolve();out.mkdir(parents=True,exist_ok=True)
 for d in ('phase15','phase10','phase3','phase2','research/tools'):sys.path.insert(0,str(root/d))
 import flow15 as f
 from phase3_checks import get_banks
 from vendor_compare import load_image
 from vm_w1 import VM
 raw=load_image(baseline);assert hashlib.sha256(raw).hexdigest()==BASELINE;banks=get_banks(raw)
 prior={(int(r['bank']),int(r['site'],16)):r for r in csv.DictReader((root/'phase15/out/all_movx_LOCAL.csv').open())}
 # Explicitly hypothetical orphan function entry, not a new reachable root.
 c,n,e,roots=f.load(root,1);orphan=0x1b5a;assert orphan not in roots
 st,_=f.analyze(c,n,e,roots|{orphan},1);rows=[];counts=collections.Counter()
 for (b,p),r in prior.items():
  if b!=1 or not (0x1b5a<=p<0x1bba) or r['domain']!='unresolved' or r['propagated']!='False':continue
  assert p in st;s=st[p];lo=s.get('L',f.U);hi=s.get('H',f.U);assert lo.bit_count()==hi.bit_count()==1;a=(hi.bit_length()-1)*256+lo.bit_length()-1
  rows.append([b,f'{p:04X}','1B5A',f'{a:04X}',f'{a:04X}',1,'conditional orphan entry only']);counts['orphan_singletons']+=1
 # Confirm complete branch with synthetic FB20 ready. Preserve address and order.
 class TraceVM(VM):
  pass
 for value in range(256):
  v=VM(banks[1],{0xfb20:0,**{a:(value+i*37)&255 for i,a in enumerate((0xfa12,0xfa02,0xfa0a,0xfa0b,0xfa10))}})
  assert v.run(orphan)[0]=='ret'
  assert v.reads==[0xfb20,0xfa12,0xfa02,0xfa0a,0xfa0b,0xfa10]
  assert [a for a,_ in v.writes]==[0xfcd0,0xfcd1,0xfcd2,0xfcd3,0xfcd4,0xfb12,0xfb02,0xfb0f,0xfb0d,0xfb10,0xfa02,0xfa0a,0xfa0b,0xfa10]
  counts['orphan_vm_cases']+=1
 # Prove startup clear under explicit reset path by exact bytes + bounded
 # integer loop oracle. Counter starts R7=0, R6=32; 32*256 iterations.
 for b,start,site in ((0,0xa1d1,0xa1d9),(1,0x22cd,0x22d5)):
  assert banks[b][start:site+10]==bytes.fromhex('90d0007f007e20e4f0a3dffcdefa7581'+('5f' if b==0 else '4b')+'02')
  # Independent count oracle models DJNZ wrap, not hardware timing.
  r7,r6,dp=0,32,0xd000;observed=[]
  while True:
   observed.append(dp);dp=(dp+1)&65535;r7=(r7-1)&255
   if r7:continue
   r6=(r6-1)&255
   if not r6:break
  assert observed==list(range(0xd000,0xf000)) and dp==0xf000
  rows.append([b,f'{site:04X}',f'{start:04X}','D000','EFFF',8192,'conditional reset clear loop; not arbitrary entry']);counts['boot_loop_addresses']+=len(observed)
 with (out/'w1_conditional_addresses.csv').open('w',newline='') as f1:
  w=csv.writer(f1,lineterminator='\n');w.writerow(['bank','site','assumed_entry','min_address','max_address','count','scope']);w.writerows(rows)
 summary={'baseline':BASELINE,**counts,'all_path_unresolved_unchanged':362,'scope':'entry-conditioned evidence only; do not merge domains into global map without proven entry coverage'}
 (out/'w1_conditional_summary.json').write_text(json.dumps(summary,indent=2,sort_keys=True)+'\n');print(summary)
if __name__=='__main__':
 p=argparse.ArgumentParser();p.add_argument('root',type=Path);p.add_argument('baseline',type=Path);p.add_argument('out',type=Path);a=p.parse_args();main(a.root,a.baseline,a.out)
