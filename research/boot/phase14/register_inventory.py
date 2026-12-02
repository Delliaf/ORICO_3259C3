#!/usr/bin/env python3
"""Merge Phase13 observed direct operands with Phase14 conditional singleton
addresses and an evidence-linked role catalog. No guessed hardware names."""
import argparse,csv,json,collections
from pathlib import Path

def expand(s):
 for x in s.split('/'):
  if '-' in x:
   a,b=x.split('-');yield from range(int(a,16),int(b,16)+1)
  else:yield int(x,16)
def build(root,domains,out):
 rows=collections.defaultdict(collections.Counter);roles=collections.defaultdict(list)
 p=Path(__file__).with_name('register_roles.csv')
 for r in csv.DictReader(p.open()):
  for b in (0,1) if r['bank']=='both' else (int(r['bank']),):
   for a in expand(r['address_or_range']):roles[(r['space'],b,a)].append(r)
 for r in csv.DictReader((root/'phase13/out/xdata_summary.csv').open()):rows['XDATA',int(r['bank']),int(r['xdata'],16)]['phase13_'+r['op']]+=int(r['count'])
 for r in csv.DictReader((root/'phase13/out/sfr_summary.csv').open()):rows['SFR',int(r['bank']),int(r['sfr'],16)]['phase13_'+r['access']]+=int(r['count'])
 for r in csv.DictReader(domains.open()):
  if r['domain']=='singleton':rows['XDATA',int(r['bank']),int(r['min'],16)]['conditional_singleton']+=1
 out.mkdir(parents=True,exist_ok=True);summary=collections.Counter();fields=['space','bank','address','neutral_symbol','phase13_access_counts','phase14_conditional_singletons','known_role','grade','evidence','limits','hardware_confirmed']
 with (out/'register_inventory_LOCAL.csv').open('w',newline='') as f:
  w=csv.writer(f);w.writerow(fields)
  for k,c in sorted(rows.items()):
   s,b,a=k;rr=roles.get(k,[]);fmt=f'{a:02X}' if s=='SFR' else f'{a:04X}';summary[s+'_bank'+str(b)]+=1;summary['role_annotated' if rr else 'role_unknown']+=1
   w.writerow([s,b,fmt,f'{s}_{fmt}',json.dumps({k:v for k,v in sorted(c.items()) if k.startswith('phase13_')}),c['conditional_singleton'],'; '.join(r['neutral_role'] for r in rr) if rr else 'UNKNOWN','; '.join(r['grade'] for r in rr) if rr else 'C','; '.join(r['evidence'] for r in rr),'; '.join(r['limits'] for r in rr) if rr else 'address observed or conditional; physical meaning unknown','no'])
 summary['total']=len(rows);summary['unique_xdata_union']=len({a for s,b,a in rows if s=='XDATA'});summary['unique_sfr_union']=len({a for s,b,a in rows if s=='SFR'});(out/'register_inventory_summary.json').write_text(json.dumps(dict(summary),indent=2,sort_keys=True)+'\n');print(dict(summary))
if __name__=='__main__':
 p=argparse.ArgumentParser();p.add_argument('root',type=Path);p.add_argument('domains',type=Path);p.add_argument('out',type=Path);a=p.parse_args();build(a.root,a.domains,a.out)
