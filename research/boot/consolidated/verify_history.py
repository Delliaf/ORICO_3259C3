import zipfile,hashlib,pathlib,re,csv
import argparse
a=argparse.ArgumentParser();a.add_argument('archives',type=pathlib.Path);a.add_argument('output',type=pathlib.Path);args=a.parse_args();p=args.archives;out=args.output;out.mkdir(parents=True,exist_ok=True)
names=['','_Phase2','_Phase3','_Phase4','_Phase5','_Phase5_FINAL','_Phase6','_Phase7','_Phase8','_Phase9','_Phase10'];prev={}; rows=[];checks=[]
for n in names:
 f=p/('ORICO_W01_Complete_Research'+n+'.zip')
 with zipfile.ZipFile(f) as z:
  assert z.testzip() is None
  data={x.filename:z.read(x) for x in z.infolist() if not x.is_dir()}; assert len(data)==sum(not x.is_dir() for x in z.infolist()); assert all(not x.startswith('/') and '..' not in pathlib.PurePosixPath(x).parts for x in data)
  changed=[x for x in prev if x not in data or data[x]!=prev[x]]; assert not changed, changed
  rows.append([n or '_Phase1',f.name,len(data),len(data)-len(prev),len(changed),hashlib.sha256(f.read_bytes()).hexdigest()]);prev=data
  for path,d in data.items():
   if 'SHA256SUMS' not in path:continue
   for line in d.decode().splitlines():
    m=re.match(r'^([0-9a-f]{64})\s+\*?(.+)$',line)
    if not m:continue
    h,rel=m.groups(); par=str(pathlib.PurePosixPath(path).parent); candidates=[str(pathlib.PurePosixPath(par)/rel),rel] if par!='.' else [rel]; target=next((x for x in candidates if x in data),None); result='MISSING' if target is None else 'PASS' if hashlib.sha256(data[target]).hexdigest()==h else 'MISMATCH';checks.append([n or '_Phase1',path,rel,result]);
for name,header,values in [('archives.csv',['phase','archive','files','added','changed_previous','sha256'],rows),('manifest_checks.csv',['phase','manifest','path','result'],checks)]:
 with (out/name).open('w',newline='') as f:w=csv.writer(f);w.writerow(header);w.writerows(values)
from collections import Counter
print(*rows,sep='\n');print(Counter(x[-1] for x in checks));print([x for x in checks if x[-1]!='PASS'][:30])

assert all(x[-1]=="PASS" for x in checks), "manifest mismatch"
