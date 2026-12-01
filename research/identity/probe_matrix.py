import sys, hashlib, itertools, re
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[2]/"tools"))
from audit import load
from test_fragments import VM,vpd
SHA='6d2282b1fbbc02ab10beBD965f9c3ea0fd504baac98c542c8fa0d78504f62c3f'.lower()
def main():
 d=load(sys.argv[1]);assert hashlib.sha256(d).hexdigest()==SHA
 c=d[0x10000:0x20000];assert c[:0xfffc]==d[0x30000:0x3fffc]
 assert c[0x20ad:0x20af]==bytes.fromhex('6008') and c[0x20b7:0x20b9]==bytes.fromhex('e540')
 branch=bytearray(c);branch[0x20ad]=0x80
 both=bytearray(branch);both[0x20b8]=0x43
 n=0;bad=[0,0,0]; remap_bad=[0,0,0]
 for lun,port,flag0,flag1,r0,r1 in itertools.product(range(2),range(2),range(2),range(2),(0,1,5400,7200),(0,1,5400,7200)):
  flags=[flag0,flag1];rpm=[r0,r1]
  results=[vpd(i,lun,port,flags,rpm) for i in (c,branch,both)]
  assert results==[1 if flags[lun] else rpm[lun],rpm[lun],rpm[port]]
  for i,val in enumerate(results):
   bad[i]+=val!=rpm[port];remap_bad[i]+=(lun!=port and val!=rpm[port])
  n+=1
 print('VPD cases:',n,'per variant; total',n*3,'mismatches vs synthetic port table',bad,'remapped subset',remap_bad)
 pcount=0
 for port,flag in itertools.product(range(2),range(2)):
  v=VM(c);v.x[0x3513]=port;v.ram[7]=flag;v.x[0x3fa9:0x3fab]=b'\xaa\xaa';v.run(0x1b8f,0x1baf)
  assert list(v.x[0x3fa9:0x3fab])==[flag if i==port else 0xaa for i in range(2)];pcount+=1
 count=0;mismatch=0
 for start,stop in [(0x2064,0x2070),(0x20a1,0x20ad),(0x2115,0x2121),(0x496c,0x4978)]:
  assert c[start+2:start+4]==bytes.fromhex('2540')
  variant=bytearray(c);variant[start+3]=0x43
  for lun,port,f0,f1 in itertools.product(range(2),repeat=4):
   flags=[f0,f1]
   for code,index in [(c,lun),(variant,port)]:
    v=VM(code);v.ram[0x40]=lun;v.ram[0x43]=port;v.x[0x3fa9:0x3fab]=bytes(flags);v.run(start,stop);assert v.a==flags[index];count+=1
   mismatch+=flags[lun]!=flags[port]
 print('producer cases',pcount,'consumer cases',count,'stock consumer mismatches',mismatch)
 print('PASS',n*3+pcount+count,'bounded execution cases; no hardware')
if __name__=='__main__':main()
