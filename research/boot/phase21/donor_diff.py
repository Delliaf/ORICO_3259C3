#!/usr/bin/env python3
"""W01 Phase21A. Verified Hardkernel archive, bounded relocation and original W1 probes.
No hardware, no output firmware, no proprietary bytes in reports."""
import argparse, csv, hashlib, json, zipfile, re, ctypes, subprocess, tempfile
from pathlib import Path
from collections import Counter, deque
from itertools import product
from audit import dec
from window1_codec import transform, verify_inner
from vm_w1 import VM
ARCHIVE_SHA="0094689d76f434ba9c447ec9916e8bcb2e8f8a0261cd2b9693ad1925cad8b9cf"
IMAGES={
 "8.0.3.7":"c1ff88d14b756b8b3458df53d18b9c5b79463dfd86501c541ecda0e33b3eb387",
 "158.1.0.1":"6734b9287492288edd045f91ec665cb7f67f4b1a66ae42fca60b54a7d3e7bbe8",
 "158.1.0.2":"97affd2ee62d2277ecab1202a1dc73a94648d70e5fd5b031624fc76d3e546bc5",
 "158.1.0.3":"4c12e2043a64ff13371b89c63699219937e84807694bb49f46521ff833e28879",
 "158.1.0.4":"0d57dc43fca86f74ed335a4279c3d6a34cb780a842fb6fc44dd8945d2c653faf"}
def sha(b):return hashlib.sha256(b).hexdigest()
def load(path):
 assert sha(path.read_bytes())==ARCHIVE_SHA
 result={}
 with zipfile.ZipFile(path) as z:
  assert z.testzip() is None
  for n in z.namelist():
   if not n.endswith(".bin"):continue
   v="8.0.3.7" if "8.0.3.7" in n else "158.1.0."+str(int(n.split("/")[-1].split(".")[-2]))
   raw=z.read(n);assert len(raw)==262144 and sha(raw)==IMAGES[v] and raw[:0x20000]==raw[0x20000:]
   w1=[]
   for b in (0,0x20000):
    enc=raw[b+0x1000:b+0xfffc];enc=enc[:(len(enc.rstrip(b'\0'))+3)&~3]
    plain=transform(enc);assert verify_inner(plain) and transform(plain)==enc
    w1.append(plain[:-4])
   assert w1[0]==w1[1]
   result[v]=(raw,w1[0],raw[0x10000:0x1fff0].rstrip(b'\0'))
 assert set(result)==set(IMAGES)
 return result
def write_csv(path,header,rows):
 with path.open("w",newline="",encoding="utf-8") as f:
  w=csv.writer(f,lineterminator="\n");w.writerow(header);w.writerows(rows)
def hx(x):return "%04X"%x
def findall(c,pat):return [m.start() for m in re.finditer(re.escape(bytes.fromhex(pat)),c)]
def graph(c, extra=()):
 # Vector-root candidate graph, first-occupancy rejection. Exact helper prefixes,
 # not a proof of every entry, and no dynamic edges are presumed.
 inline=set(findall(c,"a8828583f0d083d082"))
 switch=set(findall(c,"d083d082f8e4937012740193700d"))
 seeds=[p for p in (0,3,11,19,27,35,43,51,59,67,75,83,91,99,107,115,123) if p<len(c) and c[p]==2]+list(extra)
 nodes={};owner={};stops=Counter();edges=[]
 q=deque(seeds)
 while q:
  p=q.popleft()
  if p in nodes:continue
  if p<0 or p>=len(c):stops["outside"]+=1;continue
  n,s,t=dec(c,p);k=s.split()[0]
  if k in ("DB","RESERVED") or c[p:p+16]==bytes(16):stops["data_or_reserved"]+=1;continue
  if any(i in owner for i in range(p,p+n)):stops["overlap"]+=1;continue
  nodes[p]=(n,s,t)
  for i in range(p,p+n):owner[i]=p
  if t is not None:edges.append((p,t,k));q.append(t)
  if k=="LCALL" and t in inline:q.append(p+n+4)
  elif k=="LCALL" and t in switch:
   i=p+n
   for _ in range(256):
    if i+4>len(c):break
    z=int.from_bytes(c[i:i+2],"big")
    if z==0:q.append(int.from_bytes(c[i+2:i+4],"big"));break
    if not 0<z<len(c):break
    q.append(z);i+=3
  elif k not in ("RET","RETI","LJMP","AJMP","SJMP","JMP"):q.append(p+n)
 return nodes,edges,dict(stops)
# Explicit piecewise mapping after relocating .2 A4E3 routine to .3 A137.
def relocate(p):
 if 0<=p<0xa137:return p
 if 0xa137<=p<0xa4e3:return p+0x6a
 if p==0xa4e3:return 0xa137
 if 0xa537<=p<0xc5e6:return p+0x16
 return None
def compare(c,d):
 # Anchor ranges: retain exact bytes + normalize direct control transfers only
 # where both source and destination have an explicit relocation correspondence.
 n,e,s=graph(c,(0xa4e3,0xbf92,0x1b95,0x1e2b,0x1e32))
 m,ee,ss=graph(d,(0xa137,0xbfa8,0x1b95,0x1e2b,0x1e32))
 counts=Counter();roots=set(t for p,t,k in e if k in ("ACALL","LCALL"))
 rootrows=[]
 for p,(l,ins,t) in sorted(n.items()):
  q=relocate(p)
  if q is None or p==0xa4e3:counts["excluded_changed_region_or_tail"]+=1;continue
  if q not in m:counts["mapped_not_in_new_candidate_graph"]+=1;continue
  ll,ins2,t2=m[q]
  if l==ll and c[p:p+l]==d[q:q+ll]:typ="identical_bytes"
  elif l==ll and t is not None and relocate(t)==t2 and ins.replace(hx(t),"TARGET")==ins2.replace(hx(t2),"TARGET"):typ="relocated_direct_target"
  else:typ="other_difference"
  counts[typ]+=1
  if p in roots:rootrows.append((hx(p),hx(q),typ))
 return dict(counts),rootrows,{"old_nodes":len(n),"new_nodes":len(m),"old_stops":s,"new_stops":ss}
class TraceDict(dict):
 def __init__(self,x):super().__init__(x);self.log=[]
 def get(self,k,default=None):
  v=super().get(k,default);self.log.append((k,v,0));return v
 def __setitem__(self,k,v):self.log.append((k,v,1));super().__setitem__(k,v)
class Action(ctypes.Structure):
 _fields_=[("addr",ctypes.c_uint16),("value",ctypes.c_uint8),("write",ctypes.c_uint8)]
def probe(c,d,lib):
 fn=lib.jm_donor_trace;fn.argtypes=[ctypes.c_uint8]*8+[ctypes.POINTER(Action),ctypes.c_uint16];fn.restype=ctypes.c_int
 counts=Counter();examples=[]
 for count,enabled,port,e6,f0,f1 in product((0,1,2),(0,1),range(256),(0,0x55,0xff),(0,1),(0,1)):
  for new,code,entry in ((0,c,0xa4e3),(1,d,0xa137)):
   x={0xf7df:count,0xf780:enabled,0xf787:0x5a,0xf011:f0,0xf111:f1}
   vm=VM(code,x=x,d={0x96:port,0xe6:e6});vm.x=TraceDict(x)
   assert vm.run(entry)[0]=="ret"
   a=(Action*128)();k=fn(new,count,enabled,port,e6,f0,f1,0x5a,a,len(a))
   assert k>=0 and [(v.addr,v.value,v.write) for v in a[:k]]==vm.x.log,(new,count,enabled,port,e6,f0,f1,vm.x.log)
   assert vm.get(0x9c)==count
   counts["new" if new else "old"]+=1
   if count==1 and enabled and port in (0,1) and e6==0x55:
    examples.append((new,port,e6,f0,f1,";".join(f"{a:04X}:{v:02X}" for a,v,w in vm.x.log if w)))
 return dict(counts),examples
def main():
 p=argparse.ArgumentParser();p.add_argument("archive",type=Path);p.add_argument("out",type=Path);args=p.parse_args();args.out.mkdir(parents=True,exist_ok=True)
 ds=load(args.archive);a,c,w=ds["158.1.0.2"];b,d,ww=ds["158.1.0.3"];e,f,www=ds["158.1.0.4"]
 assert w==ww and d==f
 # Check the prior observed version splits separately from decoded code.
 regions=((0,0x1000),(0x1000,0x10000),(0x10000,0x20000))
 diff=lambda x,y:[sum(u!=v for u,v in zip(x[l:r],y[l:r])) for l,r in regions]
 assert diff(a,b)==[11,9742,4] and diff(b,e)==[11,0,58237]
 rc,rr,g=compare(c,d)
 # Selected changed function and its call/callee boundaries verified by decoding.
 assert dec(c,0xbf95)[2]==0xa4e3 and dec(d,0xbfab)[2]==0xa137
 assert dec(c,0xa510)[2]==dec(d,0xa16d)[2]==0x1e2b
 assert c[0x1b95:0x1b9f]==d[0x1b95:0x1b9f] and c[0x1e32:0x1e3a]==d[0x1e32:0x1e3a]
 assert c[0x1e2b:0x1e32]==bytes.fromhex("f090fd1ae02410") and d[0x1e2b:0x1e32]==bytes.fromhex("90fd1ae0ffe42f")
 with tempfile.TemporaryDirectory() as tmp:
  so=Path(tmp)/"model.so";subprocess.run(["gcc","-std=c11","-O2","-Wall","-Wextra","-Werror","-fPIC","-shared",str(Path(__file__).with_name("jm_donor_trace.c")),"-o",str(so)],check=True)
  tests,examples=probe(c,d,ctypes.CDLL(str(so)))
 write_csv(args.out/"mapped_call_roots.csv",["old_cpu","new_cpu","entry_instruction_class"],rr)
 write_csv(args.out/"selected_trace_examples.csv",["new_variant","sfr96","sfre6","F011","F111","ordered_writes"],examples)
 out={"archive_sha256":ARCHIVE_SHA,"images_verified":5,"inner_checks":10,"roundtrips":10,"diff_2_3":diff(a,b),"diff_3_4":diff(b,e),"w2_2_3_equal":True,"w1_3_4_equal":True,
 "selected_old":{"entry":"A4E3","caller":"BF95","extent":84},"selected_new":{"entry":"A137","caller":"BFAB","extent":106},
 "candidate_graph":g,"mapped_instruction_counts":rc,"mapped_call_root_entry_count":len(rr),"tests":tests,
 "limits":"candidate vectors + selected seeds; overlap stops not completeness. Fixed SFR96/E6, bank0 selector0, flat XDATA, no IRQ or physical side effects; donor only, no target patch"}
 (args.out/"summary.json").write_text(json.dumps(out,indent=2,sort_keys=True)+"\n");print(json.dumps(out,sort_keys=True))
if __name__=="__main__":main()
