#!/usr/bin/env python3
"""Read-only offline 8051 firmware survey. No device I/O, no patch generation."""
import argparse, csv, hashlib, zipfile, pathlib, re, collections, math, zlib, json
# 8051 instruction table, row-major. placeholders: d=direct, b=bit, i=imm8,
# w=imm16, l=absolute16, p=page11, r=relative8. direct-to-direct order special.
rows = [
'NOP|AJMP p|LJMP l|RR A|INC A|INC d|INC @R0|INC @R1|INC R0|INC R1|INC R2|INC R3|INC R4|INC R5|INC R6|INC R7',
'JBC b,r|ACALL p|LCALL l|RRC A|DEC A|DEC d|DEC @R0|DEC @R1|DEC R0|DEC R1|DEC R2|DEC R3|DEC R4|DEC R5|DEC R6|DEC R7',
'JB b,r|AJMP p|RET|RL A|ADD A,i|ADD A,d|ADD A,@R0|ADD A,@R1|ADD A,R0|ADD A,R1|ADD A,R2|ADD A,R3|ADD A,R4|ADD A,R5|ADD A,R6|ADD A,R7',
'JNB b,r|ACALL p|RETI|RLC A|ADDC A,i|ADDC A,d|ADDC A,@R0|ADDC A,@R1|ADDC A,R0|ADDC A,R1|ADDC A,R2|ADDC A,R3|ADDC A,R4|ADDC A,R5|ADDC A,R6|ADDC A,R7',
'JC r|AJMP p|ORL d,A|ORL d,i|ORL A,i|ORL A,d|ORL A,@R0|ORL A,@R1|ORL A,R0|ORL A,R1|ORL A,R2|ORL A,R3|ORL A,R4|ORL A,R5|ORL A,R6|ORL A,R7',
'JNC r|ACALL p|ANL d,A|ANL d,i|ANL A,i|ANL A,d|ANL A,@R0|ANL A,@R1|ANL A,R0|ANL A,R1|ANL A,R2|ANL A,R3|ANL A,R4|ANL A,R5|ANL A,R6|ANL A,R7',
'JZ r|AJMP p|XRL d,A|XRL d,i|XRL A,i|XRL A,d|XRL A,@R0|XRL A,@R1|XRL A,R0|XRL A,R1|XRL A,R2|XRL A,R3|XRL A,R4|XRL A,R5|XRL A,R6|XRL A,R7',
'JNZ r|ACALL p|ORL C,b|JMP @A+DPTR|MOV A,i|MOV d,i|MOV @R0,i|MOV @R1,i|MOV R0,i|MOV R1,i|MOV R2,i|MOV R3,i|MOV R4,i|MOV R5,i|MOV R6,i|MOV R7,i',
'SJMP r|AJMP p|ANL C,b|MOVC A,@A+PC|DIV AB|MOV d,d|MOV d,@R0|MOV d,@R1|MOV d,R0|MOV d,R1|MOV d,R2|MOV d,R3|MOV d,R4|MOV d,R5|MOV d,R6|MOV d,R7',
'MOV DPTR,w|ACALL p|MOV b,C|MOVC A,@A+DPTR|SUBB A,i|SUBB A,d|SUBB A,@R0|SUBB A,@R1|SUBB A,R0|SUBB A,R1|SUBB A,R2|SUBB A,R3|SUBB A,R4|SUBB A,R5|SUBB A,R6|SUBB A,R7',
'ORL C,/b|AJMP p|MOV C,b|INC DPTR|MUL AB|RESERVED|MOV @R0,d|MOV @R1,d|MOV R0,d|MOV R1,d|MOV R2,d|MOV R3,d|MOV R4,d|MOV R5,d|MOV R6,d|MOV R7,d',
'ANL C,/b|ACALL p|CPL b|CPL C|CJNE A,i,r|CJNE A,d,r|CJNE @R0,i,r|CJNE @R1,i,r|CJNE R0,i,r|CJNE R1,i,r|CJNE R2,i,r|CJNE R3,i,r|CJNE R4,i,r|CJNE R5,i,r|CJNE R6,i,r|CJNE R7,i,r',
'PUSH d|AJMP p|CLR b|CLR C|SWAP A|XCH A,d|XCH A,@R0|XCH A,@R1|XCH A,R0|XCH A,R1|XCH A,R2|XCH A,R3|XCH A,R4|XCH A,R5|XCH A,R6|XCH A,R7',
'POP d|ACALL p|SETB b|SETB C|DA A|DJNZ d,r|XCHD A,@R0|XCHD A,@R1|DJNZ R0,r|DJNZ R1,r|DJNZ R2,r|DJNZ R3,r|DJNZ R4,r|DJNZ R5,r|DJNZ R6,r|DJNZ R7,r',
'MOVX A,@DPTR|AJMP p|MOVX A,@R0|MOVX A,@R1|CLR A|MOV A,d|MOV A,@R0|MOV A,@R1|MOV A,R0|MOV A,R1|MOV A,R2|MOV A,R3|MOV A,R4|MOV A,R5|MOV A,R6|MOV A,R7',
'MOVX @DPTR,A|ACALL p|MOVX @R0,A|MOVX @R1,A|CPL A|MOV d,A|MOV @R0,A|MOV @R1,A|MOV R0,A|MOV R1,A|MOV R2,A|MOV R3,A|MOV R4,A|MOV R5,A|MOV R6,A|MOV R7,A']
ops=[x for row in rows for x in row.split('|')]; assert len(ops)==256
pat=re.compile(r'(?<![A-Za-z0-9])([dbiwlpr])(?![A-Za-z0-9])')
def dec(c,pc):
 op=c[pc]; s=ops[op]; fields=pat.findall(s); n=1+sum(2 if f in 'wl' else 1 for f in fields); raw=c[pc:pc+n]
 if len(raw)!=n: return 1,'DB',None
 k=1; vals=[]; target=None
 for f in fields:
  v=raw[k]; k+=1
  if f in 'wl': v=v*256+raw[k]; k+=1
  if f=='r': v=(pc+n+(v if v<128 else v-256))&65535; target=v
  if f=='p': v=((pc+n)&0xf800)|((op&0xe0)<<3)|v; target=v
  if f=='l': target=v
  vals.append(('#' if f in 'iw' else '')+f'0x{v:04X}' if f in 'wlrp' else ('#' if f=='i' else '')+f'0x{v:02X}')
 if op==0x85: vals.reverse()
 it=iter(vals); return n,pat.sub(lambda _:next(it),s),target

def switch_entries(c,p,t):
 # Keil inline switch records: target16 followed by key8/16, zero target followed by default.
 width=3 if t==0x5a93 else 4
 i=p+3; entries=[]
 for _ in range(256):
  dest=int.from_bytes(c[i:i+2],'big')
  if dest==0:
   default=int.from_bytes(c[i+2:i+4],'big'); return entries,default,i+4
  if not 0<dest<0xdf65: raise ValueError('bad switch record')
  entries.append((int.from_bytes(c[i+2:i+width],'big'),dest)); i+=width
 raise ValueError('unterminated switch')

def trace(c, seeds, end):
 q=collections.deque(seeds); seen={}; edges=set(); conflicts=[]; occupied={}
 while q:
  p=q.popleft()
  if p in seen or not 0<=p<end: continue
  n,s,t=dec(c,p); seen[p]=(n,s,t)
  for i in range(p,p+n):
   if i in occupied and occupied[i]!=p: conflicts.append((p,occupied[i],i))
   occupied[i]=p
  m=s.split()[0]; succ=[]
  if t is not None: succ.append((t,'call' if m in ('ACALL','LCALL') else 'branch'))
  if m=='LCALL' and t in (0x5a93,0x5ab9):
   entries,default,_=switch_entries(c,p,t)
   succ += [(x,'switch') for _,x in entries]+[(default,'switch-default')]
  elif m=='LCALL' and t==0x5a62:
   succ.append((p+n+4,'inline-constant-return'))
  elif m not in ('RET','RETI','LJMP','AJMP','SJMP','JMP','RESERVED','DB'): succ.append((p+n,'fallthrough'))
  # Recognize assignments of an immediate function address to the scheduler's paired IRAM slots.
  # Verified bounded LJMP tables (computed branches, not fall-through).
  jt={0x0c86:(0x0c87,8),0x0fb1:(0x0fb2,9),0x43af:(0x43b0,13),0x5dce:(0x5dcf,11),0x1bc6:(0x1bc7,8),0x81c8:(0x81c9,9)}
  if p in jt:
   start,count=jt[p]
   for j in range(count):
    z=start+j*3
    assert c[z]==2
    succ.append((z,'jump-table'))
  # Immediate R6/R7 passed to the three-slot callback queue at BE41.
  if c[p]==0x7e and c[p+2]==0x7f and c[p+4:p+7]==b'\x12\xbe\x41':
   x=c[p+1]*256+c[p+3]
   if 0<x<end: succ.append((x,'queued-callback-candidate'))
  if c[p]==0x75 and p+6<=end and c[p+1] in (0x54,0x58,0x60,0x64,0x68,0x6c) and c[p+3]==0x75 and c[p+4]==c[p+1]+1:
   x=c[p+2]*256+c[p+5]
   if 0<x<end: succ.append((x,'callback-candidate'))
  for x,k in succ: edges.add((p,x,k)); q.append(x)
 return seen,edges,conflicts,occupied

def fmt(c,p):
 n,s,t=dec(c,p); return f'{p:04X}  {c[p:p+n].hex(" ").upper():<9} {s}'
def load(p):
 if zipfile.is_zipfile(p):
  with zipfile.ZipFile(p) as z:
   a,b,h=[z.read(next(n for n in z.namelist() if n.endswith(s))) for s in ('orico_spi_1.bin','orico_spi_2.bin','orico_header.bin')]; assert a==b and a[:len(h)]==h; return a
 return pathlib.Path(p).read_bytes()
def main():
 p=argparse.ArgumentParser(); p.add_argument('input'); p.add_argument('out'); a=p.parse_args(); out=pathlib.Path(a.out); out.mkdir(parents=True,exist_ok=True); d=load(a.input); assert len(d)==0x80000
 c=d[0x10000:0x20000]; end=max(i for i,x in enumerate(c[:0xfff0]) if x)+1
 # supplemental known function boundaries based on concrete signature review; no claim of reachability from reset.
 anchors=[0x20ad,0xd042,0xd349,0xc946,0xc8fe,0xce0f,0xddf8,0xdd9a,0x48ea,0x208c,0x7f42,0x5d06,0x5d97]
 vectors=[0,3,0xb,0x13,0x1b,0x23,0x2b,0x33,0x3b,0x43,0x4b,0x53,0x5b,0x63,0x6b,0x73,0x7b]
 # only standard and obvious extended jump vectors (others may be data)
 seeds=[x for x in vectors if c[x] in (0x02,0x22,0x32)]
 r,e,k,o=trace(c,seeds,end); s,edges,conf,occ=trace(c,seeds+anchors,end)
 def write(n,txt): (out/n).write_text(txt,encoding='utf-8')
 write('disassembly_reachable.asm','; CPU address, bank 0 offset +0x10000. Supplemental seeds included. Not a complete decompilation.\n'+'\n'.join(fmt(c,x) for x in sorted(s)))
 with (out/'edges.csv').open('w',newline='') as f:
  w=csv.writer(f);w.writerow(['source_cpu','target_cpu','kind']);w.writerows((f'{x:04X}',f'{y:04X}',k) for x,y,k in sorted(edges))
 with (out/'flash_map.csv').open('w',newline='') as f:
  w=csv.writer(f);w.writerow(['offset','nonzero','nonFF','entropy','sha256']);
  for i in range(0,len(d),4096):
   b=d[i:i+4096]; w.writerow([f'{i:05X}',sum(x!=0 for x in b),sum(x!=255 for x in b),round(-sum(v/len(b)*math.log2(v/len(b)) for v in collections.Counter(b).values()),5),hashlib.sha256(b).hexdigest()])
 # candidate static MOV DPTR #342E; MOV A,#opcode; MOVX @DPTR,A. No reachability implied.
 hits=[]
 for m in re.finditer(rb'\x90\x34\x2e\x74(.)\xf0',c,re.S):
  i=m.start(); hits.append((i,m.group(1)[0],i in s))
 with (out/'ata_candidates.csv').open('w',newline='') as f:
  w=csv.writer(f);w.writerow(['cpu','flash0','ata_opcode','decoded_boundary']);w.writerows((f'{i:04X}',f'{0x10000+i:05X}',f'{op:02X}',v) for i,op,v in hits)
 # exact signature references, separate from control flow analysis
 with (out/'references.csv').open('w',newline='') as f:
  w=csv.writer(f);w.writerow(['target','source','type','decoded_boundary']);
  for t in anchors:
   for op,name in [(2,'LJMP'),(0x12,'LCALL')]:
    for m in re.finditer(re.escape(bytes([op,t>>8,t&255])),c): w.writerow([f'{t:04X}',f'{m.start():04X}',name,m.start() in s])
 # pointer setting pattern, identifies asynchronous callbacks, not proof of dispatch
 with (out/'callback_candidates.csv').open('w',newline='') as f:
  w=csv.writer(f);w.writerow(['cpu','pair','target','decoded_boundary']);
  for m in re.finditer(rb'\x75([\x54\x58\x60\x64\x68\x6c])(.)(?:\x75)([\x55\x59\x61\x65\x69\x6d])(.)',c,re.S):
   x,y,z,t=m.groups();
   if z[0]==x[0]+1: w.writerow([f'{m.start():04X}',f'{x[0]:02X}/{z[0]:02X}',f'{y[0]*256+t[0]:04X}',m.start() in s])
 def crc(data,init=0xffffffff):
  assert len(data)%4==0
  rev=b''.join(data[i:i+4][::-1] for i in range(0,len(data),4))
  return int(f'{zlib.crc32(rev, init^0xffffffff)^0xffffffff:032b}'[::-1],2)
 checks=[]
 for bank in (0,0x20000):
  for start,stop,name in [(0,0x3fc,'header'),(0x400,0x7fc,'config'),(0x1000,0xfffc,'window1'),(0x10000,0x1fff8,'code'),(0x400,0x1fffc,'footer')]:
   stored=int.from_bytes(d[bank+stop:bank+stop+4],'big'); calc=crc(d[bank+start:bank+stop],0 if name=='footer' else 0xffffffff)
   if name=='footer': calc ^= 0x9f364376
   checks.append({'bank':bank,'field':name,'stored':f'{stored:08X}','calculated':f'{calc:08X}','match':stored==calc})
 write('crc.json',json.dumps(checks,indent=2)); assert all(x['match'] for x in checks)
 with (out/'dispatch.csv').open('w',newline='') as f:
  w=csv.writer(f); w.writerow(['switch_call','key','target']);
  for p,t in [(0x246a,0x5a93),(0x48ee,0x5a93),(0x18f3,0x5ab9),(0x5cef,0x5ab9)]:
   entries,default,_=switch_entries(c,p,t); w.writerows((f'{p:04X}',f'{key:X}',f'{dest:04X}') for key,dest in entries); w.writerow([f'{p:04X}','default',f'{default:04X}'])
 summary={'sha256' :hashlib.sha256(d).hexdigest(),'size':len(d),'code_end_exclusive':hex(end),'code_bank_diffs':[(hex(i),x,y) for i,(x,y) in enumerate(zip(c,d[0x30000:0x40000])) if x!=y], 'vector_seeds':[hex(x) for x in seeds],'vector_instruction_count':len(r),'vector_covered_bytes':len(o),'supplemented_instruction_count':len(s),'supplemented_covered_bytes':len(occ),'conflicts':len(conf),'conflict_examples':[[hex(x) for x in t] for t in conf[:20]],'ata_signature_count':len(hits),'indirect_jumps':[hex(x) for x,(n,t,_) in s.items() if t=='JMP @A+DPTR']}
 write('summary.json',json.dumps(summary,indent=2)); print(json.dumps(summary,indent=2))
if __name__=='__main__':main()
