#!/usr/bin/env python3
"""Owner-local archived W1 C lift: ring mutation and continuous dispatch/RET."""
import argparse
from collections import Counter
import ctypes as C
import hashlib
import itertools
import json
from pathlib import Path
import subprocess
import tempfile
import zipfile
from w1_callback_interleave import ARCHIVE, BACKUP, RAW, CODE, decode, need, sha

READ=C.CFUNCTYPE(C.c_int,C.c_void_p,C.c_uint16,C.POINTER(C.c_uint8))
WRITE=C.CFUNCTYPE(C.c_int,C.c_void_p,C.c_uint16,C.c_uint8)
class CPU(C.Structure):
    _fields_=[('iram',C.c_uint8*256),('sfr',C.c_uint8*128),('pc',C.c_uint16),('code',C.POINTER(C.c_uint8)),('code_size',C.c_size_t),('ctx',C.c_void_p),('xread',READ),('xwrite',WRITE)]
    def get(self,a):return self.iram[a] if a<128 else self.sfr[a-128]
    def put(self,a,v):
        if a<128:self.iram[a]=v&255
        else:self.sfr[a-128]=v&255
    def ptr(self,a):return self.get(a)*256+self.get(a+1)
    def setptr(self,a,v):self.put(a,v>>8);self.put(a+1,v)
    def push(self,v):
        self.put(0x81,self.get(0x81)+1);self.iram[self.get(0x81)]=v&255

VIEWS=(
    (0xa5d4,0xa7e9,None,0xe7d9,0xada0,0x2c,0x4c,0x48,0x97d7,0x9483,0x93c0,0x93eb,((0xe7a2,0xab15),(0xe7a8,0xabd1),(0xe7af,0xacc4))),
    (0x2475,0x10c1,0x10e9,0xd25b,0x2615,0x3b,0x14,0x10,0x1f59,0x1e82,0x1e0c,0x1e37,((0xd205,0x23de),(0xd211,0x255b),(0xd217,0x25e1),(0xd21d,0x25fb)))
)
FILES=('w1_cpu.c','w1_cpu.h','out/bank0_lift_LOCAL.c','out/bank1_lift_LOCAL.c')

def load_private(archive,backup):
    need(sha(archive.read_bytes())==ARCHIVE and sha(backup.read_bytes())==BACKUP,'archive identity')
    with zipfile.ZipFile(backup) as z:
        raw=[z.read(n) for n in z.namelist() if n.endswith(('orico_spi_1.bin','orico_spi_2.bin'))]
        need(len(raw)==2 and raw[0]==raw[1] and sha(raw[0])==RAW and len(raw[0])==524288 and raw[0].startswith(z.read('orico_header.bin')),'baseline')
    codes=[]
    with zipfile.ZipFile(archive) as z:
        for b,(o,n) in enumerate(((0x1000,0xae00),(0x21000,0x2800))):
            c=decode(raw[0][o:o+n]);need(c==z.read(f'local_only/decoded_bank{b}.bin') and sha(c[:-4])==CODE[b],'CODE identity');codes.append(c[:-4])
        sources={f:z.read('phase14/'+f) for f in FILES}
    return codes,sources

def compile_lift(sources,root):
    for name,data in sources.items():
        p=root/name;p.parent.mkdir(parents=True,exist_ok=True);p.write_bytes(data)
    lib=root/'lift.so'
    subprocess.run(['gcc','-std=c11','-O0','-Wall','-Wextra','-Werror','-pedantic','-fPIC','-shared','-I'+str(root),*[str(root/f) for f in FILES if f.endswith('.c')],'-o',str(lib)],check=True)
    dll=C.CDLL(str(lib));step=dll.w1_step;step.argtypes=[C.POINTER(CPU),C.c_uint];step.restype=C.c_int
    return step

def exercise(code,step,b):
    init,prod,pend,head,handler,cur,ip,rp,ins,rem,disp,jmp,entries=VIEWS[b]
    targets={head:handler,**dict(entries)};nodes=[a for a,t in entries[:2 if b==0 else 1]]
    counts=Counter();digest=hashlib.sha256();cb=(C.c_uint8*len(code)).from_buffer_copy(code)
    for bank,sp,initial_ie,add,delete,counter,guard in itertools.product(range(4),(0x60,0x7d,0x7f,0xf0),(0,0x80),itertools.permutations(nodes),itertools.permutations(nodes),(0,0xffff),(0,1,2) if b else (0,)):
        cpu=CPU();cpu.code=cb;cpu.code_size=len(code);cpu.put(0xd0,bank*8);cpu.put(0x81,sp);cpu.put(0xa8,initial_ie);cpu.put(0xe6,0x37)
        mem={(a+k):0xcc for a in targets for k in range(6)}
        if not b:mem.update({0xea5b:1,0xe7ae:1})
        else:mem.update({0xd259:counter>>8,0xd25a:counter&255,0xd20d:0x42,0xfd11:int(guard!=0),0xfdfe:int(guard==1),0xfd38:int(guard==2)})
        events=[];jumps=[];retframes=[];peak=sp
        @READ
        def rd(_,a,o):
            if a not in mem:return 1
            o[0]=mem[a];events.append(('R',a,mem[a],cpu.get(0xa8)));return 0
        @WRITE
        def wr(_,a,v):
            mem[a]=v;events.append(('W',a,v,cpu.get(0xa8)));return 0
        cpu.xread,cpu.xwrite=rd,wr
        def run(entry,stop,frame=False):
            nonlocal peak
            need(cpu.get(0x81)==sp,'entry SP')
            if frame:cpu.push(stop&255);cpu.push(stop>>8)
            peak=max(peak,cpu.get(0x81));cpu.pc=entry
            for n in range(2000):
                if cpu.pc==stop and (entry!=disp or (n>0 and last_op==0x22)):
                    need(cpu.get(0x81)==sp,'return SP');return
                pc=cpu.pc;op=code[pc];oldsp=cpu.get(0x81)
                if op==0x22:
                    ret=cpu.iram[(oldsp-1)&255]|cpu.iram[oldsp]<<8
                status=step(C.byref(cpu),b);need(status==0,f'lift fault {b}:{pc:04X} {status}')
                last_op=op;counts['steps']+=1;peak=max(peak,cpu.get(0x81))
                if op==0x22:
                    need(cpu.pc==ret and cpu.get(0x81)==oldsp-2,'RET frame');retframes.append((pc,ret))
                if op==0x73:jumps.append((pc,cpu.pc))
            raise ValueError('step budget')
        def pair(a):return mem[a]*256+mem[a+1]
        def check(order,current):
            need(cpu.ptr(cur)==current,'cursor')
            for k,a in enumerate(order):need((pair(a),pair(a+2),pair(a+4))==(targets[a],order[(k+1)%len(order)],order[k-1]),'ring invariant')
        run(init,0xffff,True);counts['init']+=1
        run(prod,pend if pend is not None else 0xffff,pend is None);counts['producer']+=1
        order=[head];current=head;check(order,current)
        def dispatch():
            nonlocal current
            old=current;current=order[(order.index(current)+1)%len(order)];e=len(events);j=len(jumps);r=len(retframes)
            before=pair(0xd259) if b else 0
            run(disp,disp+3)
            need(jumps[j]==(jmp,targets[current]) and retframes[-1][1]==disp+3 and len(retframes)>r,'dispatch target/RET')
            need(events[e:e+4]==[('R',a,mem[a],ie) for a,ie in ((old+2,5),(old+3,5),(current,0x85),(current+1,0x85))],'dispatch reads')
            need(cpu.get(0xa8)==0x85 and cpu.iram[sp+1]==(disp+3)&255 and cpu.iram[sp+2]==(disp+3)>>8,'dispatcher frame bytes')
            if b:need(pair(0xd259)==(before+(current==head))&65535,'counter')
            check(order,current);counts['turns']+=1
        for node in add:
            cpu.setptr(ip,node);prev=order[order.index(current)-1];w=len(events);ie=cpu.get(0xa8)
            run(ins,0xffff,True);actual=[(a,v) for k,a,v,_ in events[w:] if k=='W']
            want=[(a+i,(v>>8 if i==0 else v&255)) for a,v in ((node+2,current),(node+4,prev),(prev+2,node),(current+4,node)) for i in (0,1)]
            need(actual==want and cpu.get(0xa8)==ie,'insert contract')
            order.insert(order.index(current),node);check(order,current);counts['insert']+=1
            dispatch()
        for _ in range(len(order)):dispatch()
        for node in delete:
            k=order.index(node);prev=order[k-1];nxt=order[(k+1)%len(order)];cpu.setptr(rp,node);w=len(events);ie=cpu.get(0xa8)
            run(rem,0xffff,True);actual=[(a,v) for k,a,v,_ in events[w:] if k=='W']
            want=[(a+i,(v>>8 if i==0 else v&255)) for a,v in ((prev+2,nxt),(nxt+4,prev)) for i in (0,1)]
            need(actual==want and cpu.get(0xa8)==ie,'remove contract')
            if current==node:current=prev;counts['remove_current']+=1
            else:counts['remove_other']+=1
            order.remove(node);check(order,current);counts['remove']+=1;dispatch()
        need(order==[head] and current==head and cpu.get(0x81)==sp,'final ring/frame');check(order,current)
        counts['sessions']+=1;counts['reads']+=sum(k=='R' for k,*_ in events);counts['writes']+=sum(k=='W' for k,*_ in events);counts['ret_instructions']+=len(retframes);counts['computed_jumps']+=len(jumps);counts['max_stack_extra']=max(counts['max_stack_extra'],peak-sp)
        digest.update(repr((bank,sp,initial_ie,add,delete,counter,guard,events,jumps,retframes,bytes(cpu.iram).hex(),bytes(cpu.sfr).hex())).encode())
    return {'bank':b,'counts':dict(sorted(counts.items())),'trace_sha256':digest.hexdigest()}

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('archive',type=Path);p.add_argument('backup',type=Path);a=p.parse_args();codes,sources=load_private(a.archive,a.backup)
    with tempfile.TemporaryDirectory() as td:
        step=compile_lift(sources,Path(td));out=[exercise(code,step,b) for b,code in enumerate(codes)]
    print(json.dumps({'views':out,'source_sha256':{k:sha(v) for k,v in sources.items()},'scope':'archived original C lift; selected local handlers and explicit synthetic XDATA; no IRQ, physical SFR, or autonomous scheduler proof'},sort_keys=True))
if __name__=='__main__':main()
