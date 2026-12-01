#!/usr/bin/env python3
"""Execute a small 8051 instruction subset from the original code against synthetic RAM.
Not a chip emulator; no MMIO behavior, interrupts, USB or SATA hardware.
All candidate edits stay in RAM. No firmware image is emitted.
"""
from audit import load
import sys
class VM:
 def __init__(self,code): self.code=code;self.ram=bytearray(256);self.x=bytearray(65536);self.a=0;self.c=0;self.pc=0
 @property
 def dptr(self):return self.ram[0x82]|self.ram[0x83]<<8
 @dptr.setter
 def dptr(self,x):self.ram[0x82]=x&255;self.ram[0x83]=x>>8&255
 def direct(self,d):return self.a if d==0xe0 else self.ram[d]
 def put(self,d,v):
  if d==0xe0:self.a=v&255
  else:self.ram[d]=v&255
 def run(self,start,stop):
  self.pc=start
  for _ in range(500):
   if self.pc==stop:return
   o,b,z=self.code[self.pc:self.pc+3]; self.pc+=1
   def rel(v):self.pc=(self.pc+(v if v<128 else v-256))&65535
   def add(v,carry=False):
    n=self.a+v+(self.c if carry else 0);self.a=n&255;self.c=int(n>255)
   if o==0x90:self.dptr=b*256+z;self.pc+=2
   elif o==0x74:self.a=b;self.pc+=1
   elif o==0x75:self.put(b,z);self.pc+=2
   elif 0x78<=o<=0x7f:self.ram[o-0x78]=b;self.pc+=1
   elif o==0xe0:self.a=self.x[self.dptr]
   elif o==0xf0:self.x[self.dptr]=self.a
   elif o==0xe4:self.a=0
   elif o==0xa3:self.dptr=(self.dptr+1)&65535
   elif o==0xe5:self.a=self.direct(b);self.pc+=1
   elif o==0xf5:self.put(b,self.a);self.pc+=1
   elif o==0x24:add(b);self.pc+=1
   elif o==0x25:add(self.direct(b));self.pc+=1
   elif o==0x34:add(b,True);self.pc+=1
   elif 0x38<=o<=0x3f:add(self.ram[o-0x38],True)
   elif 0xe8<=o<=0xef:self.a=self.ram[o-0xe8]
   elif 0xf8<=o<=0xff:self.ram[o-0xf8]=self.a
   elif 0xc8<=o<=0xcf:r=o-0xc8;self.ram[r],self.a=self.a,self.ram[r]
   elif 0x88<=o<=0x8f:self.put(b,self.ram[o-0x88]);self.pc+=1
   elif o==0x60:
    self.pc+=1
    if self.a==0:rel(b)
   elif o==0x70:
    self.pc+=1
    if self.a!=0:rel(b)
   elif o==0x80:self.pc+=1;rel(b)
   elif o==0x02:self.pc=b*256+z
   else:raise RuntimeError(f'Unsupported instruction {o:02x} at {self.pc-1:04x}')
  raise RuntimeError('step limit')
def vpd(c,lun,port,flags,rpms):
 v=VM(c);v.ram[0x40]=lun;v.ram[0x43]=port
 for i,x in enumerate(flags):v.x[0x3fa9+i]=x
 for i,x in enumerate(rpms):v.x[0x4c00+2*i:0x4c02+2*i]=x.to_bytes(2,'big')
 v.run(0x20a1,0x20fa)
 return int.from_bytes(v.x[0x3a04:0x3a06],'big')
def unmap(c,lba,count):
 v=VM(c);v.x[0x3a08:0x3a10]=lba.to_bytes(8,'big');v.x[0x3a10:0x3a14]=count.to_bytes(4,'big')
 v.run(0x308a,0x3168)
 return int.from_bytes(v.x[0x355e:0x3564],'little'),int.from_bytes(v.x[0x3558:0x355c],'little')
def main():
 c=load(sys.argv[1])[0x10000:0x20000]
 assert c[0x20ad:0x20af]==b'\x60\x08';assert c[0x20b7:0x20b9]==b'\xe5\x40'
 patched=bytearray(c);patched[0x20ad]=0x80;patched[0x20b8]=0x43
 for lun,port,flags,rpms in [(0,0,[1,0],[5400,7200]),(1,1,[1,1],[5400,7200]),(0,1,[0,1],[5400,7200]),(0,0,[1,1],[1,5400]),(0,0,[0,1],[0,5400])]:
  old=vpd(c,lun,port,flags,rpms);new=vpd(patched,lun,port,flags,rpms);assert new==rpms[port];print(f'VPD lun={lun} port={port} flags={flags} synthetic RPM={rpms}: original={old}, candidate={new}')
 for lba,count in [(12345,1),(0xffffffff,65535),(0x123456789abc,65472),(0x1000000003039,1),(0x123456789abc,65536),(0x123456789abc,0xffffffff)]:
  a,n=unmap(c,lba,count);assert a==lba&((1<<48)-1);assert n==count;print(f'UNMAP parser synthetic LBA={lba:#018x} count={count}: parsed={a:#014x}, count={n}')
 print('PASS: fragment assertions. Not a real hardware or data-integrity test.')
if __name__=='__main__':main()
