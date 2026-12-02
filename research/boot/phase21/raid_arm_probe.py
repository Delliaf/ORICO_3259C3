#!/usr/bin/env python3
"""Offline, bounded RAM-only ARM fragment comparisons. No vendor application or device I/O."""
import argparse,ctypes,hashlib,json,random,struct,subprocess,tempfile,zipfile
from pathlib import Path
from unicorn import Uc,UC_ARCH_ARM,UC_MODE_THUMB,UC_HOOK_CODE,UC_HOOK_INTR,UC_PROT_READ,UC_PROT_EXEC
from unicorn.arm_const import *
from window1_codec import transform,inner_checksum,SEED,POLY
ARCHIVE_SHA="65d055a96493c78169b898730e774c2891e9c4c562250cd58982ea83144afbc7"
ELF_SHA="118422704dec93d2c92ce96638b7d34866cb4cacd9be2908dd385e62e1fd71c9"
def sha(b):return hashlib.sha256(b).hexdigest()
def load(p):
    assert sha(p.read_bytes())==ARCHIVE_SHA
    with zipfile.ZipFile(p) as z:
        assert z.testzip() is None
        b=z.read("raidmgr_static")
    assert sha(b)==ELF_SHA and b[:6]==b"\x7fELF\x01\x01" and struct.unpack_from("<H",b,18)[0]==40
    return b
RAM=0x200000
STOP=0x1f000
def machine(b,start,end,regs,inputs,stop=None):
    u=Uc(UC_ARCH_ARM,UC_MODE_THUMB)
    # Exact pinned ELF LOAD mapping: VA 10000, file offset 0. Only first 64 KiB needed.
    u.mem_map(0x10000,0x10000);u.mem_write(0x10000,b[:0x10000])
    u.mem_protect(0x10000,0x10000,UC_PROT_READ|UC_PROT_EXEC)
    u.mem_map(RAM,0x10000)
    u.reg_write(UC_ARM_REG_SP,RAM+0xf000)
    if stop is None:stop=end
    u.reg_write(UC_ARM_REG_LR,stop|1)
    for r,v in regs.items():u.reg_write(r,v)
    for addr,data in inputs:u.mem_write(addr,data)
    def guard(uc,addr,size,_):
        if not start<=addr<end:raise RuntimeError("fragment escaped")
    def intr(*_):raise RuntimeError("interrupt forbidden")
    u.hook_add(UC_HOOK_CODE,guard);u.hook_add(UC_HOOK_INTR,intr)
    u.emu_start(start|1,stop,count=1000000)
    assert u.reg_read(UC_ARM_REG_PC)==stop
    return u
def scramble(b,data):
    u=machine(b,0x12e30,0x13a60,{UC_ARM_REG_R0:RAM,UC_ARM_REG_R1:RAM+0x1000},[(RAM,data)],STOP)
    return bytes(u.mem_read(RAM+0x1000,512))
def table(b):
    base=RAM+0x3000
    u=machine(b,0x150f8,0x1511c,{UC_ARM_REG_R0:0,UC_ARM_REG_R1:base-4,UC_ARM_REG_R4:POLY,UC_ARM_REG_R5:base+1020},[])
    return bytes(u.mem_read(base,1024))
def crc(b,t,data):
    assert len(data)==508
    u=machine(b,0x13c4c,0x13c70,{UC_ARM_REG_R0:RAM+0x3000-1540,UC_ARM_REG_R1:SEED,UC_ARM_REG_R4:RAM+0x2000,UC_ARM_REG_R12:RAM-4,UC_ARM_REG_LR:RAM+504},[(RAM,data),(RAM+0x3000,t)])
    return u.reg_read(UC_ARM_REG_R1)
def merge_arm(b,a,t):
    u=machine(b,0x181a0,0x181f2,{UC_ARM_REG_R5:0,UC_ARM_REG_R11:RAM,UC_ARM_REG_R4:RAM+0x1000,UC_ARM_REG_R2:RAM+7,UC_ARM_REG_R3:RAM+0x2000+6},[(RAM,a),(RAM+0x1000,t)])
    return bytes(u.mem_read(RAM+0x2000,360))
def main():
    p=argparse.ArgumentParser();p.add_argument("archive",type=Path);p.add_argument("out",type=Path);v=p.parse_args()
    b=load(v.archive);rng=random.Random(2102)
    patterns=[bytes(512),bytes([255])*512,bytes(range(256))*2]+[rng.randbytes(512) for _ in range(29)]
    t=table(b)
    expected=[]
    for i in range(256):
        x=i<<24
        for _ in range(8):x=((x<<1)&0xffffffff)^(POLY if x&0x80000000 else 0)
        expected.append(x)
    assert t==struct.pack("<256I",*expected)
    for x in patterns:
        y=scramble(b,x);assert y==transform(x)
        assert scramble(b,y)==x
        assert crc(b,t,x[:508])==inner_checksum(x[:508])
    with tempfile.TemporaryDirectory() as d:
        so=Path(d)/"merge.so";subprocess.run(["gcc","-std=c11","-Wall","-Wextra","-Werror","-O2","-shared","-fPIC",str(Path(__file__).with_name("jm_smart_merge.c")),"-o",str(so)],check=True)
        l=ctypes.CDLL(str(so));f=l.jm_smart_merge;g=l.jm_smart_ids_agree
        f.argtypes=[ctypes.c_void_p,ctypes.c_size_t,ctypes.c_void_p,ctypes.c_size_t,ctypes.c_void_p,ctypes.c_size_t]
        g.argtypes=f.argtypes[:4]
        matched=0
        for i in range(256):
            a=rng.randbytes(362);t2=bytearray(rng.randbytes(362))
            if i%2==0:
                for j in range(30):t2[2+12*j]=a[2+12*j]
            else:t2[2]=a[2]^1
            t2=bytes(t2);out=ctypes.create_string_buffer(360)
            assert f(a,len(a),t2,len(t2),out,360)==0
            assert out.raw==merge_arm(b,a,t2)
            assert g(a,len(a),t2,len(t2))==(i%2==0)
            matched+=int(i%2==0)
        assert f(a,361,t2,362,out,360)==-1 and f(a,362,t2,361,out,360)==-1 and f(a,362,t2,362,out,359)==-1
    result={"archive_sha256":ARCHIVE_SHA,"elf_sha256":ELF_SHA,"crc_table_entries":256,"scramble_forward":32,"scramble_inverse":32,"crc_508byte":32,"smart_merge":256,"smart_id_checks":256,"matching_id_cases":matched,"bounds_rejections":3,"limits":"RAM-only isolated original ARM fragments, fixed hashed ELF, no full program/device execution, synthetic data; positional merge not physical identity"}
    v.out.parent.mkdir(parents=True,exist_ok=True);v.out.write_text(json.dumps(result,indent=2,sort_keys=True)+"\n");print(json.dumps(result,sort_keys=True))
if __name__=="__main__":main()
