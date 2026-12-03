#!/usr/bin/env python3
"""Compare exact W2 helper excerpt with pinned native emulator; no physical I/O."""
import argparse, hashlib, json, itertools, ctypes as ct, subprocess, tempfile
from dataclasses import replace
from pathlib import Path
from emulator.runner import CpuSession
from emulator.memory.code_map import CodeMap,Segment
from emulator.hardware.bus import Bus,Region
SHA='9b30c8d981241f799c513d0529a29ec380482d634bee87090c265125a9407ee0'
def main(fragment,out):
    with tempfile.TemporaryDirectory() as td:
        here=Path(__file__).resolve().parent
        lib=Path(td)/"pointer.so"
        subprocess.run(["gcc","-std=c11","-O2","-Wall","-Wextra","-Werror","-pedantic","-fPIC","-shared",str(here/"jm_pointer.c"),"-o",str(lib)],check=True)
        return compare(fragment,out,ct.CDLL(str(lib)))
def compare(fragment,out,dll):
    raw=fragment.read_bytes()
    assert len(raw)==59 and hashlib.sha256(raw).hexdigest()==SHA
    code=CodeMap((Segment(0x59f7,len(raw),'verified original W2 helper',raw),),'logical W2 helper only')
    R=ct.CFUNCTYPE(ct.c_int,ct.c_void_p,ct.c_uint8,ct.c_uint16,ct.POINTER(ct.c_uint8))
    W=ct.CFUNCTYPE(ct.c_int,ct.c_void_p,ct.c_uint8,ct.c_uint16,ct.c_uint8)
    transfer=dll.jm_pointer_transfer
    transfer.argtypes=[ct.c_uint8,ct.c_uint16,ct.c_uint16,ct.c_uint8,ct.POINTER(ct.c_uint8),ct.c_void_p,R,W]
    transfer.restype=ct.c_uint8
    counts={'direct_c_comparisons':0,'all_type_cases':0,'explicit_page_hypothesis_cases':0,'strict_traps':0,'retained_R3_cases':0,'steps':0}
    for kind,write,off in itertools.product(range(256),(False,True),(0,0x10,0x100,0xffff)):
        base=0x59f9
        profiles=('dual-dptr-experimental','page-a0-hypothesis','page-96-hypothesis') if kind==254 else ('dual-dptr-experimental',)
        for profile in profiles:
            entry=0x5a10 if write else 0x59f7
            low=(base+(off if write else 0))&255
            addr=(base+(off if write else 0))&65535
            if kind==254 and profile!='dual-dptr-experimental':
                addr=((0x12 if profile=='page-a0-hypothesis' else 0x34)<<8)|low
            bus=Bus([Region(addr,addr,'synthetic byte',reset=0x55)])
            with CpuSession(code,entry,profile=profile,bus=bus) as cpu:
                s=cpu.snapshot();ram=bytearray(s.iram);sfr=bytearray(s.sfr)
                ram[1]=base&255;ram[2]=base>>8;ram[3]=kind
                if kind==0:ram[low]=0x55
                sfr[2]=off&255;sfr[3]=off>>8;sfr[6]=0;sfr[0x60]=0x6a
                if profile=='page-a0-hypothesis':sfr[0x20]=0x12
                if profile=='page-96-hypothesis':sfr[0x16]=0x34
                cpu.restore(replace(s,iram=bytes(ram),sfr=bytes(sfr)))
                stop=(0x5a28 if write else 0x5a03) if kind==0 else (0x5a20 if write else 0x59ff) if kind==1 else (0x5a31 if write else 0x5a08) if kind==254 else (0x5a31 if write else 0x5a0f)
                trapped=False
                for _ in range(24):
                    if cpu.pc==stop:break
                    before=cpu.state();res=cpu.step()
                    if res['reason']!='ok':
                        assert kind==254 and profile=='dual-dptr-experimental' and res['reason']=='unknown-movx-page' and res['pc']==(0x5a30 if write else 0x5a07),res
                        assert cpu.state()==before and not bus.trace
                        trapped=True;counts['strict_traps']+=1;break
                    counts['steps']+=1
                else:raise AssertionError('step limit')
                end=cpu.state();assert end['iram'][3]==kind
                counts['retained_R3_cases']+=1
                if not trapped:
                    assert cpu.pc==stop
                    if kind==1 or kind==254:
                        assert len(bus.trace)==1 and bus.trace[0][1:]==(('write',addr,0x6a,'ok') if write else ('read',addr,0x55,'ok')),bus.trace
                        assert bus.values[addr]==(0x6a if write else 0x55)
                        if not write:assert end['sfr'][0x60]==0x55
                    elif kind==0:
                        assert not bus.trace
                        if write:assert end['iram'][low]==0x6a
                        else:assert end['sfr'][0x60]==0x55
                    else:
                        assert not bus.trace
                        if not write:assert end['sfr'][0x60]==raw[base-0x59f7]
                if kind==254:
                    assert end['iram'][0 if write else 1]==low
                    if write:assert end['sfr'][0x60]==0x6a
                if profile=='dual-dptr-experimental':
                    # Compare independently compiled C transfer against actual CPU
                    # execution, including bus address, direction, value and no-access.
                    trace=[];v=ct.c_uint8(0x6a);ramcopy=bytearray(ram)
                    @R
                    def rd(_,space,address,p):
                        value=ramcopy[address] if space==0 else 0x55 if space==1 else raw[address-0x59f7]
                        trace.append(('read',space,address,value));p[0]=value;return 0
                    @W
                    def wr(_,space,address,value):
                        trace.append(('write',space,address,value))
                        if space==0:ramcopy[address]=value
                        return 0
                    rc=transfer(kind,base,off,write,ct.byref(v),None,rd,wr)
                    if trapped:assert rc==1 and not trace and v.value==0x6a
                    elif write and kind not in (0,1):assert rc==2 and not trace
                    elif kind==1:
                        assert rc==0 and [(op,a,val) for op,space,a,val in trace if space==1]==[(x[1],x[2],x[3]) for x in bus.trace]
                        assert len(trace)==1
                        if not write:assert v.value==end['sfr'][0x60]
                    elif kind==0:
                        assert rc==0 and len(trace)==1 and trace[0][1:3]==(0,low)
                        if write:assert ramcopy[low]==end['iram'][low]
                        else:assert v.value==end['sfr'][0x60]
                    else:
                        assert rc==0 and trace==[('read',2,base,end['sfr'][0x60])] and v.value==end['sfr'][0x60]
                    counts['direct_c_comparisons']+=1
                counts['all_type_cases' if profile=='dual-dptr-experimental' else 'explicit_page_hypothesis_cases']+=1
    result={'fragment_sha256':SHA,'emulator_pin':'e475c8a548822ed3b305c54444af6ffa63441d92',**counts,'scope':'selected logical CODE segment; synthetic bus; page A0 and 96 are alternative hypotheses, not silicon'}
    out.write_text(json.dumps(result,indent=2,sort_keys=True)+'\n');print(result)
if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('fragment',type=Path);p.add_argument('out',type=Path);a=p.parse_args();main(a.fragment,a.out)
