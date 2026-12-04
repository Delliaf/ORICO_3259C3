"""Original request gate and bounded management dispatcher integration.
All status observations are explicit fixtures; host CRC is a lab policy.
"""
import argparse
import ctypes as C
from dataclasses import replace
import hashlib
import itertools
import json
from pathlib import Path
import random
import subprocess
import tempfile
from emulator.memory.spi import BASELINE,parse,read_source
from emulator.memory.code_map import CodeMap
from emulator.runner import CpuSession
from emulator.hardware.bus import Bus,Region
from emulator.storage.service_queue import enter,RETURN
from emulator.storage.integrity import finalize,host_crc_candidate
from emulator.storage.request_gate import gate,BASE,CONFIG,ENTRY

REFERENCE='d710941ebc1e698a55d7d3c311deb39dac2cf1bb'

def prepare(code,packet,config,status,*,strict=False,management=False):
    a,c,f=status
    regions=[Region(BASE,BASE+511,'packet'),
             Region(CONFIG,CONFIG+3,'configuration fixture',write_mask=0),
             Region(0xfc84,0xfc85,'length'),
             Region(0xfcf7,0xfcf7,'trigger fixture'),
             Region(0xfcf8,0xfcf8,'status fixture',reset=a,write_mask=0),
             Region(0xfcfc,0xfcfc,'status fixture',reset=c,write_mask=0),
             Region(0xe799,0xe799,'pending')]
    if management:
        regions.extend((Region(0xe787,0xe791,'event fields'),Region(0xe798,0xe798,'other pending'),
                        Region(0xe79a,0xe79d,'tags/state'),Region(0xe7e3,0xe7e3,'info fixture',reset=0x6a,write_mask=0)))
    b=Bus(regions)
    b.inject(tuple((BASE+i,v) for i,v in enumerate(packet))+tuple((CONFIG+i,v) for i,v in enumerate(config)))
    cpu=CpuSession(code,bus=b,service_readback=0xbb,service_integrity=True,service_gate=not strict,ie_map=())
    enter(cpu,ENTRY)
    s=cpu.snapshot();ram=bytearray(s.iram);regs=bytearray(s.sfr)
    ram[0x18:0x1a]=CONFIG.to_bytes(2,'big');regs[0x7e]=f
    cpu.restore(replace(s,iram=bytes(ram),sfr=bytes(regs)))
    return cpu

def packet_bytes(cpu):
    return bytes(cpu.bus.values[BASE+i] for i in range(512))

def compare(image,reference):
    if image.digest!=BASELINE:raise ValueError('baseline required')
    source=reference.read_bytes()
    if hashlib.sha1(b'blob '+str(len(source)).encode()+b'\0'+source).hexdigest()!=REFERENCE:
        raise ValueError('W01 reference blob mismatch')
    code=CodeMap.image_view(image,0,1);rng=random.Random(0x6dc7)
    counts={'accepted':0,'rejected':0,'steps':0,'replays':0}
    management=[];strict=[];preflight=0
    with tempfile.TemporaryDirectory(prefix='orico-gate-') as tmp:
        src=Path(tmp)/'reference.c';src.write_bytes(source);lib=Path(tmp)/'ref.so'
        subprocess.run(['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-pedantic','-shared','-fPIC',str(src),'-o',str(lib)],check=True)
        ref=C.CDLL(str(lib))
        ref.jm_integrity_gate.argtypes=[C.c_uint8]*3;ref.jm_integrity_gate.restype=C.c_uint8
        ref.jm_set_trailer_tags.argtypes=[C.POINTER(C.c_uint8)]*2;ref.jm_set_trailer_tags.restype=None
        ref.jm_clear_event_masks.argtypes=[C.POINTER(C.c_uint8)]*2;ref.jm_clear_event_masks.restype=None
        ref.jm_info_byte.argtypes=[C.c_uint8];ref.jm_info_byte.restype=C.c_uint8
        for a,c,f,i in itertools.product((0,1,128,255),(0,1,128,255),(0,1,255),range(32)):
            p=rng.randbytes(512);config=rng.randbytes(4)
            with prepare(code,p,config,(a,c,f)) as cpu:
                s=cpu.snapshot();r=gate(cpu)
                accepted=bool(ref.jm_integrity_gate(a,c,f))
                assert r['kind']==('accepted' if accepted else 'rejected')
                assert r['steps']==(111 if accepted else 103 if a else 106 if c else 108)
                after=cpu.snapshot();cpu.restore(s)
                assert gate(cpu)==r and cpu.snapshot()==after
                counts[r['kind']]+=1;counts['steps']+=r['steps'];counts['replays']+=1
        # Actual accepted requests enter the original 99A2 dispatcher in the
        # same CPU/bus state. Invocation remains explicit (gate continuation
        # beyond 6E10 not executed), no synthetic E799 write.
        for group,sub,i in itertools.product((1,),(2,3,5),range(32)):
            p=bytearray(rng.randbytes(508));p[9]=group;p[10]=sub;p[11]=0xa5
            p=bytes(p)+host_crc_candidate(bytes(p))
            config=rng.randbytes(4);events=rng.randbytes(10)
            with prepare(code,p,config,(0,0,1),management=True) as cpu:
                b=cpu.bus
                b.inject(tuple((0xe788+j,v) for j,v in enumerate(events))+((0xe79a,0x33),(0xe79b,0x44)))
                initial=cpu.snapshot()
                # Mutated valid input must be rejected before original CPU
                # execution by the optional host policy. Restore the fixture.
                mutated=bytearray(p);j=i%512;mutated[j]^=1<<(i%8)
                b.inject(((BASE+j,mutated[j]),))
                bad=cpu.snapshot();assert gate(cpu,require_host_crc=True)['kind']=='host-crc-rejected'
                assert cpu.snapshot()==bad;preflight+=1;cpu.restore(initial)
                def run():
                    g=gate(cpu,require_host_crc=True);assert g['kind']=='accepted'
                    assert b.values[0xe799]==1
                    # explicit callback entry, not proof hardware schedules it
                    enter(cpu,0x99a2,packet=BASE)
                    d=cpu.run(1024,breakpoints=(0x8272,RETURN))
                    assert d['stop']=='breakpoint' and cpu.pc==0x8272
                    assert cpu.state()['sfr'][1]==9 and b.values[BASE+11]==0
                    expected=bytearray(p);expected[11]=0
                    tags=bytes((0x44,0x33));ev=events
                    if sub==2:
                        out=(C.c_uint8*2)()
                        ref.jm_set_trailer_tags((C.c_uint8*512).from_buffer_copy(p),out)
                        tags=bytes(out)
                    elif sub==3:
                        out=(C.c_uint8*10).from_buffer_copy(events)
                        ref.jm_clear_event_masks((C.c_uint8*512).from_buffer_copy(p),out)
                        ev=bytes(out)
                    else:expected[12]=ref.jm_info_byte(0x6a)
                    expected[496:508]=ev+tags
                    expected[508:]=host_crc_candidate(bytes(expected[:508]))
                    r=finalize(cpu,BASE,crc_hypothesis=True)
                    assert packet_bytes(cpu)==bytes(expected)
                    assert b.values[0xe799]==0 and b.values[0xe787]==0
                    return {'sub':sub,'gate_steps':g['steps'],'dispatch_steps':d['steps'],'finalizer_steps':r['steps'],
                            'packet_sha256':hashlib.sha256(packet_bytes(cpu)).hexdigest()}
                r=run();after=cpu.snapshot();cpu.restore(initial)
                assert run()==r and cpu.snapshot()==after
                management.append(r)
        # A bad host CRC cannot override hardware rejection, and correct host
        # CRC cannot override bad hardware observations.
        p=bytes(508);p+=host_crc_candidate(p)
        with prepare(code,p,bytes(4),(1,0,1),management=True) as cpu:
            r=gate(cpu,require_host_crc=True)
            assert r['kind']=='rejected' and cpu.bus.values[0xe799]==0
        with prepare(code,bytes(512),bytes(4),(0,0,1),strict=True) as cpu:
            r=cpu.run(128)
            assert r['stop']=='trap' and r['last']['address']==0x8f
            strict.append(r['last'])
    return {'baseline_sha256':image.digest,'reference_blob':REFERENCE,'gate':counts,
            'management_cases':len(management),'host_preflight_rejections':preflight,
            'management':management,'strict':strict,'hardware_validated':False,'transport_complete':False}

def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('image',type=Path);p.add_argument('--reference',type=Path,required=True);p.add_argument('--out',type=Path,required=True)
    a=p.parse_args(argv);r=compare(parse(read_source(a.image),BASELINE),a.reference)
    with a.out.open('x') as f:json.dump(r,f,indent=2,sort_keys=True);f.write('\n')
    print('PASS:',r['gate'],r['management_cases'],'management chains',r['host_preflight_rejections'],'host preflight rejections')
    return 0
if __name__=='__main__':raise SystemExit(main())
