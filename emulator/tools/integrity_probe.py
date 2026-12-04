"""Original 8272..8310 complete finalizer and independent W01 C comparison.

CRC candidate is derived from host ARM evidence, not observed physical FB.
Both exact stream and candidate modes are explicitly selected.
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
from emulator.storage.service_queue import enter
from emulator.storage.integrity import finalize,host_crc_candidate

REFERENCE_BLOB='d710941ebc1e698a55d7d3c311deb39dac2cf1bb'

class Write(C.Structure):
    _fields_=[('address',C.c_uint16),('value',C.c_uint8)]
class Writes(C.Structure):
    _fields_=[('n',C.c_uint8),('w',Write*12)]

def reference_crc(p):
    # Independent bytewise algorithm, reverse byte order in each word.
    s=0x52325032
    for i in range(0,508,4):
        for v in reversed(p[i:i+4]):
            s^=v<<24
            for _ in range(8):
                s=((s<<1)&0xffffffff)^(0x04c11db7 if s&0x80000000 else 0)
    return s.to_bytes(4,'little')

def prepare(code,base,p,meta,state,*,strict=False):
    bus=Bus([Region(base,base+511,'explicit response packet'),
             Region(0xe787,0xe791,'event fields'),
             Region(0xe798,0xe79b,'response state and tags'),
             Region(0xe79d,0xe79d,'response state',reset=state,write_mask=0),
             Region(0xfc84,0xfc85,'candidate length')])
    bus.inject(tuple((base+i,v) for i,v in enumerate(p))+
               tuple((a,v) for a,v in zip((*range(0xe787,0xe792),*range(0xe798,0xe79c)),meta)))
    cpu=CpuSession(code,bus=bus,service_readback=0xbb,service_integrity=not strict)
    enter(cpu,0x8272,packet=base)
    s=cpu.snapshot()
    regs=bytearray(s.sfr);regs[0x7e:0x80]=b'\x65\x87'
    cpu.restore(replace(s,sfr=bytes(regs)))
    return cpu

def compare(image,reference):
    if image.digest!=BASELINE:raise ValueError('baseline required')
    source=reference.read_bytes()
    if hashlib.sha1(b'blob '+str(len(source)).encode()+b'\0'+source).hexdigest()!=REFERENCE_BLOB:
        raise ValueError('W01 reference blob mismatch')
    code=CodeMap.image_view(image,0,1)
    rng=random.Random(8272)
    counts={'explicit_fb':0,'crc_hypothesis':0,'steps':0,'replays':0}
    samples=[];digest=hashlib.sha256()
    with tempfile.TemporaryDirectory(prefix='orico-integrity-') as tmp:
        src=Path(tmp)/'reference.c';src.write_bytes(source)
        lib=Path(tmp)/'reference.so'
        subprocess.run(['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-pedantic',
                        '-shared','-fPIC',str(src),'-o',str(lib)],check=True)
        ref=C.CDLL(str(lib)).jm_finish_response
        ref.argtypes=[C.c_uint16,C.c_uint8,C.POINTER(C.c_uint8)];ref.restype=Writes
        for base,state,i in itertools.product((0xd200,0xd400),range(256),range(8)):
            p=rng.randbytes(512);meta=rng.randbytes(15)
            stream=rng.randbytes(4)
            with prepare(code,base,p,meta,state) as cpu:
                start=cpu.snapshot()
                r=finalize(cpu,base,stream=stream)
                want=ref(base,state,(C.c_uint8*4).from_buffer_copy(stream))
                assert r['writes'][12:]==[(want.w[j].address,want.w[j].value) for j in range(want.n)]
                assert r['steps']==(476 if state==1 else 463 if state==2 else 462)
                final=cpu.snapshot();cpu.restore(start)
                assert finalize(cpu,base,stream=stream)==r and cpu.snapshot()==final
                counts['explicit_fb']+=1;counts['replays']+=1;counts['steps']+=r['steps']
                digest.update(bytes(cpu.bus.values[base+j] for j in range(512)))
        # Every state, two bases; use CRC candidate only with explicit opt-in.
        for base,state in itertools.product((0xd200,0xd400),range(256)):
            p=rng.randbytes(512);meta=rng.randbytes(15)
            with prepare(code,base,p,meta,state) as cpu:
                before=cpu.snapshot()
                r=finalize(cpu,base,crc_hypothesis=True)
                payload=bytes(cpu.bus.values[base+j] for j in range(508))
                stream=bytes.fromhex(r['fb'])
                assert stream==reference_crc(payload)
                assert stream==bytes(cpu.bus.values[base+j] for j in range(508,512))
                flipped=bytearray(payload);flipped[state%508]^=1<<(state%8)
                assert host_crc_candidate(bytes(flipped))!=stream
                final=cpu.snapshot();cpu.restore(before)
                assert finalize(cpu,base,crc_hypothesis=True)==r and cpu.snapshot()==final
                counts['crc_hypothesis']+=1;counts['replays']+=1;counts['steps']+=r['steps']
                digest.update(payload+stream)
                if state in (0,1,2,255):
                    samples.append({'base':base,'state':state,'steps':r['steps'],'candidate':stream.hex(),
                                    'packet_sha256':hashlib.sha256(payload+stream).hexdigest()})
    strict=[]
    for base in (0xd200,0xd400):
        with prepare(code,base,bytes(512),bytes(15),0,strict=True) as cpu:
            r=cpu.run(512)
            assert r['stop']=='trap' and r['steps']==368 and r['last']['pc']==0x82b9 and r['last']['address']==0x8f
            strict.append(r['last'])
    return {'baseline_sha256':image.digest,'reference_blob':REFERENCE_BLOB,'counts':counts,
            'samples':samples,'strict_stops':strict,'packet_aggregate_sha256':digest.hexdigest(),
            'scope':'original W1 finalizer using explicit FB stream and separate host CRC candidate; no physical integrity engine or USB delivery',
            'hardware_validated':False,'transport_complete':False}

def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('image',type=Path);p.add_argument('--reference',type=Path,required=True);p.add_argument('--out',type=Path,required=True)
    a=p.parse_args(argv);r=compare(parse(read_source(a.image),BASELINE),a.reference)
    with a.out.open('x') as f:json.dump(r,f,indent=2,sort_keys=True);f.write('\n')
    print('PASS:',r['counts'],r['packet_aggregate_sha256'])
    return 0
if __name__=='__main__':raise SystemExit(main())
