"""Original W1b0 checksum over virtual ATA IDENTIFY/SMART responses.

Explicit harness copies the ATA result to candidate D000..D1FF buffer.
No firmware-driven ATA submission/DMA, full SMART dispatch or hardware
mapping is claimed. Independent W01 host-C projection pinned by Git blob.
"""
import argparse
import ctypes
import hashlib
import itertools
import json
from pathlib import Path
import subprocess
import tempfile
from emulator.memory.spi import BASELINE,parse,read_source
from emulator.memory.code_map import CodeMap
from emulator.runner import CpuSession
from emulator.hardware.bus import Bus,Region
from emulator.storage.media import Media
from emulator.storage.ata import AtaDevice,Request,IDENTIFY,SMART

REFERENCE_BLOB='16241efeaaec7b51afd9311a4117b85dc34392d3'

def compare(image,reference):
    if image.digest!=BASELINE:raise ValueError('baseline required')
    source=reference.read_bytes()
    if hashlib.sha1(b'blob '+str(len(source)).encode()+b'\0'+source).hexdigest()!=REFERENCE_BLOB:
        raise ValueError('W01 reference blob mismatch')
    m=CodeMap.image_view(image,0,1)
    rows=[]
    with tempfile.TemporaryDirectory(prefix='orico-checksum-') as tmp:
        root=Path(tmp);src=root/'reference.c';src.write_bytes(source)
        lib=root/'reference.so'
        subprocess.run(['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-pedantic',
                        '-shared','-fPIC',str(src),'-o',str(lib)],check=True)
        c=ctypes.CDLL(str(lib)).jm_sector_checksum
        c.argtypes=[ctypes.POINTER(ctypes.c_uint8)];c.restype=ctypes.c_uint8
        for kind,capacity,cache,trim in itertools.product(('hdd','ssd'),(16,1<<32),(False,True),(False,True)):
            disk=Media(capacity,name=f'{kind}-{capacity}-{cache}-{trim}',kind=kind,cache=cache,trim=trim)
            ata=AtaDevice(disk,rpm=5400 if kind=='hdd' else 1)
            for entry,request in ((0x34f3,Request(IDENTIFY)),(0x3522,Request(SMART,lba=0xc24f00,feature=0xd0))):
                response=ata.execute(request)
                assert response.ok and len(response.data)==512 and sum(response.data)%256==0
                expected=bytearray(response.data)
                if entry==0x34f3:expected[510]=0xa5
                checksum=c((ctypes.c_uint8*511).from_buffer_copy(expected[:511]))
                assert checksum==(-sum(expected[:511]))&255
                expected[511]=checksum
                # Force a different last byte to demonstrate real original write.
                payload=bytearray(response.data);payload[511]=checksum^255
                bus=Bus([Region(0xd000,0xd1ff,'W01 Phase22B.2 candidate payload buffer')])
                bus.inject(tuple((0xd000+i,v) for i,v in enumerate(payload)))
                with CpuSession(m,entry,bus=bus) as cpu:
                    start=cpu.snapshot()
                    r=cpu.run(20000,breakpoints=(0x354a,))
                    assert r['stop']=='breakpoint' and cpu.pc==0x354a
                    reads=[t[2] for t in bus.trace if t[1]=='read']
                    writes=[(t[2],t[3]) for t in bus.trace if t[1]=='write']
                    assert reads==list(range(0xd000,0xd1ff))
                    assert writes==([(0xd1fe,0xa5)] if entry==0x34f3 else [])+[(0xd1ff,checksum)]
                    assert bytes(bus.values[a] for a in range(0xd000,0xd200))==expected
                    final=cpu.snapshot()
                    cpu.restore(start)
                    assert cpu.run(20000,breakpoints=(0x354a,))==r and cpu.snapshot()==final
                rows.append({'kind':kind,'capacity':capacity,'cache':cache,'trim':trim,'entry':entry,
                             'ata_opcode':request.opcode,'steps':r['steps'],'reads':511,'checksum':checksum,
                             'result_sha256':hashlib.sha256(expected).hexdigest(),'replay':True})
    return {'baseline_sha256':image.digest,'reference_blob':REFERENCE_BLOB,'bank':0,'window':1,
            'cases':len(rows),'total_instructions':sum(r['steps'] for r in rows),
            'results':rows,'hardware_validated':False,
            'scope':'virtual ATA data injected into original W1 checksum loops, not firmware-driven ATA or SMART transport'}

def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('image',type=Path);p.add_argument('--reference',type=Path,required=True)
    p.add_argument('--out',type=Path,required=True)
    a=p.parse_args(argv);r=compare(parse(read_source(a.image),BASELINE),a.reference)
    with a.out.open('x') as f:json.dump(r,f,indent=2,sort_keys=True);f.write('\n')
    print('PASS:',r['cases'],'cases;',r['total_instructions'],'original instructions excluding replay')
    return 0
if __name__=='__main__':raise SystemExit(main())
