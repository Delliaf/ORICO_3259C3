"""Original service readback vs W01 C, then real virtual ATA data transfer.

The host selects the response prefix and stages explicit status bytes. This
does NOT prove the completion token producer, bank switching or physical DMA.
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
from emulator.storage.taskfile import F7,FD,capture,submit
from emulator.storage.readback import F7_RESPONSE,FD_RESPONSE,readback,apply_payload
from emulator.storage.ata import IDENTIFY,SMART,READ_DMA_EXT,bad,no_link,UNC
from emulator.tools.taskfile_probe import packet,cpu_copy,setup,HIGH,PAYLOAD
from emulator.tools.event_probe import drive

REFERENCE_BLOB='9888749d0a22fc1b902566b7c05017f8a4a923c1'
ROUTES=((F7,F7_RESPONSE),(FD,FD_RESPONSE))

def prepare(code,route,base,p,status,fields,final,mode,*,strict=False):
    bus=Bus([Region(base,base+511,'explicit service response packet'),
             Region(route.status,route.status,'injected status',write_mask=0),
             Region(route.fields,route.fields+8,'injected taskfile fields',write_mask=0),
             Region(route.mode,route.mode,'injected transfer mode',reset=mode,write_mask=0),
             Region(0xfc84,0xfc85,'candidate transfer length'),
             Region(route.staging,route.staging+511,'explicit payload staging')])
    bus.inject(tuple((base+i,v) for i,v in enumerate(p))+((route.status,status),)+
               tuple((route.fields+i,v) for i,v in enumerate(fields[:9])))
    cpu=CpuSession(code,route.entry,bus=bus,service_readback=None if strict else route.final_sfr)
    s=cpu.snapshot()
    ram=bytearray(s.iram);ram[0x1a:0x1c]=base.to_bytes(2,'big')
    regs=bytearray(s.sfr);regs[route.final_sfr-128]=final
    cpu.restore(replace(s,iram=bytes(ram),sfr=bytes(regs)))
    return cpu

def packet_bytes(cpu,base):
    return bytes(cpu.bus.values[base+i] for i in range(512))

def continuation(code,route,base):
    addresses=(0xeb6f,0xeb29,0xf7ac) if route==F7 else (0xec26,0xec83,0xfda5)
    outcomes=[]
    for count in (0,2,3):
        p=packet(IDENTIFY)
        bus=Bus([Region(base,base+511,'packet'),
                 Region(route.xdata,route.xdata+10,'taskfile')]+
                [Region(a,a,'explicit continuation byte latch') for a in addresses[:count]])
        bus.inject(tuple((base+i,v) for i,v in enumerate(p)))
        with CpuSession(code,route.entry,bus=bus,taskfile_latch=route.sfr) as c:
            s=c.snapshot();ram=bytearray(s.iram);ram[0x1a:0x1c]=base.to_bytes(2,'big')
            c.restore(replace(s,iram=bytes(ram)));capture(c,route,base)
            start=c.snapshot();r=c.run(512)
            assert r['stop']=='trap'
            expected=(
                [(10,0x6ffa,0xeb6f),(25,0xa12f,0xf7ac),(27,0xa133,0xeaab)]
                if route==F7 else
                [(2,0x7581,0xec26),(17,0xa56b,0xfda5),(19,0xa56f,0x96)]
            )[len(outcomes)]
            assert (r['steps'],r['last']['pc'],r['last']['address'])==expected,r
            after=c.snapshot();c.restore(start);assert c.run(512)==r and c.snapshot()==after
            outcomes.append({'entry':route.entry,'base':base,'mapped_count':count,'steps':r['steps'],'fault':r['last']})
    return outcomes

def compare(image,reference):
    if image.digest!=BASELINE:raise ValueError('baseline required')
    source=reference.read_bytes()
    if hashlib.sha1(b'blob '+str(len(source)).encode()+b'\0'+source).hexdigest()!=REFERENCE_BLOB:
        raise ValueError('W01 reference blob mismatch')
    code=CodeMap.image_view(image,0,1)
    rng=random.Random(2206)
    strict=[];counts={};steps=0
    with tempfile.TemporaryDirectory(prefix='orico-readback-') as tmp:
        root=Path(tmp);src=root/'reference.c';src.write_bytes(source);lib=root/'reference.so'
        subprocess.run(['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-pedantic',
                        '-shared','-fPIC',str(src),'-o',str(lib)],check=True)
        ref=C.CDLL(str(lib)).jm_ata_readback
        ref.argtypes=[C.POINTER(C.c_uint8),C.POINTER(C.c_uint8),C.c_uint8,C.c_uint8];ref.restype=None
        for (_,route),base,mode,seed,length,index in itertools.product(ROUTES,(0xd200,0xd400),(0,1,2,3,255),range(4),(0,1,127,255),(0,1,255)):
            p=bytearray(rng.randrange(256) for _ in range(512));p[14]=index;p[15]=length
            fields=bytes(rng.randrange(256) for _ in range(10));status=rng.randrange(256);final=rng.randrange(256)
            expected=(C.c_uint8*512).from_buffer_copy(p)
            ref(expected,(C.c_uint8*10).from_buffer_copy(fields),status,final)
            with prepare(code,route,base,p,status,fields,final,mode) as cpu:
                start=cpu.snapshot();d,n=readback(cpu,route,base)
                assert packet_bytes(cpu,base)==bytes(expected)
                assert n==(200 if mode==2 else 146)
                after=cpu.snapshot();cpu.restore(start);assert readback(cpu,route,base)==(d,n) and cpu.snapshot()==after
                steps+=n;counts[str(mode)]=counts.get(str(mode),0)+1
        for (_,route),base in itertools.product(ROUTES,(0xd200,0xd400)):
            with prepare(code,route,base,bytes(512),0,bytes(10),0,0,strict=True) as cpu:
                r=cpu.run(512)
                assert r['stop']=='trap' and r['steps']==140 and r['last']['address']==route.final_sfr
                strict.append({'entry':route.entry,'base':base,'steps':r['steps'],'fault':r['last']})
    continuations=[o for (route,_),base in itertools.product(ROUTES,(0xd200,0xd400)) for o in continuation(code,route,base)]
    cases=[];rejects=0
    # Successful virtual ATA command, original W2 ISR, original W1 readback,
    # then explicit descriptor copy. Retain result until RETI before readback.
    for bank,(copy,route),base,port,op,(index,length) in itertools.product(
            (0,1),ROUTES,(0xd200,0xd400),(0,1),(IDENTIFY,SMART,READ_DMA_EXT),
            ((0,0),(0,240),(16,240),(255,1),(0,241),(255,2))):
        p=bytearray(512);p[:32]=packet(op,0xc24f00 if op==SMART else HIGH if op==READ_DMA_EXT else 0,feature=0xd0 if op==SMART else 0)
        p[14]=index;p[15]=length
        task=cpu_copy(code,copy,base,bytes(p[:32]),replay=True)
        e,a,b=setup(CodeMap.image_view(image,bank,2))
        with e.cpu:
            disk,other=(a,b) if port==0 else (b,a)
            disk.write(HIGH,PAYLOAD,fua=True)
            other.write(HIGH,bytes([0xa7])*512,fua=True)
            serial=submit(e.scheduler,task,port,0,latency=1)
            reports=drive(e,1)
            assert reports[-1].get('event')=='irq-return'
            result=e.take(port,0,serial).result
            assert result.ok and len(result.data)==512
            assert other.read(HIGH)==bytes([0xa7])*512
        # The taskfile readback status/fields are explicitly injected. Echo
        # chosen captured bytes, not a claim about returned ATA register layout.
        fields=task.fields[2:]+b'\0'
        with prepare(code,route,base,p,result.status,fields,0,2) as cpu:
            d,n=readback(cpu,route,base);before=cpu.snapshot()
            for failed in (bad(UNC,'uncorrectable'),no_link('timeout')):
                try:apply_payload(cpu,route,base,d,failed)
                except ValueError:pass
                else:raise AssertionError('failed ATA result copied')
                assert cpu.snapshot()==before
                rejects+=1
            ok=2*length<=480 and 2*(index+length)<=512
            if ok:
                assert apply_payload(cpu,route,base,d,result)==2*length
                expected=bytearray(p);expected[0x11]=result.status;expected[0x14:0x1d]=fields[:9];expected[0x1f]=0
                expected[32:32+2*length]=result.data[2*index:2*(index+length)]
                assert packet_bytes(cpu,base)==expected
                final=cpu.snapshot();cpu.restore(before)
                assert apply_payload(cpu,route,base,d,result)==2*length and cpu.snapshot()==final
            else:
                try:apply_payload(cpu,route,base,d,result)
                except ValueError:pass
                else:raise AssertionError('out-of-bounds descriptor applied')
                assert cpu.snapshot()==before
            cases.append({'bank':bank,'route':route.entry,'base':base,'port':port,'opcode':op,
                          'index':index,'length_words':length,'descriptor':d.__dict__,
                          'copy_applied':ok,'packet_sha256':hashlib.sha256(packet_bytes(cpu,base)).hexdigest()})
    return {'baseline_sha256':image.digest,'reference_blob':REFERENCE_BLOB,'w1_bank':0,'hardware_validated':False,
            'readback_cases':sum(counts.values()),'readback_steps':steps,'mode_counts':counts,
            'strict_stops':strict,'continuations':continuations,'payload_cases':len(cases),
            'payload_applied':sum(x['copy_applied'] for x in cases),'failed_result_rejections':rejects,
            'cases':cases,'scope':'bounded original W1 readback/descriptor setup, virtual ATA data and original W2 IRQ, explicit harness copy; not physical DMA or queue cleanup'}

def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('image',type=Path);p.add_argument('--reference',type=Path,required=True)
    p.add_argument('--out',type=Path,required=True)
    a=p.parse_args(argv);r=compare(parse(read_source(a.image),BASELINE),a.reference)
    with a.out.open('x') as f:json.dump(r,f,indent=2,sort_keys=True);f.write('\n')
    print('PASS:',{k:v for k,v in r.items() if isinstance(v,int)})
    return 0
if __name__=='__main__':raise SystemExit(main())
