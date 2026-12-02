"""Original completion producers and discriminators, then bounded local response.

The harness supplies register fixtures and calls original callbacks; the actual
peripheral-to-callback routing is unresolved. A separate hypothetical failure
callback is tested after a W2 trap, not claimed as actual recovery.
"""
import argparse
from dataclasses import replace
import ctypes as C
import subprocess
import tempfile
import hashlib
import itertools
import json
from pathlib import Path
from emulator.memory.spi import BASELINE,parse,read_source
from emulator.memory.code_map import CodeMap
from emulator.runner import CpuSession
from emulator.hardware.bus import Bus,Region
from emulator.storage.taskfile import F7,FD,capture,submit,decode
from emulator.storage.service_queue import RETURN,ring,enter
from emulator.storage.readback import readback,apply_payload
from emulator.storage.completion import F7_COMPLETION,FD_COMPLETION,token,produce,dispatch,response_prefix
from emulator.storage.ata import READ_DMA_EXT,IDENTIFY,SMART,good,bad,UNC,Request,WRITE_DMA_EXT,WRITE_DMA_FUA_EXT,FLUSH_EXT,SET_FEATURES
from emulator.tools.taskfile_probe import packet,setup,HIGH,PAYLOAD
from emulator.tools.event_probe import drive
from emulator.tools.queue_probe import POOL,ROUTES,COMMON,seed,init_cpu

def fixture_values(route,kind):
    if route==F7_COMPLETION:
        return {'pending':(1,1,0),'success':(0,1,0),'failure':(0,0,0)}[kind]
    return {'pending':(0,1,1,0),'success':(0,0,1,0),'failure':(0,0,0,0)}[kind]

REFERENCE_BLOB="9888749d0a22fc1b902566b7c05017f8a4a923c1"

def producer_matrix(code,reference):
    counts={'pending':0,'success':0,'failure':0,'instructions':0,'dispatch_steps':0}
    for route in (F7_COMPLETION,FD_COMPLETION):
        cases=set(itertools.product((0,1,255),repeat=len(route.registers)))
        nominal=fixture_values(route,'success')
        for i in range(len(nominal)):
            for v in range(256):
                x=list(nominal);x[i]=v;cases.add(tuple(x))
        for vals in sorted(cases):
            bus=Bus([Region(a,a,'explicit completion input',reset=v,write_mask=0) for a,v in zip(route.registers,vals)]+[Region(0xd200,0xd3ff,'packet')])
            bus.inject(((0xd20c,0x57),(0xd20b,0xa5)))
            with CpuSession(code,bus=bus,ie_map=(),service_queue=True,service_dispatch=True) as c:
                s=c.snapshot();ram=bytearray(s.iram)
                ram[route.token_offset:route.token_offset+2]=route.pending.to_bytes(2,'big')
                c.restore(replace(s,iram=bytes(ram)))
                initial=c.snapshot()
                t,n=produce(c,route)
                kind='pending' if t==route.pending else 'success' if t==route.success else 'failure'
                result=bad(UNC) if kind=='failure' else good() if kind=='success' else None
                assert reference(int(route==F7_COMPLETION),t)=={'pending':0,'failure':1,'success':2}[kind]
                pre=c.snapshot()
                if kind!='pending':
                    wrong=good() if kind=='failure' else bad(UNC)
                    for invalid in (wrong,None):
                        try:dispatch(c,route,0xd200,invalid)
                        except ValueError:pass
                        else:raise AssertionError('contradictory or missing status accepted')
                        assert c.snapshot()==pre
                target,m=dispatch(c,route,0xd200,result)
                final=c.snapshot()
                c.restore(initial)
                assert produce(c,route)==(t,n) and dispatch(c,route,0xd200,result)==(target,m) and c.snapshot()==final
                assert bus.values[0xd20b]==0xa5
                counts[kind]+=1;counts['instructions']+=n;counts['dispatch_steps']+=m
    return counts

def lifecycle(code,w2,route,base,nodes,port,op,mode,failure,length_words=240,*,finish_integrity=False,from_request=False,media_pair=None,request=None,reset_after=False):
    copy,response,node,scratch,off,pending,_=route
    if from_request and (base!=0xd400 or not finish_integrity):
        raise ValueError("bounded D400 request only")
    if (media_pair is None)!=(request is None) or type(reset_after) is not bool or (reset_after and request is None):
        raise ValueError('explicit media pair and command fixture required')
    if request is not None:
        if (not from_request or not isinstance(request,Request) or request.opcode!=op
            or op not in (WRITE_DMA_EXT,WRITE_DMA_FUA_EXT,FLUSH_EXT,SET_FEATURES,READ_DMA_EXT)
            or request.count!=1 or (mode!=2 if op==READ_DMA_EXT else mode!=0)
            or (mode==2 and length_words!=232) or (mode==0 and length_words!=0)):
            raise ValueError('unsupported explicit write lifecycle fixture')
    completion=F7_COMPLETION if copy==F7 else FD_COMPLETION
    regions=[Region(base,base+511,'service packet'),
             Region(response.status,response.fields+8,'taskfile response candidate'),
             Region(0xfc84,0xfc85,'transfer length'),
             Region(response.staging,response.staging+511,'payload staging'),
             Region(0xe788,0xe791,'event trailer fixture',write_mask=0),
             Region(0xe79a,0xe79b,'tag fixture',write_mask=0)]
    if finish_integrity:
        regions.extend((Region(0xe787,0xe787,'response active fixture'),Region(0xe798,0xe799,'response pending fixtures'),Region(0xe79d,0xe79d,'response state fixture',reset=1,write_mask=255 if from_request else 0)))
    if from_request:
        regions.extend((Region(0xe8d4,0xe8d7,'configuration fixture',write_mask=0),
                        Region(0xfcf7,0xfcf7,'gate trigger'),
                        Region(0xfcf8,0xfcf8,'gate status',write_mask=0),
                        Region(0xfcfc,0xfcfc,'gate status',write_mask=0),
                        Region(0xfd1b,0xfd1b,'entry gate',write_mask=0),
                        Region(0xfd11,0xfd11,'entry gate',reset=1,write_mask=0),
                        Region(0xf75b,0xf75b,'entry gate',reset=1,write_mask=0)))
    regions.extend(Region(a,a,'service scratch candidate') for a in scratch)
    regions.extend(Region(a,a,'completion candidate input',write_mask=0) for a in completion.registers)
    if copy==F7:regions.append(Region(0xf704,0xf705,'failure compare candidate',write_mask=0))
    regions.extend(Region(n,n+5,'queue node fixture') for n in POOL)
    bus=Bus(regions);seed(bus,nodes)
    p=bytearray(512);p[:32]=packet(op,0xc24f00 if op==SMART else HIGH if op==READ_DMA_EXT else 0,feature=0xd0 if op==SMART else 0)
    if request is not None:
        p[:32]=packet(op,request.lba,request.count,request.feature)
    p[12]=port+1;p[13]=mode;p[14]=16;p[15]=length_words;p[11]=0xa5
    p[508:]=b'\x11\x22\x33\x44'
    if from_request:
        from emulator.storage.integrity import host_crc_candidate
        p[9]=3 if copy==F7 else 2;p[10]=3
        p[508:]=host_crc_candidate(bytes(p[:508]))
    bus.inject(tuple((base+i,v) for i,v in enumerate(p))+tuple((0xe788+i,i*17) for i in range(10))+((0xe79a,0x5a),(0xe79b,0xa5)))
    if copy==F7:bus.inject(((0xf704,1),(0xf705,p[12])))
    with init_cpu(code,bus,nodes,ie_map=(),service_queue=True,service_dispatch=True,taskfile_latch=copy.sfr,service_readback=response.final_sfr,service_integrity=finish_integrity,service_gate=from_request,service_deferred=from_request) as cpu:
        s=cpu.snapshot();regs=bytearray(s.sfr);regs[0x16]=1;regs[0x1a]=2;regs[0x1b]=3
        if from_request:
            from emulator.storage.request_gate import gate,ENTRY,CONFIG
            ram=bytearray(s.iram);ram[0x18:0x1a]=CONFIG.to_bytes(2,'big')
            regs[0x7e]=1;regs[0x39]=1
            cpu.restore(replace(s,sfr=bytes(regs),iram=bytes(ram)));enter(cpu,ENTRY)
            g=gate(cpu,require_host_crc=True);assert g['kind']=='accepted'
            entry=0xa51c if copy==F7 else 0xa340
            deferred=0x6f4b if copy==F7 else 0x74dc
            enter(cpu,0x99a2,packet=base)
            for want in (entry,deferred):
                rr=cpu.run(512,breakpoints=(RETURN,))
                assert rr['stop']=='breakpoint' and cpu.state()['iram'][0x14:0x16]==want.to_bytes(2,'big'),rr
                enter(cpu,want)
            rr=cpu.run(512,breakpoints=(copy.entry,RETURN))
            assert rr['stop']=='breakpoint' and cpu.pc==copy.entry,rr
            assert bus.values[0xe787]==1 and bus.values[0xe799]==1
        else:
            cpu.restore(replace(s,sfr=bytes(regs)));enter(cpu,copy.entry,packet=base)
        t=capture(cpu,copy,base);r=cpu.run(512,breakpoints=(RETURN,))
        assert r['stop']=='breakpoint' and ring(cpu,POOL)==nodes[:1]+(node,)+nodes[1:]
        assert token(cpu,completion)==pending
        # Original pending callback and discriminator must not consume queue.
        bus.inject(tuple(zip(completion.registers,fixture_values(completion,'pending'))))
        assert produce(cpu,completion)[0]==pending
        assert dispatch(cpu,completion,base,None)[0]==RETURN
        assert ring(cpu,POOL)==nodes[:1]+(node,)+nodes[1:] and bus.values[base+11]==0xa5
        issued=cpu.snapshot()
        if request is not None:
            assert decode(t,data=request.data)==request
        e,a,b=setup(w2,media_pair)
        disk,other=(a,b) if port==0 else (b,a)
        with e.cpu:
            if request is None:
                disk.write(HIGH,PAYLOAD,fua=True)
                other.write(HIGH,bytes([0xa7])*512,fua=True)
            other_before=other.snapshot()
            if failure=='unc':disk.fail_next('read','uncorrectable')
            timing={'latency':None,'timeout':1} if failure=='timeout' else {'latency':1}
            serial=submit(e.scheduler,t,port,0,data=request.data if request is not None else b"",**timing)
            reports=drive(e,1)
            assert other.snapshot()==other_before
            if request is None:assert other.read(HIGH)==bytes([0xa7])*512
            if failure:
                result=next(c.result for c in e.scheduler.completions() if c.serial==serial)
                assert not result.ok and reports[-1]['reason']=='unmodeled-xdata'
                assert serial not in e.retired and cpu.snapshot()==issued
                if from_request:
                    assert bus.values[0xe799]==1 and bus.values[0xe787]==1
                    report={'route':copy.entry,'base':base,'port':port,'opcode':op,
                            'failure':failure,'actual_queue_retained':True,'w2_fault':reports[-1],
                            'local_status':bus.values[base+11],'response_generated':False}
                    if request is not None:
                        report|={'ata_status':result.status,'ata_error':result.error,'ata_detail':result.detail}
                    return report
                # Explicit alternate W1 callback, not a bypass of the W2 trap.
                w2_before=e.snapshot()
            else:
                assert reports[-1].get('event')=='irq-return'
                result=e.take(port,0,serial).result
                assert result.ok and len(result.data)==(0 if request is not None and op!=READ_DMA_EXT else 512)
                if reset_after:
                    before_reset=disk.snapshot()
                    e.scheduler.reset_port(port)
                    assert disk.snapshot()==before_reset and other.snapshot()==other_before
            def finish():
                # Explicit flag fixture, original producer writes marker.
                bus.inject(tuple(zip(completion.registers,fixture_values(completion,'failure' if failure else 'success'))))
                if not failure:
                    bus.inject(((response.status,result.status),)+tuple((response.fields+i,v) for i,v in enumerate(t.fields[2:])))
                mark,np=produce(cpu,completion)
                target,nd=dispatch(cpu,completion,base,result)
                nr=0
                if not failure:
                    assert target==response.entry and mark==completion.success
                    d,nr=readback(cpu,response,base)
                    if mode==2:assert apply_payload(cpu,response,base,d,result)==2*length_words
                else:
                    assert target==completion.failure_pc and mark==completion.failure
                rr=cpu.run(512,breakpoints=(COMMON,))
                assert rr['stop']=='breakpoint',rr
                assert ring(cpu,POOL)==nodes
                assert bus.values[scratch[-1]]==0 and bus.values[scratch[2]]==0
                assert bus.values[base+11]==(4 if failure else 0)
                if mode==2 and not failure:assert bytes(bus.values[base+32+i] for i in range(2*length_words))==result.data[32:32+2*length_words]
                pretrailer=bytes(bus.values[base+i] for i in range(508,512))
                if finish_integrity:
                    from emulator.storage.integrity import finalize
                    st=cpu.state()
                    sp=st['sfr'][1]
                    ret=int.from_bytes(st['iram'][sp-1:sp+1],'little')
                    assert sp==11 and ret==(0x74db if copy==F7 else 0x7781), (sp,hex(ret))
                    fr=finalize(cpu,base,crc_hypothesis=True,return_pc=ret,stack_pointer=sp)
                    tail=cpu.run(128,breakpoints=(RETURN,))
                    assert tail['stop']=='breakpoint' and cpu.state()['sfr'][1]==7,tail
                else:
                    fr=response_prefix(cpu,base)
                assert bus.values[base+11]==(4 if failure else 0)
                if from_request:
                    assert bus.values[0xe799]==0 and bus.values[0xe787]==0
                if finish_integrity:
                    from emulator.storage.integrity import host_crc_candidate
                    assert bytes(bus.values[base+i] for i in range(508,512))==host_crc_candidate(bytes(bus.values[base+i] for i in range(508)))
                else:
                    assert bytes(bus.values[base+i] for i in range(508,512))==pretrailer
                if mode==2 and not failure:
                    assert bytes(bus.values[base+32+i] for i in range(464))==result.data[32:496]
                    assert bytes(bus.values[base+i] for i in range(496,508))==bytes(i*17 for i in range(10))+bytes((0xa5,0x5a))
                return {'token':mark,'producer_steps':np,'dispatch_steps':nd,'readback_steps':nr,
                        'cleanup_steps':rr['steps'],'prefix_steps':fr['steps'],'local_status':bus.values[base+11],
                        'fault':fr.get('last'),'packet_sha256':hashlib.sha256(bytes(bus.values[base+i] for i in range(512))).hexdigest()}
            out=finish();final=cpu.snapshot();cpu.restore(issued)
            assert finish()==out and cpu.snapshot()==final
            if failure:
                assert e.snapshot()==w2_before
                cpu.restore(issued)
                assert ring(cpu,POOL)==nodes[:1]+(node,)+nodes[1:] and bus.values[base+11]==0xa5
        if request is not None:
            out|={'ata_status':result.status,'ata_error':result.error,'data_sha256':hashlib.sha256(result.data).hexdigest(),'virtual_reset_after_irq':reset_after}
        return out|{'route':copy.entry,'base':base,'port':port,'opcode':op,'mode':mode,
                    'length_words':length_words if mode==2 else 0,'trailer_overlap_bytes':max(0,2*length_words-464) if mode==2 else 0,
                    'failure':failure,'hypothetical_failure_callback':bool(failure),
                    'w2_fault':reports[-1] if failure else None,'actual_queue_retained':bool(failure)}

def compare(image,reference):
    if image.digest!=BASELINE:raise ValueError('baseline required')
    code=CodeMap.image_view(image,0,1)
    raw=reference.read_bytes()
    if hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()!=REFERENCE_BLOB:
        raise ValueError('W01 reference blob mismatch')
    with tempfile.TemporaryDirectory(prefix='orico-completion-') as tmp:
        src=Path(tmp)/'reference.c';src.write_bytes(raw)
        lib=Path(tmp)/'reference.so'
        subprocess.run(['gcc','-std=c11','-O2','-Wall','-Wextra','-Werror','-pedantic','-shared','-fPIC',str(src),'-o',str(lib)],check=True)
        fn=C.CDLL(str(lib)).jm_completion_kind
        fn.argtypes=[C.c_uint8,C.c_uint16];fn.restype=C.c_uint8
        matrix=producer_matrix(code,fn)
    rows=[]
    for bank,route,base,nodes,port in itertools.product((0,1),ROUTES,(0xd200,0xd400),((POOL[0],),(POOL[1],POOL[0])),(0,1)):
        w2=CodeMap.image_view(image,bank,2)
        for op,(mode,length) in itertools.product((IDENTIFY,SMART,READ_DMA_EXT),((0,0),(2,232),(2,240))):
            rows.append(lifecycle(code,w2,route,base,nodes,port,op,mode,None,length)|{'bank':bank})
        for failure in ('unc','timeout'):
            rows.append(lifecycle(code,w2,route,base,nodes,port,READ_DMA_EXT,0,failure)|{'bank':bank})
    return {'baseline_sha256':image.digest,'reference_blob':REFERENCE_BLOB,'producer_matrix':matrix,'cases':len(rows),
            'successes':sum(not r['failure'] for r in rows),
            'hypothetical_failure_callbacks':sum(bool(r['failure']) for r in rows),'rows':rows,
            'scope':'original W1 producer/discriminator/cleanup and trailer prefix, explicit flag and callback fixtures; W2 error remains trapped; no physical routing or CRC/host transmission',
            'hardware_validated':False}

def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('image',type=Path);p.add_argument('--out',type=Path,required=True);p.add_argument('--reference',type=Path,required=True)
    a=p.parse_args(argv);r=compare(parse(read_source(a.image),BASELINE),a.reference)
    with a.out.open('x') as f:json.dump(r,f,indent=2,sort_keys=True);f.write('\n')
    print('PASS:',{k:v for k,v in r.items() if k not in ('rows','scope','baseline_sha256')})
    return 0
if __name__=='__main__':raise SystemExit(main())
