"""Original main-loop service laboratory, with explicit peripheral events.

The original root and node pointers, queue selection, callback frames and
return path execute as firmware instructions. Receive and completion event
entries are still explicit host observations, not silicon IRQ routing.
"""
from dataclasses import replace
import hashlib
from emulator.hardware.bus import Bus,Region
from emulator.runner import CpuSession
from emulator.storage.main_loop import initialize,select,return_to_loop,LOOP,ROOT,SERVICE,ROOT_CALLBACK,SERVICE_CALLBACK,TASK_NODES
from emulator.storage.service_queue import enter,ring
from emulator.storage.request_gate import ENTRY,CONFIG,gate,host_packet_valid
from emulator.storage.integrity import finalize
from emulator.storage.taskfile import F7,capture,decode,submit
from emulator.storage.completion import F7_COMPLETION,FD_COMPLETION,token
from emulator.storage.readback import readback,apply_payload
from emulator.tools.persistent_service import packet_for,BASE,CALLBACK
from emulator.tools.queue_probe import ROUTES,COMMON
from emulator.tools.completion_probe import fixture_values
from emulator.tools.taskfile_probe import setup
from emulator.tools.event_probe import drive

def regions_for(route):
    copy,response,node,scratch,off,pending,_=route
    completion=F7_COMPLETION if copy==F7 else FD_COMPLETION
    regions=[Region(BASE,BASE+511,'service packet'),
             Region(response.status,response.fields+8,'taskfile response candidate'),
             Region(response.staging,response.staging+511,'payload staging'),
             Region(0xfc84,0xfc85,'transfer length'),
             Region(0xe787,0xe787,'response active fixture'),
             Region(0xe788,0xe791,'event trailer fixture',write_mask=0),
             Region(0xe798,0xe799,'pending fixtures'),
             Region(0xe79a,0xe79b,'tag fixture',write_mask=0),
             Region(0xe79c,0xe79d,'event/state fixture'),
             Region(0xea5b,0xea5b,'explicit dispatcher guard',write_mask=0),
             Region(CONFIG,CONFIG+3,'configuration fixture',write_mask=0),
             Region(0xfcf7,0xfcf7,'gate trigger'),
             Region(0xfcf8,0xfcf8,'gate status',write_mask=0),
             Region(0xfcfc,0xfcfc,'gate status',write_mask=0),
             Region(0xfd1b,0xfd1b,'entry gate',write_mask=0),
             Region(0xfd11,0xfd11,'entry gate',reset=1,write_mask=0),
             Region(0xf75b,0xf75b,'entry gate',reset=1,write_mask=0),
             Region(0xeb73,0xeb73,'pending fixture'),
             Region(0xfdfe,0xfdfe,'explicit task callback status',write_mask=0)]
    regions.extend(Region(a,a,'service scratch candidate') for a in scratch)
    regions.extend(Region(a,a,'completion candidate input',write_mask=0) for a in completion.registers)
    if copy==F7:regions.append(Region(0xf704,0xf705,'failure compare candidate',write_mask=0))
    regions.extend(Region(n,n+5,'original node fixture') for n in (ROOT,SERVICE,node))
    return regions

class MainLoopService:
    def __init__(self,code,w2,route,media_pair=None):
        if route not in ROUTES:raise ValueError('explicit service route required')
        self.route=route;copy,response,node,scratch,off,pending,_=route
        self.pool=(ROOT,SERVICE,node)
        self.stack_base=7;self.idle_nodes=(ROOT,);self.extra_callbacks=()
        self.completion=F7_COMPLETION if copy==F7 else FD_COMPLETION
        self.entry,self.deferred=(0xa51c,0x6f4b) if copy==F7 else (0xa340,0x74dc)
        self.bus=Bus(regions_for(route))
        self.bus.inject(tuple((0xe788+i,i*17) for i in range(10))+((0xe79a,0x5a),(0xe79b,0xa5)))
        self.cpu=CpuSession(code,bus=self.bus,ie_map=(),service_queue=True,service_dispatch=True,
                            taskfile_latch=copy.sfr,service_readback=response.final_sfr,
                            service_integrity=True,service_gate=True,service_deferred=True,service_event=True)
        try:
            initialize(self.cpu,node)
            self.lab,a,b=setup(w2,media_pair)
        except Exception:
            self.cpu.close();raise
        self.media=(a,b)
        s=self.cpu.snapshot();ram=bytearray(s.iram);regs=bytearray(s.sfr)
        ram[0x18:0x1a]=CONFIG.to_bytes(2,'big')
        regs[0x16]=1;regs[0x1a]=2;regs[0x1b]=3;regs[0x39]=1
        self.cpu.restore(replace(s,iram=bytes(ram),sfr=bytes(regs)))
        self.phase='idle';self.pending=None;self.commands=0;self.events=[]

    def close(self):
        self.cpu.close();self.lab.cpu.close()
    def __enter__(self):return self
    def __exit__(self,*args):self.close()
    def handler(self):return int.from_bytes(self.cpu.state()['iram'][0x14:0x16],'big')

    def observe_guard(self,value):
        if type(value) is not int or not 0<=value<=255 or self.phase not in ('idle','wait'):
            raise ValueError('invalid explicit guard observation')
        self.bus.inject(((0xea5b,value),));self.events.append(('guard',value))

    def _idle_ring(self):
        actual=ring(self.cpu,self.pool)
        return len(actual)==len(self.idle_nodes) and any(actual==self.idle_nodes[i:]+self.idle_nodes[:i] for i in range(len(self.idle_nodes)))

    def _return(self):
        return return_to_loop(self.cpu,stack_base=self.stack_base)

    def _event(self,pc):
        # Explicit external event entry from the original loop boundary.
        # Return frame is LOOP, so the real RET resumes original scheduling.
        if self.cpu.pc!=LOOP or self.cpu.state()['sfr'][1]!=self.stack_base:
            raise RuntimeError('external event requires loop boundary')
        st=self.cpu.snapshot();ram=bytearray(st.iram);regs=bytearray(st.sfr)
        ram[self.stack_base+1:self.stack_base+3]=LOOP.to_bytes(2,'little')
        regs[1]=self.stack_base+2
        self.cpu.restore(replace(st,pc=pc,iram=bytes(ram),sfr=bytes(regs)))
        self.events.append(('external-entry',pc))

    def _turn(self,stops=()):
        node,target=select(self.cpu,self.pool,stack_base=self.stack_base)
        self.events.append(('turn',node,target))
        if (node,target) not in ((ROOT,ROOT_CALLBACK),(SERVICE,SERVICE_CALLBACK),
                                 (self.route[2],TASK_NODES[self.route[2]]))+self.extra_callbacks:
            raise RuntimeError(f'unknown node callback {node:04x}/{target:04x}')
        r=self.cpu.run(512,breakpoints=(LOOP,*stops))
        if r['stop']!='breakpoint':raise RuntimeError(f'original callback stopped: {r}')
        if self.cpu.pc==LOOP and (r['last']['opcode']!=0x22 or self.cpu.state()['sfr'][1]!=self.stack_base):
            raise RuntimeError('bad original loop return')
        return node,target

    def issue(self,request,port,*,latency=1,timeout=100,raw=None):
        if self.phase!='idle':raise ValueError('session not idle')
        p=packet_for(request,self.route,port)
        if type(timeout) is not int or not 1<=timeout<=1000000 or (latency is not None and (type(latency) is not int or not 1<=latency<=1000000)):
            raise ValueError('invalid timing')
        if raw is not None:
            if not host_packet_valid(raw):return {'kind':'host-crc-rejected'}
            if raw!=p:raise ValueError('packet differs from request fixture')
        b=self.bus;c=self.cpu
        if c.pc!=LOOP or not self._idle_ring() or any(b.values[a] for a in (0xe787,0xe799,0xe79c)) or self.lab.inflight or self.lab.retired or self.lab.scheduler.completions():
            raise RuntimeError('original root not idle')
        self.phase='executing';self.pending=(request,port,latency,timeout,p)
        try:
            b.inject(tuple((BASE+i,v) for i,v in enumerate(p)))
            if self.route[0]==F7:b.inject(((0xf704,1),(0xf705,p[12])))
            st=c.snapshot();regs=bytearray(st.sfr);regs[0x7e]=1
            c.restore(replace(st,sfr=bytes(regs)))
            before=ring(c,self.pool)
            self._event(ENTRY)
            g=gate(c,require_host_crc=True)
            if g['kind']!='accepted':self.phase='faulted';return g
            # Actual A87E insertion and actual 6E53 RET, no skipped tail.
            if self._return()!=90 or ring(c,self.pool)!=before[:1]+(SERVICE,)+before[1:] or b.values[0xe79c]!=1 or self.handler()!=CALLBACK or b.values[0xeb73]!=1:
                raise RuntimeError('original receive registration mismatch')
            return self._run_pending()
        except Exception:
            self.phase='faulted';raise

    def poll(self,*,ready=False):
        if type(ready) is not bool or self.phase!='wait' or self.pending is None:
            raise ValueError('no pending request')
        if ready:
            a=0xc5 if self.route[0]==F7 else 0xc4
            if self.handler()!=self.entry:raise ValueError('no waiting entry')
            s=self.cpu.snapshot();regs=bytearray(s.sfr);old=regs[a-128];regs[a-128]=0
            self.cpu.restore(replace(s,sfr=bytes(regs)))
            self.events.append(('external-ready',a,old,0))
        self.phase='executing'
        try:return self._run_pending()
        except Exception:
            self.phase='faulted';raise

    def _run_pending(self):
        req,port,latency,timeout,p=self.pending
        copy,response,node,scratch,off,pending,_=self.route
        b=self.bus;c=self.cpu
        # The real ring determines the next callback. We only bound turns.
        for _ in range(12):
            marker=self.handler()
            n,t=self._turn((copy.entry,))
            if c.pc==copy.entry:break
            if n==SERVICE and self.handler()==marker:
                self.phase='wait'
                return {'kind':'wait','handler':marker,'guard':b.values[0xea5b]}
        else:raise RuntimeError('diagnostic turn budget')
        before=ring(c,self.pool)
        tf=capture(c,copy,BASE)
        if decode(tf,data=req.data)!=req:raise RuntimeError('taskfile mismatch')
        self._return()
        if ring(c,self.pool)!=before[:1]+(node,)+before[1:] or token(c,self.completion)!=pending or self.handler()!=self.completion.dispatcher:
            raise RuntimeError('actual task-node registration mismatch')
        issued=c.snapshot()
        serial=submit(self.lab.scheduler,tf,port,0,data=req.data,latency=latency,timeout=timeout)
        self.lab.advance(timeout if latency is None else min(latency,timeout))
        reports=drive(self.lab,1)
        result=next(x.result for x in self.lab.scheduler.completions() if x.serial==serial)
        if not result.ok or reports[-1].get('event')!='irq-return':
            if c.snapshot()!=issued:raise RuntimeError('pending W1 mutated during W2 fault')
            self.phase='faulted'
            return {'kind':'fault','serial':serial,'result':result,'fault':reports[-1]}
        result=self.lab.take(port,0,serial).result
        b.inject(tuple(zip(self.completion.registers,fixture_values(self.completion,'success'))))
        b.inject(((response.status,result.status),)+tuple((response.fields+i,v) for i,v in enumerate(tf.fields[2:])))
        # Actual callback producer, still externally triggered.
        self._event(self.completion.producer)
        self._return()
        if token(c,self.completion)!=self.completion.success:raise RuntimeError('completion marker mismatch')
        # ROOT -> actual task callback -> E792/ABF1 -> original discriminator.
        for _ in range(6):
            n,t=self._turn((response.entry,))
            if c.pc==response.entry:break
        else:raise RuntimeError('completion turn budget')
        d,_=readback(c,response,BASE)
        if p[13]==2:apply_payload(c,response,BASE,d,result)
        r=c.run(512,breakpoints=(COMMON,))
        if r['stop']!='breakpoint' or node in ring(c,self.pool) or b.values[BASE+11]!=0:
            raise RuntimeError(f'original cleanup stopped: {r}')
        st=c.state();sp=st['sfr'][1];ret=int.from_bytes(st['iram'][sp-1:sp+1],'little')
        if sp!=self.stack_base+4 or ret!=(0x74db if copy==F7 else 0x7781):
            raise RuntimeError('bad nested return')
        finalize(c,BASE,crc_hypothesis=True,return_pc=ret,stack_pointer=sp)
        self._return()
        packet_out=bytes(b.values[BASE+i] for i in range(512))
        if self.handler()!=CALLBACK or b.values[0xe799] or b.values[0xe787] or not host_packet_valid(packet_out):
            raise RuntimeError('original response mismatch')
        if p[13]==2 and packet_out[32:496]!=result.data[32:496]:
            raise RuntimeError('response payload mismatch')
        # Idle 99A2 calls AADD, removing E792 from the original ring.
        for _ in range(4):
            if self._idle_ring():break
            self._turn()
        if not self._idle_ring() or b.values[0xe79c] or c.pc!=LOOP:
            raise RuntimeError('original idle unregister mismatch')
        self.commands+=1;self.phase='idle';self.pending=None
        return {'kind':'local-response','serial':serial,'result':result,
                'packet_sha256':hashlib.sha256(packet_out).hexdigest(),
                'w1_tick':b.tick,'w2_tick':self.lab.cpu.bus.tick,'scheduler_tick':self.lab.scheduler.tick}
