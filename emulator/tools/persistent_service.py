"""Persistent bounded W1/W2 service laboratory.

One fixed explicit F7 or FD route per instance. Original callback tokens
select permitted next entries; the host still supplies the outer call frame
and status events. No silicon main loop, physical DMA, or USB is inferred.
"""
from dataclasses import replace
import hashlib
from emulator.hardware.bus import Bus,Region
from emulator.storage.taskfile import F7,capture,decode,submit
from emulator.storage.service_queue import RETURN,enter,ring
from emulator.storage.completion import F7_COMPLETION,FD_COMPLETION,produce,dispatch,token
from emulator.storage.request_gate import ENTRY,CONFIG,gate,host_packet_valid
from emulator.storage.integrity import finalize,host_crc_candidate
from emulator.storage.readback import readback,apply_payload
from emulator.storage.ata import Request,READ_DMA_EXT,WRITE_DMA_EXT,WRITE_DMA_FUA_EXT,FLUSH_EXT,SET_FEATURES,IDENTIFY,SMART
from emulator.tools.completion_probe import fixture_values
from emulator.tools.taskfile_probe import packet,setup
from emulator.tools.queue_probe import POOL,ROUTES,COMMON,seed,init_cpu
from emulator.tools.event_probe import drive

BASE=0xd400
CALLBACK=0x99a2
DISPATCHER=0xabf1
DISPATCH_GUARD=0xea5b
ALLOWED=(READ_DMA_EXT,WRITE_DMA_EXT,WRITE_DMA_FUA_EXT,FLUSH_EXT,SET_FEATURES,IDENTIFY,SMART)

def packet_for(request,route,port):
    if not isinstance(request,Request) or request.opcode not in ALLOWED or request.count!=1 or type(port) is not int or port not in (0,1) or route not in ROUTES:
        raise ValueError('unsupported explicit service request')
    if request.opcode in (WRITE_DMA_EXT,WRITE_DMA_FUA_EXT):
        if len(request.data)!=512:raise ValueError('one explicit outbound sector required')
    elif request.data:raise ValueError('unexpected outbound payload')
    p=bytearray(508);p[:32]=packet(request.opcode,request.lba,request.count,request.feature)
    p[9]=3 if route[0]==F7 else 2;p[10]=3;p[11]=0xa5;p[12]=port+1
    if request.opcode in (READ_DMA_EXT,IDENTIFY,SMART):
        p[13:16]=bytes((2,16,232))
    return bytes(p)+host_crc_candidate(bytes(p))

class PersistentService:
    def __init__(self,code,w2,route,media_pair=None,nodes=(POOL[0],)):
        if route not in ROUTES or nodes not in ((POOL[0],),(POOL[1],POOL[0])):
            raise ValueError('explicit route and initial ring required')
        self.route=route;self.nodes=nodes
        copy,response,node,scratch,off,pending,_=route
        self.completion=F7_COMPLETION if copy==F7 else FD_COMPLETION
        self.entry,self.deferred=(0xa51c,0x6f4b) if copy==F7 else (0xa340,0x74dc)
        regions=[Region(BASE,BASE+511,'service packet'),
                 Region(response.status,response.fields+8,'taskfile response candidate'),
                 Region(response.staging,response.staging+511,'payload staging'),
                 Region(0xfc84,0xfc85,'transfer length'),
                 Region(0xe787,0xe787,'response active fixture'),
                 Region(0xe788,0xe791,'event trailer fixture',write_mask=0),
                 Region(0xe798,0xe799,'pending fixtures'),
                 Region(0xe79a,0xe79b,'tag fixture',write_mask=0),
                 Region(0xe79d,0xe79d,'response state fixture'),
                 Region(DISPATCH_GUARD,DISPATCH_GUARD,'explicit dispatcher guard',write_mask=0),
                 Region(CONFIG,CONFIG+3,'configuration fixture',write_mask=0),
                 Region(0xfcf7,0xfcf7,'gate trigger'),
                 Region(0xfcf8,0xfcf8,'gate status',write_mask=0),
                 Region(0xfcfc,0xfcfc,'gate status',write_mask=0),
                 Region(0xfd1b,0xfd1b,'entry gate',write_mask=0),
                 Region(0xfd11,0xfd11,'entry gate',reset=1,write_mask=0),
                 Region(0xf75b,0xf75b,'entry gate',reset=1,write_mask=0)]
        regions.extend(Region(a,a,'service scratch candidate') for a in scratch)
        regions.extend(Region(a,a,'completion candidate input',write_mask=0) for a in self.completion.registers)
        if copy==F7:regions.append(Region(0xf704,0xf705,'failure compare candidate',write_mask=0))
        regions.extend(Region(n,n+5,'queue node fixture') for n in POOL)
        self.bus=Bus(regions);seed(self.bus,nodes)
        self.bus.inject(tuple((0xe788+i,i*17) for i in range(10))+((0xe79a,0x5a),(0xe79b,0xa5)))
        self.cpu=init_cpu(code,self.bus,nodes,ie_map=(),service_queue=True,service_dispatch=True,
                          taskfile_latch=copy.sfr,service_readback=response.final_sfr,
                          service_integrity=True,service_gate=True,service_deferred=True)
        try:
            self.lab,a,b=setup(w2,media_pair)
        except Exception:
            self.cpu.close();raise
        self.media=(a,b)
        s=self.cpu.snapshot();ram=bytearray(s.iram);regs=bytearray(s.sfr)
        ram[0x18:0x1a]=CONFIG.to_bytes(2,'big');ram[0x14:0x16]=CALLBACK.to_bytes(2,'big')
        regs[0x16]=1;regs[0x1a]=2;regs[0x1b]=3;regs[0x39]=1
        self.cpu.restore(replace(s,pc=RETURN,iram=bytes(ram),sfr=bytes(regs)))
        self.phase='idle';self.commands=0;self.events=[];self.pending=None

    def close(self):
        self.cpu.close();self.lab.cpu.close()
    def __enter__(self):return self
    def __exit__(self,*args):self.close()

    def handler(self):
        return int.from_bytes(self.cpu.state()['iram'][0x14:0x16],'big')

    def _invoke(self,allowed,*,packet_base=None):
        pc=self.handler()
        if pc not in allowed:
            raise RuntimeError(f'unmodeled original callback {pc:04x}')
        # Execute the original computed jump; only the outer frame is synthetic.
        n=len(self.bus.trace)
        enter(self.cpu,DISPATCHER,packet=packet_base)
        r=self.cpu.run(16,breakpoints=(RETURN,pc))
        trace=self.bus.trace[n:]
        if len(trace)!=1 or trace[0][1:]!=('read',DISPATCH_GUARD,self.bus.values[DISPATCH_GUARD],'ok'):
            raise RuntimeError('unexpected original dispatcher bus effect')
        if self.bus.values[DISPATCH_GUARD]:
            if r['stop']!='breakpoint' or self.cpu.pc!=RETURN or r['steps']!=4 or r['last']['pc']!=0xabff:
                raise RuntimeError(f'dispatch guard mismatch: {r}')
            self.events.append(('dispatch-inhibited',pc,self.cpu.bus.tick))
            return False
        if r['stop']!='breakpoint' or self.cpu.pc!=pc or r['steps']!=7 or r['last']['pc']!=0xabfe:
            raise RuntimeError(f'computed dispatch mismatch: {r}')
        self.events.append(('callback',pc,self.cpu.bus.tick))
        return True

    def observe_dispatch_guard(self,value):
        if type(value) is not int or not 0<=value<=255 or self.phase not in ('idle','dispatch-wait','entry-wait'):
            raise ValueError('explicit dispatcher guard observation requires idle or waiting session')
        self.bus.inject(((DISPATCH_GUARD,value),))
        self.events.append(('external-dispatch-guard',value,self.bus.tick))

    def issue(self,request,port,*,latency=1,timeout=100,raw=None):
        if self.phase!='idle':raise ValueError('session not idle; pending diagnostic retained')
        p=packet_for(request,self.route,port)
        if type(timeout) is not int or not 1<=timeout<=1000000 or (latency is not None and (type(latency) is not int or not 1<=latency<=1000000)):
            raise ValueError('bounded positive timing required')
        if raw is not None:
            if type(raw) is not bytes or len(raw)!=512:raise ValueError('invalid packet')
            if not host_packet_valid(raw):return {'kind':'host-crc-rejected'}
            if raw!=p:raise ValueError('packet differs from bounded request fixture')
        if self.handler()!=CALLBACK or ring(self.cpu,POOL)!=self.nodes or self.bus.values[0xe787] or self.bus.values[0xe799] or self.lab.inflight or self.lab.retired or self.lab.scheduler.completions():
            raise RuntimeError('unexpected persistent idle state')
        copy,response,node,scratch,off,pending,_=self.route
        b=self.bus;c=self.cpu
        # A new receive event supplies packet and FE readiness, not a reset.
        # FE aliases the response pointer latch, so its physical producer is
        # unknown. Only this explicitly supplied observation is changed.
        self.phase='executing'
        b.inject(tuple((BASE+i,v) for i,v in enumerate(p)))
        if copy==F7:b.inject(((0xf704,1),(0xf705,p[12])))
        s=c.snapshot();regs=bytearray(s.sfr);regs[0x7e]=1
        c.restore(replace(s,sfr=bytes(regs)))
        enter(c,ENTRY);g=gate(c,require_host_crc=True)
        if g['kind']!='accepted':
            self.phase='faulted';return g
        self.pending=(request,port,latency,timeout,p)
        try:return self._start_pending()
        except Exception:
            self.phase='faulted';raise

    def _start_pending(self):
        if not self._invoke((CALLBACK,),packet_base=BASE):
            self.phase='dispatch-wait'
            return {'kind':'dispatch-wait','handler':CALLBACK}
        r=self.cpu.run(512,breakpoints=(RETURN,))
        if r['stop']!='breakpoint':raise RuntimeError(f'dispatch stopped: {r}')
        return self._continue_entry()

    def poll(self,*,ready_observation=False):
        if type(ready_observation) is not bool or self.phase not in ('dispatch-wait','entry-wait') or self.pending is None:
            raise ValueError('no pending entry callback')
        if ready_observation and self.phase!='entry-wait':
            raise ValueError('readiness observation requires a waiting entry')
        try:
            if self.phase=='dispatch-wait':return self._start_pending()
            return self._continue_entry(ready_observation=ready_observation)
        except Exception:
            self.phase='faulted';raise

    def _continue_entry(self,*,ready_observation=False):
        request,port,latency,timeout,p=self.pending
        copy,response,node,scratch,off,pending,_=self.route
        b=self.bus;c=self.cpu
        if ready_observation:
            a=0xc5 if copy==F7 else 0xc4
            st=c.snapshot();regs=bytearray(st.sfr);old=regs[a-128];regs[a-128]=0
            c.restore(replace(st,sfr=bytes(regs)))
            self.events.append(('external-ready',a,old,0,b.tick))
        self.phase='executing'
        if not self._invoke((self.entry,)):
            self.phase='entry-wait'
            return {'kind':'entry-dispatch-wait','handler':self.entry}
        r=c.run(512,breakpoints=(RETURN,))
        if r['stop']!='breakpoint':raise RuntimeError(f'entry stopped: {r}')
        if self.handler()==self.entry:
            if ring(c,POOL)!=self.nodes or b.values[BASE+11]!=0xa5 or not b.values[0xe787] or not b.values[0xe799]:
                raise RuntimeError('invalid waiting entry state')
            self.phase='entry-wait'
            return {'kind':'entry-wait','handler':self.entry,'busy_latch':0xc5 if copy==F7 else 0xc4}
        if not self._invoke((self.deferred,)):
            raise RuntimeError('unexpected deferred dispatch inhibition')
        r=c.run(512,breakpoints=(copy.entry,RETURN))
        if r['stop']!='breakpoint' or c.pc!=copy.entry:raise RuntimeError(f'deferred stopped: {r}')
        t=capture(c,copy,BASE)
        if decode(t,data=request.data)!=request:raise RuntimeError('captured taskfile mismatch')
        r=c.run(512,breakpoints=(RETURN,))
        if r['stop']!='breakpoint' or ring(c,POOL)!=self.nodes[:1]+(node,)+self.nodes[1:] or token(c,self.completion)!=pending:
            raise RuntimeError(f'queue insertion stopped: {r}')
        b.inject(tuple(zip(self.completion.registers,fixture_values(self.completion,'pending'))))
        produce(c,self.completion);dispatch(c,self.completion,BASE,None)
        issued=c.snapshot()
        serial=submit(self.lab.scheduler,t,port,0,data=request.data,latency=latency,timeout=timeout)
        # Advance only the explicit abstract device clock until completion.
        # Do not execute unrelated W2 foreground instructions at the fixture
        # interrupted PC while no interrupt is pending.
        self.lab.advance(timeout if latency is None else min(latency,timeout))
        reports=drive(self.lab,1)
        result=next(x.result for x in self.lab.scheduler.completions() if x.serial==serial)
        if not result.ok or reports[-1].get('event')!='irq-return':
            if c.snapshot()!=issued:raise RuntimeError('pending W1 mutated during W2 fault')
            self.phase='faulted'
            return {'kind':'fault','serial':serial,'result':result,'fault':reports[-1]}
        result=self.lab.take(port,0,serial).result
        b.inject(tuple(zip(self.completion.registers,fixture_values(self.completion,'success'))))
        b.inject(((response.status,result.status),)+tuple((response.fields+i,v) for i,v in enumerate(t.fields[2:])))
        produce(c,self.completion);target,_=dispatch(c,self.completion,BASE,result)
        if target!=response.entry:raise RuntimeError('unexpected success callback')
        d,_=readback(c,response,BASE)
        if p[13]==2:apply_payload(c,response,BASE,d,result)
        r=c.run(512,breakpoints=(COMMON,))
        if r['stop']!='breakpoint' or ring(c,POOL)!=self.nodes or b.values[BASE+11]!=0:
            raise RuntimeError(f'cleanup stopped: {r}')
        st=c.state();sp=st['sfr'][1];ret=int.from_bytes(st['iram'][sp-1:sp+1],'little')
        if sp!=11 or ret!=(0x74db if copy==F7 else 0x7781):
            raise RuntimeError('unexpected nested frame')
        finalize(c,BASE,crc_hypothesis=True,return_pc=ret,stack_pointer=sp)
        tail=c.run(128,breakpoints=(RETURN,))
        packet_out=bytes(b.values[BASE+i] for i in range(512))
        if tail['stop']!='breakpoint' or c.state()['sfr'][1]!=7 or self.handler()!=CALLBACK or b.values[0xe799] or b.values[0xe787] or not host_packet_valid(packet_out):
            raise RuntimeError('response did not return to idle')
        if p[13]==2 and packet_out[32:496]!=result.data[32:496]:
            raise RuntimeError('response data mismatch')
        self.commands+=1;self.phase='idle';self.pending=None
        return {'kind':'local-response','serial':serial,'result':result,
                'packet_sha256':hashlib.sha256(packet_out).hexdigest(),
                'w1_tick':b.tick,'w2_tick':self.lab.cpu.bus.tick,
                'scheduler_tick':self.lab.scheduler.tick}
