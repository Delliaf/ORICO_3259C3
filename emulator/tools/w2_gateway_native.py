"""Original W2 C746 gateway -> native D2DB callback installation.

Three bounded regions: direct C746 with explicit branch observations;
actual original DADF produces both XDATA7E20=5A and IRAM68/69=C746;
and original 7702 bit72 gate reaches DADF then C746, where an explicit
status input at XDATA000F may let original 714E clear bit72 itself.
Later original 7CCF scheduler slices are manually selected, NOT entered
from an independently verified hardware interrupt or ordinary reset.
The real CPU executes all original branches, writes, nested dispatcher
and optional DF58 return. All MMIO operations are site- and value-scoped.
Physical status/clock/IRQ meanings are not inferred.
"""
import argparse
from dataclasses import dataclass,replace
import itertools,json
from pathlib import Path
from emulator.hardware.bus import Bus,BusState,BusFault,Region
from emulator.memory.spi import parse
from emulator.memory.code_map import CodeMap
from emulator.runner import CpuSession
from emulator.tools.w2_bab8 import BASELINE,verify_baseline,digest
from emulator.tools.w2_callback_chain import ACCESS,CHAIN,DISPATCH,RETURN,JUMP,NESTED_SETTER,NESTED_RET

ENTRY=0xc746
GATEWAY_READ=0xc749
GATEWAY_BRANCH=0xc74a
GATEWAY_BIT=0xc75a
WRITER=0xc75d
GATEWAY_FALLBACK_WRITE=0xc752
NESTED_START=0xde40
READ_SITE=(GATEWAY_READ,'r',0x7e20)
WRITE_SITE=(GATEWAY_FALLBACK_WRITE,'w',0x346c,1)
VALID=ACCESS|frozenset(((*READ_SITE,0),(*READ_SITE,1),WRITE_SITE))
FRONTIERS={('read0',0):(0xcd45,0x17,False),('read0',1):(0xcd45,0x17,False),
           ('blocked',0):(0x712f,0x0f,False),('blocked',1):(0x712f,0x0f,False)}
SOURCE_PREFIX=bytes.fromhex('90 7e 20 e0 70 0e')
PRODUCER_ENTRY=0xdadf
PRODUCER_WRITE=0xdae4
PRODUCER_CODE=bytes.fromhex('90 7e 20 74 5a f0 75 68 c7 75 69 46 22')
PRODUCED_ACCESS=ACCESS|frozenset(((PRODUCER_WRITE,'w',0x7e20,0x5a),
                                  (GATEWAY_READ,'r',0x7e20,0x5a)))
TRIGGER=0x7702
TRIGGER_JUMP=0x7705
TRIGGER_PREFIX=bytes.fromhex('30 72 03 02 da df')
STATUS_READS=(0x712f,0x7147,0x7158)
STATUS_ACK_WRITE=0x714d
STATUS_CLEAR_BIT=0x714e
def transition_allowed(status):
    if type(status) is not int or status not in (0,1):raise ValueError('explicit status 0 or 1 required')
    source=frozenset((pc,'r',0x000f,status) for pc in STATUS_READS[:2])
    if status==0:
        source|=frozenset(((STATUS_READS[2],'r',0x000f,0),))
    else:
        source|=frozenset(((STATUS_ACK_WRITE,'w',0x000f,1),))
    return source


@dataclass(frozen=True)
class GatewayState(BusState):
    sites:tuple

class GatewayBus(Bus):
    def __init__(self,read_value,signal,*,produced=False,transition_status=None):
        if type(produced) is not bool:raise ValueError('explicit producer state required')
        if transition_status is not None and (not produced or type(transition_status) is not int or transition_status not in (0,1)):
            raise ValueError('transition status requires original producer and explicit byte 0 or 1')
        if type(read_value) is not int or read_value not in (0,1):raise ValueError('explicit initial 7E20 byte 0 or1 required')
        if produced and read_value!=0:raise ValueError('produced mode begins with zero before original write')
        if type(signal) is not int or signal not in (0,1):raise ValueError('explicit BB2E byte 0 or2 required')
        self.read_value=read_value
        self.produced=produced
        self.allowed=PRODUCED_ACCESS|transition_allowed(transition_status) if transition_status is not None else (PRODUCED_ACCESS if produced else VALID)
        self.transition_status=transition_status
        regions=(Region(0,0,'BB2E explicit software observation',reset=signal*2,write_mask=0),
                          Region(0x346c,0x346c,'C752 exact original write 01',readable=False),
                          Region(0x7071,0x7071,'DD34/DDD2 exact original writes',reset=0x55,readable=False),
                          Region(0x7203,0x7203,'BB37 exact original write80',reset=0x55,readable=False),
                          Region(0x7e20,0x7e20,'DADF original source / C749 read',reset=read_value,write_mask=255 if produced else 0))
        if transition_status is not None:
            regions+=(Region(0x000f,0x000f,'explicit reviewed 712F/7147 original status observation',reset=transition_status),)
        super().__init__(regions)
        self.profile=digest((self.profile,sorted(self.allowed),'w2-gateway-native-v3'))
        self.sites=[];self._pc=None

    def _checked(self,op,address,value):
        if self._pc is None or (self._pc,op,address,value) not in self.allowed:
            raise BusFault('unknown original access site, address or value')
        self.sites.append((self._pc,op,address,value))

    def read(self,address):
        value=self.values.get(address)
        self._checked('r',address,value)
        return super().read(address)

    def write(self,address,value):
        self._checked('w',address,value)
        return super().write(address,value)

    def inject(self,values):raise ValueError('unrequested event injection is forbidden')
    def schedule(self,tick,address,value):raise ValueError('unrequested event schedule is forbidden')

    def step(self,cpu):
        if cpu.bus is not self or self._pc is not None:raise ValueError('exclusive matching CPU required')
        self._pc=cpu.pc
        try:step=cpu.step()
        finally:self._pc=None
        if step['reason']=='ok':self.advance()
        return step

    def snapshot(self):
        return GatewayState(**vars(super().snapshot()),sites=tuple(self.sites))

    def validate(self,state):
        super().validate(state)
        if not isinstance(state,GatewayState) or state.pending or state.serial or type(state.sites) is not tuple or len(state.trace)!=len(state.sites):
            raise ValueError('gateway snapshot trace shape')
        values={a:r.reset for a,r in self.rules.items()}
        prior=-1
        for site,(tick,operation,address,value,outcome) in zip(state.sites,state.trace):
            if type(site) is not tuple or site not in self.allowed or type(tick) is not int or not prior<=tick<=state.tick:
                raise ValueError('unqualified historical gateway site')
            prior=tick
            pc,op,a,v=site
            if (address,operation,value,outcome)!=(a,'read' if op=='r' else 'write',v,'ok'):
                raise ValueError('gateway trace mismatch')
            if op=='r':
                if values[a]!=v:raise ValueError('gateway read source mismatch')
            else:values[a]=v
        if values!=dict(state.values):raise ValueError('gateway overlay/trace mismatch')

    def restore(self,state):
        self.validate(state)
        super().restore(state)
        self.sites=list(state.sites)

def run_case(im,bank,read_value,bit72,regbank,mode,signal,nested,initial):
    code=im.code(bank,2)
    if code[ENTRY:ENTRY+6]!=SOURCE_PREFIX or code[WRITER:WRITER+6]!=bytes.fromhex('75 68 d2 75 69 db'):
        raise AssertionError('original gateway code mismatch')
    if nested and (code[NESTED_START:NESTED_START+9]!=NESTED_SETTER or code[NESTED_RET]!=0x22):
        raise AssertionError('original nested setter mismatch')
    bus=GatewayBus(read_value,signal)
    with CpuSession(CodeMap.image_view(im,bank,2),NESTED_START if nested else ENTRY,
                    bus=bus,ie_map=(),startup_latches='w2-reconnect') as cpu:
        state=cpu.snapshot();i=bytearray(state.iram);r=bytearray(state.sfr)
        i[0x70:0x72]=bytes((0xff,0xff))
        i[0x20]=mode
        i[0x2e]=(i[0x2e]&~4)|(bit72<<2)
        i[0x68:0x6a]=bytes((0,0)) if initial==0 else bytes((0xde,0xad))
        if nested:i[0x21]|=0x10
        r[1]=0x71;r[0x18]=0x52;r[0x50]=regbank*8
        cpu.restore(replace(state,iram=bytes(i),sfr=bytes(r)))
        def setup():
            if nested:
                pcs=[]
                for _ in range(4):
                    f=bus.step(cpu)
                    assert f['reason']=='ok'
                    pcs.append(f['pc'])
                assert pcs==[0xde40,0xde42,0xde45,0xde48] and cpu.pc==0xffff
                assert cpu.state()['sfr'][1]==0x6f
                assert cpu.state()['iram'][0x58:0x5a]==bytes((0xdf,0x58))
                assert cpu.state()['iram'][0x21]&0x10==0
                state=cpu.snapshot();i=bytearray(state.iram);r=bytearray(state.sfr)
                i[0x70:0x72]=bytes((0xff,0xff));r[1]=0x71
                cpu.restore(replace(state,iram=bytes(i),sfr=bytes(r),pc=ENTRY))
        def gateway():
            count=tx=0;pcs=[]
            for _ in range(40):
                if cpu.pc==0xffff:return {'result':'writer','steps':count,'uart':tx,'pcs':tuple(pcs)}
                if cpu.pc==0xdcd9:
                    state=cpu.snapshot();r=bytearray(state.sfr);r[0x18]|=2
                    cpu.restore(replace(state,sfr=bytes(r)))
                    tx+=1
                f=bus.step(cpu)
                if f['reason']!='ok':
                    return {'result':'trap','steps':count,'fault':(f['pc'],f['address'],f['write'],f['reason']),'pcs':tuple(pcs)}
                count+=1;pcs.append(f['pc'])
            raise AssertionError('gateway exceeded bounded instruction budget')
        def dispatch(target,budget=100):
            state=cpu.snapshot();assert state.sfr[1]==0x6f
            cpu.restore(replace(state,pc=DISPATCH))
            jumps=[];pcs=[]
            for _ in range(budget):
                if cpu.pc==target:return {'jumps':tuple(jumps),'pcs':tuple(pcs)}
                if cpu.pc==0xdcd9:
                    state=cpu.snapshot();r=bytearray(state.sfr);r[0x18]|=2
                    cpu.restore(replace(state,sfr=bytes(r)))
                f=bus.step(cpu)
                if f['reason']!='ok':raise AssertionError(('unqualified dispatch',f))
                pcs.append(f['pc'])
                if f['pc']==JUMP:
                    assert f['opcode']==0x73
                    jumps.append(cpu.pc)
            raise AssertionError('dispatch budget')

        entry=cpu.snapshot()
        def execute():
            setup()
            result=gateway()
            want_site=[(GATEWAY_READ,'r',0x7e20,read_value)]
            if read_value==0:
                expected_steps=11 if mode else 12
                assert result['result']=='trap' and result['steps']==expected_steps,(read_value,bit72,regbank,mode,signal,nested,initial,result,tuple(bus.sites))
                expected_fault=(0xd4f5,0x346c,False) if mode else FRONTIERS[('read0',bit72)]
                assert result['fault']==(*expected_fault,'unmodeled-xdata')
                want_site.append(WRITE_SITE)
            elif bit72:
                expected_steps=7 if mode else 8
                expected_fault=(0x70aa,0x5008,False) if mode else FRONTIERS[('blocked',bit72)]
                assert result['result']=='trap' and result['steps']==expected_steps,(read_value,bit72,regbank,mode,signal,nested,initial,result,tuple(bus.sites))
                assert result['fault']==(*expected_fault,'unmodeled-xdata')
            else:
                assert result['result']=='writer' and result['steps']==13 and result['uart']==1
                assert tuple(result['pcs'])==(ENTRY,GATEWAY_READ,GATEWAY_BRANCH,GATEWAY_BIT,
                                              WRITER,WRITER+3,WRITER+6,0xc765,0xdcd9,0xdcdb,
                                              0xdcde,0xdce1,0xdce3),result['pcs']
                assert cpu.state()['iram'][0x68:0x6a]==bytes((0xd2,0xdb))
                assert cpu.state()['sfr'][1]==0x6f
                first=dispatch(RETURN)
                assert first['jumps']==(CHAIN[0],)
                assert cpu.state()['iram'][0x68:0x6a]==bytes((0xbb,0x21))
                second=dispatch(RETURN)
                assert second['jumps']==(CHAIN[1],)
                assert cpu.state()['iram'][0x68:0x6a]==bytes((0x6a,0x76))
                if mode==0:
                    want_site.extend(((0xbb2e,'r',0,signal*2),))
                    if not signal:want_site.append((0xbb37,'w',0x7203,0x80))
                    want_site.append((0xdd34,'w',0x7071,2))
                else:want_site.append((0xddd2,'w',0x7071,0))
                # Enter third callback only with actual DE40 producer.
                third=dispatch(0x6a83 if nested else 0x6a76,budget=32)
                assert third['jumps']==((CHAIN[2],NESTED_RET) if nested else (CHAIN[2],))
                if nested:
                    assert cpu.state()['iram'][0x56:0x58]==bytes((0xdf,0x58))
                    assert third['pcs'][-1]==NESTED_RET
                assert cpu.state()['iram'][0x68:0x6a]==bytes((0x6a,0x76))
                result.update(first_steps=len(first['pcs']),second_steps=len(second['pcs']),
                              third_steps=len(third['pcs']),nested_return=int(nested))
            if read_value==0 or bit72:
                assert cpu.state()['iram'][0x68:0x6a] in (bytes((0,0)),bytes((0xde,0xad)))
                assert cpu.state()['sfr'][1]>0
                result.update(first_steps=0,second_steps=0,third_steps=0,nested_return=0)
            assert tuple(bus.sites)==tuple(want_site),(bus.sites,want_site)
            return {k:v for k,v in result.items() if k!='pcs'}
        result=execute();end=(cpu.snapshot(),bus.snapshot())
        cpu.restore(entry);bus.restore(entry.bus)
        assert result==execute()
        assert (cpu.snapshot(),bus.snapshot())==end
        return {'bank':bank,'read':read_value,'bit72':bit72,'regbank':regbank,
                'mode':mode,'signal':signal,'nested':nested,'initial':initial,
                'result':result,'replay':True}

def produced_case(im,bank,bit72,regbank,mode,signal,nested,initial):
    """Exact original DADF write causes C746 read/branch, not fixture-seeded."""
    code=im.code(bank,2)
    if code[PRODUCER_ENTRY:PRODUCER_ENTRY+len(PRODUCER_CODE)]!=PRODUCER_CODE or code[ENTRY:ENTRY+6]!=SOURCE_PREFIX:
        raise AssertionError('original producer/gateway CODE mismatch')
    if nested and (code[NESTED_START:NESTED_START+9]!=NESTED_SETTER or code[NESTED_RET]!=0x22):
        raise AssertionError('nested original CODE mismatch')
    bus=GatewayBus(0,signal,produced=True)
    with CpuSession(CodeMap.image_view(im,bank,2),NESTED_START if nested else PRODUCER_ENTRY,
                    bus=bus,ie_map=(),startup_latches='w2-reconnect') as cpu:
        state=cpu.snapshot();i=bytearray(state.iram);r=bytearray(state.sfr)
        i[0x70:0x72]=bytes((0xff,0xff))
        i[0x20]=mode
        i[0x2e]=(i[0x2e]&~4)|(bit72<<2)
        i[0x68:0x6a]=bytes((0,0)) if initial==0 else bytes((0xde,0xad))
        if nested:i[0x21]|=0x10
        r[1]=0x71;r[0x18]=0x52;r[0x50]=regbank*8
        cpu.restore(replace(state,iram=bytes(i),sfr=bytes(r)))
        initial_state=cpu.snapshot()
        def execute():
            if nested:
                pcs=[]
                for _ in range(4):
                    f=bus.step(cpu)
                    assert f['reason']=='ok'
                    pcs.append(f['pc'])
                assert pcs==[0xde40,0xde42,0xde45,0xde48] and cpu.pc==0xffff
                assert cpu.state()['sfr'][1]==0x6f
                assert cpu.state()['iram'][0x58:0x5a]==bytes((0xdf,0x58))
                st=cpu.snapshot();i=bytearray(st.iram);r=bytearray(st.sfr)
                i[0x70:0x72]=bytes((0xff,0xff));r[1]=0x71
                cpu.restore(replace(st,pc=PRODUCER_ENTRY,iram=bytes(i),sfr=bytes(r)))
            # DADF itself is original, including MOVX write=5A at DAE4.
            visited=[]
            while cpu.pc!=0xffff:
                f=bus.step(cpu)
                assert f['reason']=='ok',f
                visited.append(f['pc'])
                assert len(visited)<9
            assert visited==[0xdadf,0xdae2,0xdae4,0xdae5,0xdae8,0xdaeb]
            assert cpu.state()['iram'][0x68:0x6a]==ENTRY.to_bytes(2,'big')
            assert bus.values[0x7e20]==0x5a and cpu.state()['sfr'][1]==0x6f
            assert tuple(bus.sites)==((PRODUCER_WRITE,'w',0x7e20,0x5a),)
            summary={'producer_steps':len(visited),'source_value':bus.values[0x7e20]}
            # Only original scheduler entry is manually selected. It
            # selects original C746 because DADF installed that pointer.
            def dispatch(stop,budget=100):
                st=cpu.snapshot()
                assert st.sfr[1]==0x6f
                cpu.restore(replace(st,pc=DISPATCH))
                pcs=[];jumps=[];uart=0
                for _ in range(budget):
                    if cpu.pc==stop:return ('return',None,tuple(pcs),tuple(jumps),uart)
                    if cpu.pc==0xdcd9:
                        st=cpu.snapshot();r=bytearray(st.sfr);r[0x18]|=2
                        cpu.restore(replace(st,sfr=bytes(r)))
                        uart+=1
                    f=bus.step(cpu)
                    if f['reason']!='ok':
                        return ('fault',(f['pc'],f['address'],f['write'],f['reason']),tuple(pcs),tuple(jumps),uart)
                    pcs.append(f['pc'])
                    if f['pc']==JUMP:
                        assert f['opcode']==0x73
                        jumps.append(cpu.pc)
                raise AssertionError('bounded original dispatch step count')
            state,fault,pcs,jumps,uart=dispatch(RETURN)
            assert jumps==(ENTRY,),jumps
            assert tuple(bus.sites[:2])==((PRODUCER_WRITE,'w',0x7e20,0x5a),(GATEWAY_READ,'r',0x7e20,0x5a))
            if bit72:
                expected=(0x70aa,0x5008,False,'unmodeled-xdata') if mode else (0x712f,0x0f,False,'unmodeled-xdata')
                assert state=='fault' and fault==expected,(bit72,mode,state,fault,pcs)
                assert cpu.state()['iram'][0x68:0x6a]==ENTRY.to_bytes(2,'big')
                assert len(bus.sites)==2
                return dict(summary,outcome='branch_refused',dispatch_steps=len(pcs),frontier_pc=hex(fault[0]),
                            original_jumps=jumps,nested_return=0)
            assert state=='return' and fault is None and uart==1
            assert cpu.state()['iram'][0x68:0x6a]==CHAIN[0].to_bytes(2,'big')
            assert cpu.state()['sfr'][1]==0x6f
            stages=[len(pcs)]
            for index in (0,1):
                state,fault,pcs,jumps,uart=dispatch(RETURN)
                assert state=='return' and fault is None
                assert jumps==(CHAIN[index],),jumps
                assert cpu.state()['iram'][0x68:0x6a]==CHAIN[index+1].to_bytes(2,'big')
                stages.append(len(pcs))
            expected_sites=[(PRODUCER_WRITE,'w',0x7e20,0x5a),(GATEWAY_READ,'r',0x7e20,0x5a)]
            if mode:
                expected_sites.append((0xddd2,'w',0x7071,0))
            else:
                expected_sites.append((0xbb2e,'r',0,signal*2))
                if signal==0:expected_sites.append((0xbb37,'w',0x7203,0x80))
                expected_sites.append((0xdd34,'w',0x7071,2))
            assert tuple(bus.sites)==tuple(expected_sites),(bus.sites,expected_sites)
            state,fault,pcs,jumps,_=dispatch(0x6a83 if nested else CHAIN[2],budget=32)
            assert state=='return' and fault is None
            assert jumps==((CHAIN[2],NESTED_RET) if nested else (CHAIN[2],)),jumps
            if nested:
                assert pcs[-1]==NESTED_RET and cpu.state()['iram'][0x56:0x58]==bytes((0xdf,0x58))
            assert cpu.state()['iram'][0x68:0x6a]==CHAIN[2].to_bytes(2,'big')
            return dict(summary,outcome='gateway_writer',dispatch_steps=tuple(stages),
                        nested_return=int(nested),frontier_pc=hex(cpu.pc),
                        original_jumps=(ENTRY,CHAIN[0],CHAIN[1])+((CHAIN[2],NESTED_RET) if nested else (CHAIN[2],)))
        result=execute();end=(cpu.snapshot(),bus.snapshot())
        cpu.restore(initial_state);bus.restore(initial_state.bus)
        assert execute()==result
        assert (cpu.snapshot(),bus.snapshot())==end
        return {'bank':bank,'bit72':bit72,'regbank':regbank,'mode':mode,'signal':signal,
                'nested':nested,'initial':initial,'result':result,'replay':True}


def transition_case(im,bank,regbank,mode,signal,nested,initial,status):
    """Original 7702 gate -> DADF -> C746 -> 70A1 status -> callback chain.

    The original firmware must see an *explicit* synthetic status byte at
    000F. For status1 it clears software bit72 itself at 714E, allowing a
    later manually admitted scheduler turn to set D2DB from C746.
    """
    code=im.code(bank,2)
    if code[TRIGGER:TRIGGER+len(TRIGGER_PREFIX)]!=TRIGGER_PREFIX:
        raise AssertionError('original 7702 JNB/LJMP source changed')
    if code[PRODUCER_ENTRY:PRODUCER_ENTRY+len(PRODUCER_CODE)]!=PRODUCER_CODE:
        raise AssertionError('original DADF source changed')
    if code[ENTRY:ENTRY+6]!=SOURCE_PREFIX or code[STATUS_CLEAR_BIT:STATUS_CLEAR_BIT+2]!=bytes((0xc2,0x72)):
        raise AssertionError('original gateway/bit clear changed')
    if nested and (code[NESTED_START:NESTED_START+9]!=NESTED_SETTER or code[NESTED_RET]!=0x22):
        raise AssertionError('original nested setter changed')
    bus=GatewayBus(0,signal,produced=True,transition_status=status)
    with CpuSession(CodeMap.image_view(im,bank,2),NESTED_START if nested else TRIGGER,
                    bus=bus,ie_map=(),startup_latches='w2-reconnect') as cpu:
        state=cpu.snapshot();i=bytearray(state.iram);r=bytearray(state.sfr)
        i[0x70:0x72]=bytes((0xff,0xff))
        i[0x2e]|=4
        i[0x20]=mode
        i[0x68:0x6a]=bytes((0,0)) if initial==0 else bytes((0xde,0xad))
        if nested:i[0x21]|=0x10
        r[1]=0x71;r[0x18]=0x52;r[0x50]=regbank*8
        cpu.restore(replace(state,iram=bytes(i),sfr=bytes(r)))
        initial_state=cpu.snapshot()
        def execute():
            if nested:
                pcs=[]
                for _ in range(4):
                    f=bus.step(cpu);assert f['reason']=='ok'
                    pcs.append(f['pc'])
                assert pcs==[0xde40,0xde42,0xde45,0xde48] and cpu.pc==0xffff
                assert cpu.state()['iram'][0x58:0x5a]==bytes((0xdf,0x58))
                st=cpu.snapshot();i=bytearray(st.iram);r=bytearray(st.sfr)
                i[0x70:0x72]=bytes((0xff,0xff));r[1]=0x71
                cpu.restore(replace(st,iram=bytes(i),sfr=bytes(r),pc=TRIGGER))
            # The original JNB at 7702 uses *set* bit72 to select DADF.
            # No test-time PC jump to DADF and no direct XDATA injection.
            producer=[]
            for _ in range(12):
                if cpu.pc==0xffff:break
                f=bus.step(cpu)
                assert f['reason']=='ok',f
                producer.append(f['pc'])
            assert producer==[0x7702,0x7705,0xdadf,0xdae2,0xdae4,0xdae5,0xdae8,0xdaeb],producer
            assert cpu.pc==0xffff and cpu.state()['sfr'][1]==0x6f
            assert bus.values[0x7e20]==0x5a
            assert cpu.state()['iram'][0x68:0x6a]==ENTRY.to_bytes(2,'big')
            assert cpu.state()['iram'][0x2e]&4
            assert tuple(bus.sites)==((PRODUCER_WRITE,'w',0x7e20,0x5a),)
            def dispatch(stop,budget=150):
                st=cpu.snapshot()
                assert st.sfr[1]==0x6f
                cpu.restore(replace(st,pc=DISPATCH))
                pcs=[];jumps=[];uart=0;clears=0
                for _ in range(budget):
                    if cpu.pc==stop:return ('return',None,tuple(pcs),tuple(jumps),uart,clears)
                    if cpu.pc==0xdcd9:
                        st=cpu.snapshot();r=bytearray(st.sfr);r[0x18]|=2
                        cpu.restore(replace(st,sfr=bytes(r)));uart+=1
                    pc=cpu.pc;before=int(bool(cpu.state()['iram'][0x2e]&4))
                    f=bus.step(cpu)
                    if f['reason']!='ok':return ('fault',(f['pc'],f['address'],f['write'],f['reason']),tuple(pcs),tuple(jumps),uart,clears)
                    pcs.append(f['pc'])
                    if pc==STATUS_CLEAR_BIT:
                        assert before and not(cpu.state()['iram'][0x2e]&4)
                        clears+=1
                    if f['pc']==JUMP:
                        assert f['opcode']==0x73;jumps.append(cpu.pc)
                raise AssertionError('bounded transition dispatch exceeded')
            first=dispatch(RETURN)
            assert first[3]==(ENTRY,)
            if mode:
                assert first[0]=='fault' and first[1]==(0x70aa,0x5008,False,'unmodeled-xdata')
                assert cpu.state()['iram'][0x2e]&4 and cpu.state()['iram'][0x68:0x6a]==ENTRY.to_bytes(2,'big')
                assert len(bus.sites)==2
                return {'outcome':'status_not_reached','clear_count':0,'producer_steps':len(producer),
                        'gateway_calls':1,'first_gateway_steps':len(first[2]),'nested_return':0,
                        'source_value':bus.values[0x7e20]}
            assert first[0]=='return' and first[1] is None
            expected_sites=[(PRODUCER_WRITE,'w',0x7e20,0x5a),(GATEWAY_READ,'r',0x7e20,0x5a),
                            (0x712f,'r',0x000f,status),(0x7147,'r',0x000f,status)]
            expected_sites+=([(STATUS_ACK_WRITE,'w',0x000f,1)] if status else [(0x7158,'r',0x000f,0)])
            assert tuple(bus.sites)==tuple(expected_sites),(status,bus.sites,expected_sites)
            assert first[5]==status
            assert bool(cpu.state()['iram'][0x2e]&4)==(status==0)
            assert cpu.state()['iram'][0x68:0x6a]==ENTRY.to_bytes(2,'big')
            assert first[4]==status
            second=dispatch(RETURN)
            assert second[0]=='return' and second[1] is None and second[3]==(ENTRY,)
            expected_sites.append((GATEWAY_READ,'r',0x7e20,0x5a))
            if not status:
                expected_sites.extend(((0x712f,'r',0x000f,0),(0x7147,'r',0x000f,0),(0x7158,'r',0x000f,0)))
                assert second[5]==0 and second[4]==0
                assert cpu.state()['iram'][0x2e]&4
                assert cpu.state()['iram'][0x68:0x6a]==ENTRY.to_bytes(2,'big')
                assert tuple(bus.sites)==tuple(expected_sites)
                return {'outcome':'status_zero_no_reconnect','clear_count':0,
                        'producer_steps':len(producer),'gateway_calls':2,
                        'first_gateway_steps':len(first[2]),'second_gateway_steps':len(second[2]),
                        'nested_return':0,'source_value':bus.values[0x7e20]}
            assert second[5]==0 and cpu.state()['iram'][0x68:0x6a]==CHAIN[0].to_bytes(2,'big')
            assert not(cpu.state()['iram'][0x2e]&4)
            last=[]
            for idx in (0,1):
                stage=dispatch(RETURN)
                assert stage[0]=='return' and stage[1] is None and stage[3]==(CHAIN[idx],)
                assert cpu.state()['iram'][0x68:0x6a]==CHAIN[idx+1].to_bytes(2,'big')
                last.append(len(stage[2]))
            if signal or mode==0:
                expected_sites.append((0xbb2e,'r',0,signal*2))
                if signal==0:expected_sites.append((0xbb37,'w',0x7203,0x80))
                expected_sites.append((0xdd34,'w',0x7071,2))
            assert tuple(bus.sites)==tuple(expected_sites),(bus.sites,expected_sites)
            third=dispatch(0x6a83 if nested else CHAIN[2],budget=32)
            assert third[0]=='return' and third[1] is None
            assert third[3]==((CHAIN[2],NESTED_RET) if nested else (CHAIN[2],))
            if nested:
                assert third[2][-1]==NESTED_RET and cpu.state()['iram'][0x56:0x58]==bytes((0xdf,0x58))
            assert cpu.state()['iram'][0x68:0x6a]==CHAIN[2].to_bytes(2,'big')
            return {'outcome':'status_cleared_reconnect','clear_count':1,
                    'producer_steps':len(producer),'gateway_calls':2,
                    'first_gateway_steps':len(first[2]),'second_gateway_steps':len(second[2]),
                    'reconnect_steps':tuple(last),'nested_return':int(nested),
                    'source_value':bus.values[0x7e20]}
        result=execute();end=(cpu.snapshot(),bus.snapshot())
        cpu.restore(initial_state);bus.restore(initial_state.bus)
        assert execute()==result
        assert (cpu.snapshot(),bus.snapshot())==end
        return {'bank':bank,'regbank':regbank,'mode':mode,'signal':signal,
                'nested':nested,'initial':initial,'status':status,
                'result':result,'replay':True}


def compare(raw):
    im=parse(raw,BASELINE)
    rows=[]
    for bank,read,bit,rb,mode,signal,nested,initial in itertools.product((0,1),(0,1),(0,1),range(4),(0,1),(0,1),(0,1),(0,1)):
        rows.append(run_case(im,bank,read,bit,rb,mode,signal,nested,initial))
    n=len(rows)//2
    assert [{k:v for k,v in r.items() if k!='bank'} for r in rows[:n]]==[
        {k:v for k,v in r.items() if k!='bank'} for r in rows[n:]]
    source=[]
    for bank,bit,rb,mode,signal,nested,initial in itertools.product((0,1),(0,1),range(4),(0,1),(0,1),(0,1),(0,1)):
        source.append(produced_case(im,bank,bit,rb,mode,signal,nested,initial))
    sn=len(source)//2
    assert [{k:v for k,v in r.items() if k!='bank'} for r in source[:sn]]==[
        {k:v for k,v in r.items() if k!='bank'} for r in source[sn:]]
    transition=[]
    for bank,rb,mode,signal,nested,initial,status in itertools.product((0,1),range(4),(0,1),(0,1),(0,1),(0,1),(0,1)):
        transition.append(transition_case(im,bank,rb,mode,signal,nested,initial,status))
    tn=len(transition)//2
    assert [{k:v for k,v in r.items() if k!='bank'} for r in transition[:tn]]==[
        {k:v for k,v in r.items() if k!='bank'} for r in transition[tn:]]
    counts={'transition_source_7702_cases':len(transition),
            'transition_status_cleared_reconnect':sum(r['result']['outcome']=='status_cleared_reconnect' for r in transition),
            'transition_status_zero_no_reconnect':sum(r['result']['outcome']=='status_zero_no_reconnect' for r in transition),
            'transition_status_not_reached':sum(r['result']['outcome']=='status_not_reached' for r in transition),
            'transition_nested_returns':sum(r['result']['nested_return'] for r in transition),
            'transition_exact_replays':len(transition),
            'source_original_dadf_cases':len(source),
            'source_original_c746_completions':sum(r['result']['outcome']=='gateway_writer' for r in source),
            'source_original_nested_df58':sum(r['result']['nested_return'] for r in source),
            'source_branch_fail_closed':sum(r['result']['outcome']=='branch_refused' for r in source),
            'source_exact_replays':len(source),
            'cases':len(rows)+len(source)+len(transition),'gateway_writer':sum(r['result']['result']=='writer' for r in rows),
            'bounded_read0':sum(r['read']==0 for r in rows),
            'bounded_bit72':sum(r['read']==1 and r['bit72']==1 for r in rows),
            'nested_returns':sum(r['result']['nested_return'] for r in rows),
            'first_two_completed':2*sum(r['result']['result']=='writer' for r in rows)}
    return {'baseline_sha256':BASELINE,'abi':15,'counts':counts,
            'code_views':2,'gateway':'0xC746','writer':'0xC75D',
            'exact_bus_sites':{'direct':[list(x) for x in sorted(VALID)],
                               'produced':[list(x) for x in sorted(PRODUCED_ACCESS)],
                               'status0':[list(x) for x in sorted(PRODUCED_ACCESS|transition_allowed(0))],
                               'status1':[list(x) for x in sorted(PRODUCED_ACCESS|transition_allowed(1))]},
            'matrix_sha256':digest(rows),'source_matrix_sha256':digest(source),
            'transition_matrix_sha256':digest(transition),
            'combined_matrix_sha256':digest((rows,source,transition)),'hardware_validated':False,
            'scope':'direct C746 negative fixture, DADF-produced 7E20/C746, plus original 7702 JNB/DADF and original 712F/7147/714D status-driven 714E bit72 clear leading to C746/D2DB/BB21/6A76; explicit synthetic status at 000F, manually admitted 7CCF dispatcher, no actual hardware or autonomous IRQ'}

def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('image',type=Path);p.add_argument('--out',required=True,type=Path)
    a=p.parse_args(argv)
    if a.out.exists():p.error('new report required')
    result=compare(verify_baseline(a.image))
    with a.out.open('x') as out:json.dump(result,out,sort_keys=True,indent=2);out.write('\n')
    print('Original W2 7702/DADF/C746 transition:',result['counts'],result['combined_matrix_sha256'])
if __name__=='__main__':main()
