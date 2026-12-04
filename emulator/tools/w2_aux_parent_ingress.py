"""Original W2 858E producer: TWO real LCALL ingress paths and stock reset NEGATIVE.

No firmware bytes edited. Parent PC4B91 or C7DC is *deliberately selected*:
the native engine executes ORIGINAL LCALL858E and original MOVX7CFC=01
with native PC/SP/IRAM, or the real C7DC conditional JNZ bypass. This
does NOT prove natural arrival from original reset or physical 7E20.
Separately execute four full W2 reset prefixes to original IE84/7F5D
and audit that those parent PCs have not been seen in those prefixes.
"""
import argparse
from dataclasses import dataclass, replace
import itertools
import json
from pathlib import Path

from emulator.hardware.bus import Bus, BusFault, BusState, Region, integer
from emulator.memory.spi import parse
from emulator.memory.code_map import CodeMap
from emulator.runner import CpuSession
from emulator.tools.w2_bab8 import BASELINE, digest, verify_baseline
from emulator.tools.w2_continuous_loop import LoopBus
from emulator.tools.w2_boot_uart import UartBoot

PARENT_4B91=0x4B91
PARENT_C7DC=0xC7DC
WRITER=0x858E
SOURCE_WRITE=0x8593
FRONTIER=0x8594
BYPASS=0xC7F4
INPUT_ADDRESSES=(0x3417,0x3450,0x3487,0x7CFC,0x7E20)
OBSERVED_PCS=(0x4B91,0x4BAF,0xC7DC,0xC7E2,WRITER,SOURCE_WRITE,0x7686,0x7692,0x7697,0x7698,0x7CD0,0x7CDA)
CODE_PINS=(
 (0x4B91,"90 34 50 e0 ff d3"),
 (0x4BA0,"f0 80 0c e4 90 34 87 f0"),
 (0x4BA8,"90 34 17 e0 44 08 f0"),
 (0x4BAF,"12 85 8e"),
 (PARENT_C7DC,"90 7e 20 e0 70 12 12 85 8e"),
 (WRITER,"90 7c fc 74 01 f0 12 de d7"),
)

def pin_original(im):
    for view in (0,1):
        code=im.code(view,2)
        for pc,raw in CODE_PINS:
            if code[pc:pc+len(bytes.fromhex(raw))]!=bytes.fromhex(raw):
                raise AssertionError(("original byte precondition",view,hex(pc)))
        # Lexical direct-call inventory, NOT proof against indirect ingress.
        literal=bytes.fromhex("12 85 8e")
        matches=tuple(x for x in range(len(code)-2) if code[x:x+3]==literal)
        if matches!=(0x4BAF,0xC7E2):
            raise AssertionError(("direct-call literal inventory",view,matches))
    return True

@dataclass(frozen=True)
class ParentState:
    base:BusState
    sites:tuple

class ParentBus(Bus):
    """Fail-closed, strictly ordered original PC/operation/address/value ledger."""
    def __init__(self,parent,read_3450=0,read_3417=0,read_7e20=0,initial_aux=0):
        if parent not in (PARENT_4B91,PARENT_C7DC):
            raise ValueError("two direct original parents only")
        for value in (read_3450,read_3417,read_7e20,initial_aux):
            integer(value,255)
        super().__init__(tuple(Region(x,x,"explicit test fixture; NOT silicon") for x in INPUT_ADDRESSES))
        self.parent=parent
        self.inputs=(read_3450,read_3417,read_7e20,initial_aux)
        self.initial_values={0x3450:read_3450,0x3417:read_3417,
                             0x3487:0,0x7E20:read_7e20,0x7CFC:initial_aux}
        self.values=dict(self.initial_values)
        self.profile=digest((self.profile,parent,self.inputs,"original-parent-pc-ACK-contract-v1"))
        self.sites=[]
        self._pc=None
        if parent==PARENT_C7DC:
            seq=[(0xC7DF,"r",0x7E20,read_7e20)]
            if read_7e20==0:seq.append((SOURCE_WRITE,"w",0x7CFC,1))
        else:
            seq=[(0x4B94,"r",0x3450,read_3450)]
            if read_3450:
                seq.append((0x4BA0,"w",0x3487,(read_3450-1)&255))
            else:
                seq.extend(((0x4BA7,"w",0x3487,0),
                            (0x4BAB,"r",0x3417,read_3417),
                            (0x4BAE,"w",0x3417,read_3417|8)))
            seq.append((SOURCE_WRITE,"w",0x7CFC,1))
        self.expected=tuple(seq)
    def _accept(self,op,address,value=None):
        pc=self._pc
        index=len(self.sites)
        if index>=len(self.expected):
            raise BusFault("unexpected original-site bus access")
        expected=self.expected[index]
        if (pc,op,address)!=(expected[0],expected[1],expected[2]):
            raise BusFault("unqualified original PC/address/direction")
        if value is not None and value!=expected[3]:
            raise BusFault("unqualified original value")
        return expected
    def read(self,address):
        e=self._accept("r",address)
        v=super().read(address)
        if v!=e[3]:raise BusFault("input provenance mismatch")
        self.sites.append((self.tick,*e))
        return v
    def write(self,address,value):
        e=self._accept("w",address,value)
        super().write(address,value)
        self.sites.append((self.tick,*e))
    def step(self,cpu):
        if self._pc is not None or cpu.bus is not self:
            raise ValueError("exclusive original native parent execution")
        self._pc=cpu.pc
        try:return cpu.step()
        finally:self._pc=None
    def snapshot(self):
        return ParentState(super().snapshot(),tuple(self.sites))
    def validate(self,state):
        if not isinstance(state,ParentState):raise ValueError("parent snapshot shape")
        super().validate(state.base)
        expected=dict(self.initial_values)
        last=-1
        trace=[]
        if len(state.sites)>len(self.expected):raise ValueError("forged parent site count")
        for record,spec in zip(state.sites,self.expected):
            if type(record) is not tuple or len(record)!=5:raise ValueError("invalid site record")
            tick,pc,op,address,value=record
            integer(tick,state.base.tick)
            if tick<last or (pc,op,address,value)!=spec:
                raise ValueError("site not caused by pinned original instruction")
            last=tick
            if op=="r":
                if expected[address]!=value:raise ValueError("forged historical original read")
                trace.append((tick,"read",address,value,"ok"))
            elif op=="w":
                expected[address]=value
                trace.append((tick,"write",address,value,"ok"))
            else:raise ValueError("unsupported operation")
        if dict(state.base.values)!=expected or state.base.trace!=tuple(trace):
            raise ValueError("forged original XDATA state or ledger")
        if state.base.pending or state.base.serial:
            raise ValueError("external synthetic events not allowed")
    def restore(self,state):
        self.validate(state)
        # Bus.restore calls the polymorphic validate(BusState), which must
        # NOT be admitted as a forged standalone parent snapshot. Restore
        # the already validated base fields without weakening that guard.
        self.values=dict(state.base.values)
        self.tick,self.serial=state.base.tick,state.base.serial
        self.pending,self.trace=list(state.base.pending),list(state.base.trace)
        self.sites=list(state.sites)
    def inject(self,values):raise ValueError("no event injection in caller path")
    def schedule(self,*args):raise ValueError("no scheduled event in caller path")

def parent_case(im,view,parent,read_3450,read_3417,read_7e20,aux,wrong=None):
    bus=ParentBus(parent,read_3450,read_3417,read_7e20,aux)
    with CpuSession(CodeMap.image_view(im,view,2),parent,bus=bus) as cpu:
        initial=cpu.snapshot()
        def execute():
            pc_trace=[]
            for _ in range(25):
                if cpu.pc in (FRONTIER,BYPASS):break
                before=cpu.pc
                step=bus.step(cpu)
                if step["reason"]!="ok":raise AssertionError(("unqualified original operation",hex(before),step))
                pc_trace.append(before)
            else:raise AssertionError(("original bounded caller did not reach STOP",hex(cpu.pc)))
            reached=cpu.pc==FRONTIER
            assert reached==(parent==PARENT_4B91 or read_7e20==0)
            assert len(bus.sites)==len(bus.expected)
            state=cpu.state()
            stack=state["iram"][8:10]
            saved_return=0x4BB2 if parent==PARENT_4B91 else 0xC7E5
            if reached:
                assert SOURCE_WRITE in pc_trace and WRITER in pc_trace
                assert bus.values[0x7CFC]==1
                assert (state["sfr"][1],stack)==(9,saved_return.to_bytes(2,"little"))
            else:
                assert SOURCE_WRITE not in pc_trace and WRITER not in pc_trace
                assert bus.values[0x7CFC]==aux
                assert state["sfr"][1]==7 and stack==bytes(2)
            if wrong=="guard" and parent==PARENT_C7DC and read_7e20==0x5A:
                assert reached,"wrong: original C7DC guard cannot bypass 7E20=5A"
            if wrong=="parent" and parent==PARENT_4B91 and read_3450==0:
                assert 0x4BAB not in pc_trace,"wrong: 4B91 zero branch cannot read 3417"
            return dict(view=view,parent=f"{parent:04x}",seed_3450=read_3450,
                        seed_3417=read_3417,seed_7e20=read_7e20,seed_aux=aux,
                        writer_reached=reached,stop=f"{cpu.pc:04x}",
                        native_retired_steps=len(pc_trace),
                        native_call_stack_sp=state["sfr"][1],
                        native_return_word=(f"{int.from_bytes(stack,'little'):04x}" if reached else None),
                        software_x7cfc_write=int(reached),
                        source_reads_writes=len(bus.sites),
                        cpu_state_sha256=digest((state["pc"],state["iram"].hex(),state["sfr"].hex())),
                        sites_sha256=digest(bus.sites))
        result=execute()
        final=cpu.snapshot()
        cpu.restore(initial)
        if execute()!=result or cpu.snapshot()!=final:
            raise AssertionError("exact original native CPU/strict bus replay mismatch")
        return result

def original_reset_prefix(raw,im,view,profile):
    config,status,x2=profile
    bus=LoopBus(raw,config,status,x2)
    with CpuSession(CodeMap.image_view(im,view,2),bus=bus,
                    ie_map=(),startup_latches="w2-return") as cpu:
        result=bus.run(cpu,60000,stops=(0xDCD9,))
        assert result["stop"]=="breakpoint"
        uart=UartBoot(cpu,bus,2)
        visited={pc:0 for pc in OBSERVED_PCS}
        gates=0;ea_sites=0
        for _ in range(26000):
            if cpu.pc==0x7CDD:
                gates+=1
                if gates==2:break
            if cpu.pc in visited:visited[cpu.pc]+=1
            prev=cpu.pc
            step=uart.step()
            assert step["reason"]=="ok"
            if prev==0x8663:ea_sites+=1
        else:raise AssertionError("bounded original reset prefix did not complete")
        state=cpu.state()
        assert (gates,ea_sites)==(2,1) and state["sfr"][0x28]==0x84
        assert state["iram"][0x6C:0x6E]==bytes.fromhex("7f 5d")
        assert not any(v for pc,v in visited.items() if pc not in (0x7CD0,0x7CDA))
        assert visited[0x7CD0]==visited[0x7CDA]==2
        assert 0x7E20 not in bus.known
        assert 0x7CFC not in bus.known
        return dict(view=view,config=config,status=status,x2=x2,
                    original_cpu_steps=bus.tick,original_ie_84=True,
                    xdata7e20_state="not observed in this bounded reset profile",
                    xdata7cfc_state="not observed in this bounded reset profile",
                    exact_parent_pc_hits={f"{k:04x}":v for k,v in visited.items()},
                    original_cpu_state_sha256=digest((state["pc"],state["iram"].hex(),state["sfr"].hex())))

def compare(raw,wrong=None):
    im=parse(raw,BASELINE)
    pin_original(im)
    caller=[]
    for view in (0,1):
        for x3450,x3417,aux in itertools.product((0,1,2,255),(0,255),(0,3)):
            caller.append(parent_case(im,view,PARENT_4B91,x3450,x3417,0,aux,wrong))
        for x7e20,aux in itertools.product((0,0x5A,0xFF),(0,3)):
            caller.append(parent_case(im,view,PARENT_C7DC,0,0,x7e20,aux,wrong))
    assert len(caller)==44
    left,right=caller[:22],caller[22:]
    assert [{**r,"view":0} for r in left]==[{**r,"view":0} for r in right]
    reset=[original_reset_prefix(raw,im,view,profile)
           for view in (0,1) for profile in ((0,0,0),(1,3,16))]
    assert len(reset)==4
    assert [r["writer_reached"] for r in caller].count(True)==36
    assert [r["writer_reached"] for r in caller].count(False)==8
    return dict(baseline_sha256=BASELINE,abi=15,cases=len(caller),
                direct_original_lcall_sites=[f"{x:04x}" for x in (0x4BAF,0xC7E2)],
                original_staged_parent_runs=len(caller),
                original_staged_writes=sum(r["software_x7cfc_write"] for r in caller),
                original_staged_guard_bypasses=sum(not r["writer_reached"] for r in caller),
                original_staged_cpu_steps=sum(r["native_retired_steps"] for r in caller),
                original_staged_cpu_exact_replays=len(caller),
                original_reset_prefixes=len(reset),
                original_reset_native_steps=sum(r["original_cpu_steps"] for r in reset),
                original_reset_parent_hits=sum(sum(v for k,v in r["exact_parent_pc_hits"].items()
                                              if k not in ("7cd0","7cda")) for r in reset),
                original_reset_dispatcher_visits=sum(r["exact_parent_pc_hits"]["7cd0"] for r in reset),
                original_reset_5ae6_call_visits=sum(r["exact_parent_pc_hits"]["7cda"] for r in reset),
                original_reset_7e20_known=False,
                matrix_sha256=digest((caller,reset)),staged=caller,reset=reset,
                hardware_validated=False,
                scope="Real original LCALL parents and writer CPU instructions; parent PC entry staged, original reset PCs observed only through second 7CDD; 7E20 unknown in stock prefixes; no physical XDATA or interrupt/source proof")

def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("archive",type=Path);p.add_argument("--out",type=Path,required=True)
    p.add_argument("--wrong-guard-oracle",action="store_true")
    p.add_argument("--wrong-parent-oracle",action="store_true")
    opt=p.parse_args(argv)
    if opt.out.exists():p.error("private report must be new")
    if opt.wrong_guard_oracle and opt.wrong_parent_oracle:p.error("choose one incorrect oracle")
    wrong="guard" if opt.wrong_guard_oracle else "parent" if opt.wrong_parent_oracle else None
    d=compare(verify_baseline(opt.archive),wrong)
    with opt.out.open("x") as f:json.dump(d,f,indent=2,sort_keys=True);f.write("\n")
    print("original W2 parent/staged paths",d["cases"],"reset prefixes",d["original_reset_prefixes"],"matrix",d["matrix_sha256"])
if __name__=="__main__":main()
