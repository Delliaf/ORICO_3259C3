"""Original W2 same CPU reset + two explicitly requested virtual IRQs.

Extends E4A original native reset via naturally produced IE84 into the
previously unmodeled original 7CFC auxiliary ISR path. Contrasts ordinary
and W1C *counterfactual* MMIO for 7CE0 and 7CFC independently. None of the
virtual IRQ requests/values is a measured JMS561U electrical observation.
This does not stage 858E or change original CPU state after reset.
"""
import argparse
import itertools
import json
from pathlib import Path

from emulator.memory.spi import parse
from emulator.memory.code_map import CodeMap
from emulator.runner import CpuSession
from emulator.hardware.irq import IRQ, Interrupts
from emulator.tools.w2_bab8 import BASELINE, digest, verify_baseline
from emulator.tools.w2_boot_uart import UartBoot
from emulator.tools.w2_same_cpu_irq_full import NativeIrqLoopBus

VIRTUAL = "synthetic-vector43"
PROFILES = ((0, 0, 0), (1, 3, 16))
STATUS = (1, 0x11)
AUX = (0, 1, 3)
MODELS = ("ordinary", "W1C")
GATE = 0x7CDD
ISR_ENTRY = 0x43
ISR_END = 0x87A3
SOURCE_WRITER = 0x858E
SOURCE_STOP = 0x8594

def pinned_code(code):
    for pc,raw in (
        (0x43, "02 87 21"),
        (0x8663, "d2 af"),
        (0x877e, "90 7c fc e0 60 17 e0 30 e0 13 74 01 f0 e5 34 b4"),
        (0x8795, "c2 7d d2 7c d2 75"),
        (SOURCE_WRITER, "90 7c fc 74 01 f0"),
        (SOURCE_STOP, "12 de d7"),
        (ISR_END, "32"),
    ):
        expected=bytes.fromhex(raw)
        if code[pc:pc+len(expected)]!=expected:
            raise AssertionError(("source original CODE byte mismatch",hex(pc)))
    return True

def expected_ack(before,model):
    """Only original ISR branch bit0 > bit4, not a silicon IRQ model."""
    if model=="ordinary":
        return 0
    return before & (~(1 if before&1 else 16 if before&16 else 0)&255)

def one(raw,im,view,config,boot_status,x2,irq_status,aux,status_model,aux_model):
    pinned_code(im.code(view,2))
    bus=NativeIrqLoopBus(raw,config,boot_status,x2,irq_status,0,3,
                         irq_aux=aux,status_model=status_model,aux_model=aux_model)
    with CpuSession(CodeMap.image_view(im,view,2),bus=bus,
                    ie_map=(),startup_latches="w2-return") as cpu:
        assert bus.run(cpu,60000,stops=(0xDCD9,))["stop"]=="breakpoint"
        uart=UartBoot(cpu,bus,2)
        gates=0;enable=0
        for _ in range(26000):
            if cpu.pc==GATE:
                gates+=1
                state=cpu.state()
                if gates==1:
                    assert (state["sfr"][0x28],state["iram"][0x6C:0x6E])==(4,bytes((0x86,0x18)))
                elif gates==2:
                    assert (state["sfr"][0x28],state["iram"][0x6C:0x6E])==(0x84,bytes((0x7F,0x5D)))
                    break
            original_pc=cpu.pc
            result=uart.step()
            assert result["reason"]=="ok",(original_pc,result)
            if original_pc==0x8663:
                enable+=1
                assert cpu.state()["sfr"][0x28]==0x84
        else:raise AssertionError(("no original second callback gate",hex(cpu.pc)))
        assert (gates,enable)==(2,1)
        source_state=cpu.state()
        saved_ir=source_state["iram"]
        saved_sfr=source_state["sfr"]
        saved_software=(saved_ir[0x2f],saved_ir[0x2e])
        saved_aux_condition=(saved_ir[0x34],saved_ir[0x47])
        boot_steps=bus.tick
        bus.activate()
        irq=Interrupts([IRQ(ISR_ENTRY,0,VIRTUAL)])
        cpu.bind_w2_postboot_irq_lab(irq)
        assert cpu.state()==source_state
        checkpoint=cpu.snapshot()
        def execute():
            passes=[]
            iram_software_gate=(saved_aux_condition==(3,14))
            def irq_pass():
                before=cpu.state()
                before_status=bus.overlay[0x7CE0]
                before_aux=bus.overlay[0x7CFC]
                before_sites=len(bus.irq_sites)
                irq.request(VIRTUAL) # deliberate virtual request; never auto-generated
                f=bus.step(cpu)
                assert f.get("event")=="irq-entry" and f["reason"]=="ok"
                assert (f["pc"],cpu.pc)==(GATE,ISR_ENTRY)
                trace=[]
                for _ in range(100):
                    op=bus.step(cpu)
                    assert op["reason"]=="ok",("strict original ISR path",op)
                    trace.append(op["pc"])
                    if op.get("event")=="irq-return":
                        assert op["pc"]==ISR_END and cpu.pc==GATE
                        assert cpu.state()["sfr"]==before["sfr"]
                        assert not irq.active
                        break
                else:raise AssertionError(("original ISR did not RETI",hex(cpu.pc)))
                # Native original ISR writes are stored with raw CPU value,
                # while the explicitly selected bus hypothesis defines their effect.
                assert bus.overlay[0x7CE0]==expected_ack(before_status,status_model)
                wrote_aux=bool(before_aux&1)
                assert (0x878A in trace)==wrote_aux
                expected_aux=((before_aux&0xFE) if aux_model=="W1C" else 1) if wrote_aux else before_aux
                assert bus.overlay[0x7CFC]==expected_aux
                flag_trigger=wrote_aux and iram_software_gate
                sites=bus.irq_sites[before_sites:]
                assert (0x8784,"r",0x7CFC) in {(pc,op,a) for _,pc,op,a,_ in sites} if before_aux else (0x8784,"r",0x7CFC) not in {(pc,op,a) for _,pc,op,a,_ in sites}
                assert ((0x878A,"w",0x7CFC) in {(pc,op,a) for _,pc,op,a,_ in sites})==wrote_aux
                assert (0x8795 in trace)==flag_trigger
                return dict(status_in=f"{before_status:02x}",status_out=f"{bus.overlay[0x7CE0]:02x}",
                            aux_in=f"{before_aux:02x}",aux_out=f"{bus.overlay[0x7CFC]:02x}",
                            original_ir_34=f"{saved_aux_condition[0]:02x}",
                            original_ir_47=f"{saved_aux_condition[1]:02x}",
                            original_cpu_aux_write=wrote_aux,
                            original_software_flag_triplet=flag_trigger,
                            xdata_accesses=len(sites),steps=len(trace),
                            original_reti=True,
                            path=("bit0" if before_status&1 else "bit4" if before_status&16 else "other"))
            passes.append(irq_pass())
            expected_first=expected_ack(irq_status,status_model)
            assert bus.overlay[0x7CE0]==expected_first
            explicit_second=bool(bus.overlay[0x7CE0])
            if explicit_second:
                passes.append(irq_pass())
            assert len(passes)==1+int(explicit_second)
            # Original PC has remained the actual interrupted 7CDD gate.
            assert cpu.pc==GATE and not irq.active and not irq.pending
            after_ir=cpu.state()["iram"]
            flags_changed=any(p["original_software_flag_triplet"] for p in passes)
            want_2f=((saved_software[0]&~0x20)|0x10) if flags_changed else saved_software[0]
            want_2e=(saved_software[1]|0x20) if flags_changed else saved_software[1]
            assert (after_ir[0x2F],after_ir[0x2E])==(want_2f,want_2e)
            predicted=bool(irq_status&1) # explicit metadata 7CD0=0, source IRAM35B2
            stop=0x7FA7 if predicted and not x2&16 else 0x7F81 if predicted else 0x7FD0
            remaining=[]
            for _ in range(95):
                if cpu.pc==stop:break
                step=bus.step(cpu)
                assert step["reason"]=="ok",("original foreground callback",step)
                remaining.append(step["pc"])
            else:raise AssertionError(("original callback exceeded bound",hex(cpu.pc),hex(stop)))
            assert 0x7F5D in remaining and (0xD903 in remaining)==predicted
            assert bus.overlay[0x35B2]==0
            assert (cpu.state()["sfr"][0x28]&0x84)==0x84
            if (irq_status==0x11 and status_model=="W1C"):
                assert [p["path"] for p in passes]==["bit0","bit4"]
                assert [p["status_out"] for p in passes]==["10","00"]
            if irq_status==0x11 and status_model=="ordinary":
                assert len(passes)==1 and passes[0]["status_out"]=="00"
            return dict(view=view,config=config,boot_status=boot_status,x2=x2,
                        irq_status=irq_status,aux=aux,status_model=status_model,
                        aux_model=aux_model,original_entry_gate="7cdd",
                        naturally_enabled_ea_pc="8663",
                        initial_native_ir_34=saved_aux_condition[0],
                        initial_native_ir_47=saved_aux_condition[1],
                        initial_software_2f=f"{saved_software[0]:02x}",
                        initial_software_2e=f"{saved_software[1]:02x}",
                        final_software_2f=f"{after_ir[0x2f]:02x}",
                        final_software_2e=f"{after_ir[0x2e]:02x}",
                        second_request_explicit=explicit_second,
                        passes=passes,original_reti_count=len(passes),
                        selected_original_callback=f"{stop:04x}",
                        original_d903=int(predicted),
                        native_original_boot_steps=boot_steps,
                        postboot_original_steps=sum(p["steps"] for p in passes)+len(remaining),
                        xdata_sites=len(bus.irq_sites),
                        overlay_trace_sha256=digest(bus.irq_sites))
        result=execute()
        final=cpu.snapshot()
        cpu.restore(checkpoint)
        assert result==execute(),"original native replay changed status/callback path"
        assert cpu.snapshot()==final,"whole native CPU/IRQ/bus replay mismatch"
        return result

def compare(raw):
    im=parse(raw,BASELINE)
    rows=[one(raw,im,v,c,b,x,s,a,sm,am)
          for v,(c,b,x),s,a,sm,am in
          itertools.product((0,1),PROFILES,STATUS,AUX,MODELS,MODELS)]
    assert len(rows)==96
    # Result partitions are intentionally compared across W2 views.
    n=len(rows)//2
    assert [{**r,"view":0} for r in rows[:n]]==[{**r,"view":0} for r in rows[n:]]
    mixed=[r for r in rows if r["irq_status"]==17 and r["status_model"]=="W1C"]
    assert len(mixed)==24 and all(r["original_reti_count"]==2 for r in mixed)
    ordinary=[r for r in rows if r["irq_status"]==17 and r["status_model"]=="ordinary"]
    assert len(ordinary)==24 and all(r["original_reti_count"]==1 for r in ordinary)
    assert sum(r["original_reti_count"] for r in rows)==120
    return dict(baseline_sha256=BASELINE,abi=15,cases=len(rows),
                same_native_original_cpu_from_reset=True,
                second_irq_requests_deliberate=True,
                original_reti_count=sum(r["original_reti_count"] for r in rows),
                aux_original_writes=sum(sum(p["original_cpu_aux_write"] for p in r["passes"]) for r in rows),
                software_flag_triplet=sum(any(p["original_software_flag_triplet"] for p in r["passes"]) for r in rows),
                original_d903=sum(r["original_d903"] for r in rows),
                original_boot_steps=sum(r["native_original_boot_steps"] for r in rows),
                postboot_steps=sum(r["postboot_original_steps"] for r in rows),
                overlay_xdata_sites=sum(r["xdata_sites"] for r in rows),
                matrix_sha256=digest(rows),rows=rows,
                hardware_validated=False,
                scope="original stock W2 same CPU reset→IE84→one/two explicitly requested virtual IRQs; independent RAM/W1C virtual status7CE0/aux7CFC hypotheses, original RETI/7F5D/D903; no silicon event/automatic IRQ/physical W1W2 status proof")

def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("archive",type=Path)
    p.add_argument("--out",type=Path,required=True)
    opt=p.parse_args(argv)
    if opt.out.exists():p.error("private report must not overwrite existing evidence")
    result=compare(verify_baseline(opt.archive))
    with opt.out.open("x") as f:json.dump(result,f,indent=2,sort_keys=True);f.write("\n")
    print("original W2 same CPU aux/ACK",result["cases"],"cases",
          result["original_reti_count"],"RETI",result["matrix_sha256"])
if __name__=="__main__":main()
