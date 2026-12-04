"""One original native W2 CPU: reset -> EA enable -> explicit synthetic IRQ.

Unlike DIAG8x state-fork, no second CPU and NO copy or overwrite of PC,
IRAM, SFR, SP, IE or callback. We intentionally stop at strict 7CE0
unmodeled MMIO rather than provide invented hardware status.
"""
import argparse,itertools,json
from pathlib import Path
from emulator.tools.w2_bab8 import BASELINE,digest,verify_baseline
from emulator.memory.spi import parse
from emulator.memory.code_map import CodeMap
from emulator.runner import CpuSession
from emulator.tools.w2_continuous_loop import LoopBus
from emulator.tools.w2_boot_uart import UartBoot
from emulator.hardware.irq import IRQ,Interrupts

def one(raw,im,view,config,status,x2,request):
    bus=LoopBus(raw,config,status,x2)
    with CpuSession(CodeMap.image_view(im,view,2),bus=bus,ie_map=(),
                    startup_latches='w2-return') as cpu:
        boot=bus.run(cpu,60000,stops=(0xdcd9,))
        assert boot['stop']=='breakpoint'
        uart=UartBoot(cpu,bus,2)
        gates=[];ea_transitions=[];read_events=[]
        for _ in range(26000):
            if cpu.pc==0x7cdd:
                state=cpu.state();i=state['iram'];r=state['sfr']
                assert i[0x22]&1
                info=(r[0x28],i[0x6c]*256+i[0x6d],r[1],cpu.pc)
                gates.append(info)
                if len(gates)==1:
                    assert info==(4,0x8618,0x6f,0x7cdd)
                    before=cpu.snapshot()
                    fake=Interrupts([IRQ(0x43,0,'synthetic-vector43')])
                    try:cpu.bind_w2_postboot_irq_lab(fake)
                    except ValueError:pass
                    else:raise AssertionError('early IE04 wrongly accepted')
                    assert cpu.snapshot()==before
                elif len(gates)==2:
                    assert info==(0x84,0x7f5d,0x6f,0x7cdd)
                    break
            pc=cpu.pc
            step=uart.step()
            assert step['reason']=='ok',(pc,step)
            if pc==0x8663:
                assert step['opcode']==0xd2 and cpu.state()['sfr'][0x28]==0x84
                ea_transitions.append((pc,4,0x84))
        else:raise AssertionError('natural second 7CDD gate not reached')
        assert ea_transitions==[(0x8663,4,0x84)]
        assert len(gates)==2
        old_state=cpu.state()
        old_tick=bus.tick
        controller=Interrupts([IRQ(0x43,0,'synthetic-vector43')])
        cpu.bind_w2_postboot_irq_lab(controller)
        assert cpu.state()==old_state and bus.tick==old_tick
        if request:controller.request('synthetic-vector43')
        before=cpu.snapshot()
        def execute():
            events=[]
            for _ in range(24):
                if not request and events:break
                f=cpu.step()
                if f['reason']!='ok':
                    events.append((f['pc'],f.get('event'),f['reason'],f['address'],cpu.pc))
                    break
                events.append((f['pc'],f.get('event'),f['reason'],f.get('address'),cpu.pc))
                if not request:break
                assert len(events)<24
            if request:
                assert events[0]==(0x7cdd,'irq-entry','ok',0x43,0x43),events
                assert events[1][:3]==(0x43,None,'ok'),events
                assert events[1][4]==0x8721
                assert events[-1][0]==0x872c and events[-1][2]=='unmodeled-xdata' and events[-1][3]==0x7ce0,events
                assert controller.active==['synthetic-vector43']
                assert cpu.state()["sfr"][1]==0x75, (cpu.state()["sfr"][1],events)
            else:
                assert events[0][:3]==(0x7cdd,None,'ok')
                assert cpu.pc==0x7ce0 and not controller.active
            return {'events':events,'retired_native_steps':sum(e[2]=='ok' and e[1] is None for e in events),
                    'stopped_at':f'{cpu.pc:04x}','synthetic_irq_requested':request,
                    'synthetic_irq_entered':request,'callback_ie':f'{cpu.state()["sfr"][0x28]:02x}'}
        row=execute()
        # A trap at an unqualified MMIO site is expected. Restore must
        # replay the original native IRQ request and original CPU state.
        try:
            cpu.restore(before)
        except ValueError as exc:
            raise AssertionError(('pre-event snapshot restore failed',str(exc)))
        assert execute()==row
        return dict(view=view,config=config,status=status,x2=x2,
                    first_gate=f'{gates[0][0]:02x}',second_gate=f'{gates[1][0]:02x}',
                    original_ea_site='8663',
                    first_callback=f'{gates[0][1]:04x}',
                    second_callback=f'{gates[1][1]:04x}',
                    original_boot_retired_steps=old_tick,
                    **row)
def compare(raw):
    im=parse(raw,BASELINE)
    cases=[one(raw,im,view,config,status,x2,request)
           for view,config,status,x2,request in itertools.product((0,1),(0,1),(0,3),(0,16),(False,True))
           if (config,status,x2) in ((0,0,0),(1,3,16))]
    assert len(cases)==8
    for i in range(4):
        assert {k:v for k,v in cases[i].items() if k!='view'}=={k:v for k,v in cases[i+4].items() if k!='view'}
    assert sum(x['synthetic_irq_entered'] for x in cases)==4
    return {'baseline_sha256':BASELINE,'abi':15,'cases':len(cases),
            'same_original_cpu_from_reset':True,'native_original_cpu_count':len(cases),
            'original_software_enable_sites':len(cases),
            'virtual_irq_entered':4,'early_enable_refused':8,
            'matrix_sha256':digest(cases),'rows':cases,'hardware_validated':False,
            'scope':'same original reset CPU through natural IE enable, late virtual IRQ bound without CPU bytes edits; no physical IRQ/7CE0 value, stops at first unmodeled MMIO.'}
def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('archive',type=Path);p.add_argument('--out',type=Path,required=True)
    opt=p.parse_args(argv)
    if opt.out.exists():p.error('new report required')
    d=compare(verify_baseline(opt.archive))
    with opt.out.open('x') as out:json.dump(d,out,sort_keys=True,indent=2);out.write('\n')
    print('Same CPU original reset->IRQ first boundary:',d['cases'],'cases; hash',d['matrix_sha256'])
if __name__=='__main__':main()
